// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

// Regression tests of the round-2 security review of go-vcs/forge#26.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-vcs/forge/internal/store"
)

func r2New(t *testing.T, root string) *srFix {
	t.Helper()
	f := &srFix{root: root, bare: filepath.Join(root, "alice", "r.git"), work: filepath.Join(root, "work")}
	if err := os.MkdirAll(filepath.Join(root, "alice"), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, root, "", "init", "-q", "--bare", "-b", "main", f.bare)
	git(t, root, "", "init", "-q", "-b", "main", f.work)
	f.base = f.commit(t, "one")
	git(t, f.work, "", "push", "-q", f.bare, "main")
	return f
}

var aliasNames = []string{
	"refs/heads/ma‌in",            // ZWNJ: HFS+ ignores it
	"refs/heads/main‍",            // ZWJ
	"refs/heads/\xef\xbb\xbfmain", // BOM / ZWNBSP
	"refs/heads/ma⁠in",            // word joiner
	"refs/heads/ma️in",            // variation selector
	"refs/heads/maㅤin",            // Hangul filler (default ignorable, not Cf)
	"refs/heads/release./x",       // NTFS strips the trailing dot of a component
	"refs/heads/release/x.",       // ... of the last one too
	"refs/heads/release/x ",       // trailing space
	"refs/heads/ma‌in/../other",   // never a ref name anyway
}

// The policy alone, on every file system: a name that no listed ref has is not
// updated or deleted, and a name a file system may strip is refused on every
// command, creation included.
func TestRound2PolicyRefusesUnlistedAndAliasableNames(t *testing.T) {
	acc := store.RepoAccess{ProtectedRefs: []string{"refs/heads/main", "refs/heads/release/*"}}
	refs := []Ref{{Name: "refs/heads/main", ID: idA}, {Name: "refs/heads/release/x", ID: idA}}
	for _, name := range aliasNames {
		if CheckRefName(name) != nil {
			continue // not even a ref name: the wire refuses it first
		}
		for _, c := range []Command{
			{Old: idA, New: idB, Ref: name},    // update
			{Old: idA, New: ZeroID, Ref: name}, // delete
			{Old: ZeroID, New: idB, Ref: name}, // create
		} {
			d := &decision{req: &Request{Commands: []Command{c}}, why: []string{""}}
			refPolicy(acc, "refs/heads/main", refs, d, DefaultNamespaces)
			if d.why[0] == "" {
				t.Errorf("%+q (create=%v delete=%v) allowed", name, c.Create(), c.Delete())
			}
		}
	}
	// An update or delete of a name nobody lists is refused even when it is plain.
	for _, c := range []Command{{Old: idA, New: idB, Ref: "refs/heads/nothere"}, {Old: idA, New: ZeroID, Ref: "refs/heads/nothere"}} {
		d := &decision{req: &Request{Commands: []Command{c}}, why: []string{""}}
		refPolicy(acc, "refs/heads/main", refs, d, DefaultNamespaces)
		if !strings.Contains(d.why[0], "does not exist") {
			t.Errorf("update of an unlisted ref: %q", d.why[0])
		}
	}
	// The controls: the exact listed names, and a fresh ASCII creation, pass.
	for _, c := range []Command{
		{Old: idA, New: idB, Ref: "refs/heads/release/x"},
		{Old: ZeroID, New: idB, Ref: "refs/heads/fresh"},
	} {
		d := &decision{req: &Request{Commands: []Command{c}}, why: []string{""}}
		refPolicy(acc, "refs/heads/main", refs, d, DefaultNamespaces)
		if d.why[0] != "" {
			t.Errorf("control %+v refused: %q", c, d.why[0])
		}
	}
}

// On a file system that strips the names (REVIEW2_ROOT: an HFS+ volume), an
// update or a delete through an alias must leave protected main alone.
func TestRound2UpdateThroughUnlistedAliasHFS(t *testing.T) {
	root := os.Getenv("REVIEW2_ROOT")
	if root == "" {
		t.Skip("REVIEW2_ROOT unset: no HFS+ volume to try (TestRound2PolicyRefusesUnlistedAndAliasableNames runs everywhere)")
	}
	root, err := os.MkdirTemp(root, "r2-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	f := r2New(t, root)
	acc := fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}, ProtectedRefs: []string{"refs/heads/main"}}}
	p := f.pusher(acc)
	git(t, f.work, "", "checkout", "-q", "--orphan", "evil")
	evil := f.commit(t, "evil")
	pack := gitRaw(t, f.work, evil+"\n", "pack-objects", "--revs", "--stdout", "-q")
	for _, alias := range []string{"refs/heads/ma‌in", "refs/heads/main‍", "refs/heads/\xef\xbb\xbfmain", "refs/heads/MAIN"} {
		out := f.push(t, p, "bob", pack, cmdLine(f.base, evil, alias))
		if got := git(t, f.bare, "", "rev-parse", "refs/heads/main"); got == evil {
			t.Errorf("BYPASS: protected main rewritten through %+q: %q", alias, out)
			git(t, f.bare, "", "update-ref", "refs/heads/main", f.base)
		}
	}
	f.push(t, p, "bob", nil, cmdLine(f.base, ZeroID, "refs/heads/ma‌in"))
	if _, err := os.Lstat(filepath.Join(f.bare, "refs", "heads", "main")); err != nil {
		t.Errorf("BYPASS: protected current branch deleted through an alias: %v", err)
	}
}

func r2Pack(objs ...[]byte) []byte {
	pack := []byte("PACK")
	pack = binary.BigEndian.AppendUint32(pack, 2)
	pack = binary.BigEndian.AppendUint32(pack, uint32(len(objs)))
	for _, o := range objs {
		pack = append(pack, o...)
	}
	sum := sha1.Sum(pack)
	return append(pack, sum[:]...)
}

// refDeltaOf is a REF_DELTA entry whose delta stream is size bytes and announces
// a result of 0 bytes, against a base nobody has.
func refDeltaOf(i int, z []byte, size int) []byte {
	var id [20]byte
	binary.BigEndian.PutUint32(id[:], uint32(i+1))
	id[19] = 0xaa
	o := packHdr(7, uint64(size))
	o = append(o, id[:]...)
	return append(o, z...)
}

// The delta STREAM is charged to the one budget like every inflated byte: 40
// deltas of 16 MiB under a 16 MiB total are refused after the first.
func TestRound2DeltaStreamsAreCharged(t *testing.T) {
	const size = 16 << 20
	const n = 40
	f := srNew(t)
	z := deflate(make([]byte, size))
	var objs [][]byte
	for i := 0; i < n; i++ {
		objs = append(objs, refDeltaOf(i, z, size))
	}
	pack := r2Pack(objs...)
	lim := PackLimits{MaxBytes: 1 << 30, MaxObjects: 1000, MaxObjectBytes: size, MaxInflatedBytes: size}

	start := time.Now()
	total, err := scanPackTotal(bufio.NewReader(bytes.NewReader(pack[12:])), n, lim)
	if err == nil || !strings.Contains(err.Error(), "inflates to more than") {
		t.Fatalf("scanPack accepted %d MiB of delta streams under a %d MiB total: %v", n*size>>20, size>>20, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the refusal took %v: the total was checked after the inflating, not before", took)
	}
	if total > 2*size {
		t.Errorf("charged %d MiB before refusing", total>>20)
	}
	before := childrenMaxRSS()
	g := &GitObjects{Dir: f.bare}
	if _, err := g.Receive(t.Context(), bytes.NewReader(pack), lim); err == nil {
		t.Fatal("Receive accepted it")
	}
	if after := childrenMaxRSS(); after > before && after > 4*size {
		t.Errorf("a %d-byte pack made git hold %d MiB", len(pack), after>>20)
	}
}

// The total is checked BEFORE a stream is inflated: an object announcing more
// than what is left is refused without reading its bytes.
func TestRound2ChargeBeforeInflating(t *testing.T) {
	big := packHdr(3, 1<<20) // announces 1 MiB; its zlib stream never comes
	pack := r2Pack(big)
	lim := PackLimits{MaxObjectBytes: 1 << 20, MaxInflatedBytes: 1 << 10}
	_, err := scanPackTotal(bufio.NewReader(bytes.NewReader(pack[12:])), 1, lim)
	if err == nil || !strings.Contains(err.Error(), "inflates to more than") {
		t.Fatalf("got %v", err)
	}
}

// A pack whose charge is over what unpack-objects may hold goes to index-pack
// (which keeps the pack), a small one is unpacked to loose objects.
func TestRound2LargePackGoesToIndexPack(t *testing.T) {
	f := srNew(t)
	c := f.commit(t, "two")
	pack := gitRaw(t, f.work, c+"\n^"+f.base+"\n", "pack-objects", "--revs", "--stdout", "-q")
	for _, tc := range []struct {
		max       int64
		wantPacks bool
	}{{1, true}, {1 << 20, false}} {
		g := &GitObjects{Dir: f.bare, UnpackMaxBytes: tc.max}
		in, err := g.Receive(t.Context(), bytes.NewReader(pack), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
		if err != nil {
			t.Fatal(err)
		}
		ents, _ := os.ReadDir(filepath.Join(in.(*incoming).dir, "pack"))
		if has := len(ents) > 0; has != tc.wantPacks {
			t.Errorf("UnpackMaxBytes %d: pack files kept = %v, want %v", tc.max, has, tc.wantPacks)
		}
		in.Abort()
	}
}

// A refused push whose client sent its pack and waits for the report with the
// connection open is answered, not left waiting for EOF.
func TestRound2RefusedPushWithPackAnswers(t *testing.T) {
	f := srNew(t)
	p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})
	c2 := f.commit(t, "two")
	pack := gitRaw(t, f.work, c2+"\n", "pack-objects", "--revs", "--stdout", "-q")
	pr, pw := io.Pipe()
	go func() {
		pw.Write([]byte(request("report-status", cmdLine(ZeroID, c2, "refs/replace/"+c2))))
		pw.Write(pack) // and the client now waits for the report, connection open
	}()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- p.Serve(t.Context(), aliceR, "bob", pr, &out) }()
	select {
	case err := <-done:
		if err != nil || !strings.Contains(out.String(), "namespace not accepted") {
			t.Errorf("err=%v out=%q", err, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Error("HANG: the refused push has no answer 5 s after the whole pack was sent")
	}
	pw.Close()
}

// A refused push whose client never finishes the pack is let go at the scan
// deadline, not after DefaultMaxPackBytes or the request timeout.
func TestRound2DrainIsBoundedInTime(t *testing.T) {
	f := srNew(t)
	p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})
	p.Limits.ScanTimeout = 300 * time.Millisecond
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() {
		pw.Write([]byte(request("report-status", cmdLine(ZeroID, idB, "refs/replace/x"))))
		pw.Write([]byte("PACK\x00\x00\x00\x02\x00\x00\x00\x05")) // five objects promised, none sent
	}()
	var out bytes.Buffer
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- p.Serve(t.Context(), aliceR, "bob", pr, &out) }()
	select {
	case <-done:
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("answered after %v", took)
		}
	case <-time.After(10 * time.Second):
		t.Error("HANG: a stalled pack of a refused push holds the session")
	}
}

// The scan has a deadline of its own.
func TestRound2ScanDeadline(t *testing.T) {
	f := srNew(t)
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte("PACK\x00\x00\x00\x02\x00\x00\x00\x05"))
	g := &GitObjects{Dir: f.bare}
	start := time.Now()
	_, err := g.Receive(t.Context(), pr, PackLimits{MaxBytes: 1 << 20, MaxObjects: 100, Timeout: 300 * time.Millisecond})
	if r, ok := err.(*Refused); !ok || r.Msg != "pack not received in time" || time.Since(start) > 3*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

// A killed update-ref leaves no lock: the transaction is not the request's to
// cancel, and the request's context ending changes nothing once it has begun.
func TestRound2CancelledUpdateLeavesNoLocks(t *testing.T) {
	f := srNew(t)
	g := &GitObjects{Dir: f.bare}
	for try := 0; try < 60; try++ {
		var ups []Update
		for i := 0; i < 100; i++ {
			ups = append(ups, Update{Ref: fmt.Sprintf("refs/heads/k%d-%d", try, i), Old: ZeroID, New: f.base})
		}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { time.Sleep(time.Duration(2+try%20) * time.Millisecond); cancel() }()
		res := g.Update(ctx, ups, true)
		cancel()
		var locks []string
		filepath.WalkDir(f.bare, func(path string, d os.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(path, ".lock") {
				locks = append(locks, path)
			}
			return nil
		})
		made := 0
		if out := git(t, f.bare, "", "for-each-ref", fmt.Sprintf("refs/heads/k%d-*", try)); out != "" {
			made = strings.Count(out, "\n") + 1
		}
		if len(locks) > 0 {
			t.Fatalf("try %d: %d lock files left (%s)", try, len(locks), locks[0])
		}
		if res[0] == "" && made != 100 || res[0] != "" && made != 0 {
			t.Fatalf("try %d: result %q but %d refs exist (atomic)", try, res[0], made)
		}
	}
}

// Locks a killed git left are removed under the repository lock, and only then.
func TestRound2StaleLocksCleared(t *testing.T) {
	old := lockSettle
	lockSettle = 0
	defer func() { lockSettle = old }()
	f := srNew(t)
	acc := fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}}
	p := f.pusher(acc)
	lock := filepath.Join(f.bare, "refs", "heads", "stale.lock")
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	pk := filepath.Join(f.bare, "packed-refs.lock")
	if err := os.WriteFile(pk, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A holder of the repository in this process keeps its locks.
	unlock, err := p.locks.Lock(t.Context(), aliceR.String())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- p.ClearStaleLocks() }() // waits for the holder
	select {
	case <-done:
		t.Fatal("cleared the locks of a repository this process holds")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	if n := <-done; n != 2 {
		t.Errorf("removed %d lock files, want 2", n)
	}
	// And before a push: the ref the dead git held is writable again.
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, f.work, "", "checkout", "-q", "-b", "stale")
	c := f.commit(t, "stale")
	pack := gitRaw(t, f.work, c+"\n^"+f.base+"\n", "pack-objects", "--revs", "--stdout", "-q")
	out := f.push(t, p, "bob", pack, cmdLine(ZeroID, c, "refs/heads/stale"))
	if f.ref(t, "refs/heads/stale") != c {
		t.Errorf("the push was refused by a stale lock: %q", out)
	}
}

// A tree entry named with a backslash is refused (core.protectNTFS), through
// both ingestion paths.
func TestRound2BackslashTreeNameRefused(t *testing.T) {
	f := srNew(t)
	blob := git(t, f.work, "x\n", "hash-object", "-w", "--stdin")
	tree := git(t, f.work, "100644 blob "+blob+"\ta\\..\\..\\x\n", "mktree")
	c := git(t, f.work, "", "commit-tree", "-m", "x", tree)
	ok := git(t, f.work, "100644 blob "+blob+"\ta-b\n", "mktree")
	cok := git(t, f.work, "", "commit-tree", "-m", "ok", ok)
	for _, unpack := range []uint32{100, 1} {
		p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})
		p.Objects = func(dir string) Objects { return &GitObjects{Dir: dir, UnpackLimit: unpack} }
		pack := gitRaw(t, f.work, c+"\n", "pack-objects", "--revs", "--stdout", "-q")
		ref := fmt.Sprintf("refs/heads/bs-%d", unpack)
		out := f.push(t, p, "bob", pack, cmdLine(ZeroID, c, ref))
		if f.ref(t, ref) != "" || !strings.Contains(out, "pack rejected") {
			t.Errorf("unpackLimit %d: a backslash tree name was accepted: %q", unpack, out)
		}
		pack = gitRaw(t, f.work, cok+"\n", "pack-objects", "--revs", "--stdout", "-q")
		ref = fmt.Sprintf("refs/heads/ok-%d", unpack)
		out = f.push(t, p, "bob", pack, cmdLine(ZeroID, cok, ref))
		if f.ref(t, ref) != cok {
			t.Errorf("unpackLimit %d: the control was refused: %q", unpack, out)
		}
	}
}

func fdCount(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Skip("no /dev/fd")
	}
	return len(ents)
}

// A session killed in the middle of a push leaves no goroutine and no file
// descriptor behind.
func TestRound2KilledSessionLeaksNothing(t *testing.T) {
	f := srNew(t)
	c2 := f.commit(t, "two")
	pack := gitRaw(t, f.work, c2+"\n^"+f.base+"\n", "pack-objects", "--revs", "--stdout", "-q")
	p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})
	p.Limits.ScanTimeout = 5 * time.Second
	one := func(cut int, cancelFirst bool) {
		pr, pw := io.Pipe()
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			pw.Write([]byte(request("report-status", cmdLine(ZeroID, c2, "refs/heads/leak"))))
			pw.Write(pack[:cut]) // the rest never comes
		}()
		done := make(chan struct{})
		go func() { p.Serve(ctx, aliceR, "bob", pr, io.Discard); close(done) }()
		time.Sleep(30 * time.Millisecond)
		if cancelFirst {
			cancel()
		}
		pw.Close() // the transport ends with the session
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("a killed session did not end")
		}
	}
	one(len(pack)/2, true) // warm up: lazily started runtime goroutines, the first fds
	settle := func() (int, int) {
		var g, fd int
		for i := 0; i < 50; i++ {
			runtime.GC()
			g, fd = runtime.NumGoroutine(), fdCount(t)
			time.Sleep(40 * time.Millisecond)
			if g2, fd2 := runtime.NumGoroutine(), fdCount(t); g2 == g && fd2 == fd {
				break
			}
		}
		return g, fd
	}
	g0, fd0 := settle()
	for i := 0; i < 20; i++ {
		one(12+i*(len(pack)-12)/20, i%2 == 0)
	}
	g1, fd1 := settle()
	t.Logf("goroutines %d -> %d, fds %d -> %d", g0, g1, fd0, fd1)
	if g1 > g0+2 {
		buf := make([]byte, 1<<16)
		t.Errorf("goroutines leaked: %d -> %d\n%s", g0, g1, buf[:runtime.Stack(buf, true)])
	}
	if fd1 > fd0+2 {
		t.Errorf("file descriptors leaked: %d -> %d", fd0, fd1)
	}
}
