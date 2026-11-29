// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

// Regression tests for round 3 of the security review of go-vcs/forge#26 (head
// 6311aa5): each is a reproduction of the review (zz_review3_test.go there) that
// FAILED before the fix, ported into the suite.

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-vcs/forge/internal/store"
)

func r3DirBytes(dir string) (n int64) {
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// r3StoreBases stores count blobs of size random bytes in the repository: what
// earlier pushes, each within its budget, left there.
func r3StoreBases(t testing.TB, bare string, count, size int) [][20]byte {
	t.Helper()
	rnd := rand.New(rand.NewSource(3))
	tmp := filepath.Join(t.TempDir(), "base")
	var ids [][20]byte
	for i := 0; i < count; i++ {
		b := make([]byte, size)
		rnd.Read(b)
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			t.Fatal(err)
		}
		out := detGit(t, bare, nil, "hash-object", "-w", tmp)
		var id [20]byte
		if _, err := hex.Decode(id[:], bytes.TrimSpace(out)); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// r3ThinPack is one REF_DELTA per base ("the base is size bytes, the result is 2
// bytes: insert them") and fillers blobs so that the pack goes to index-pack.
func r3ThinPack(ids [][20]byte, size, fillers int) []byte {
	var objs [][]byte
	for i, id := range ids {
		delta := append(append(uvarint(uint64(size)), uvarint(2)...), 2, 'r', byte(i))
		o := append(packHdr(7, uint64(len(delta))), id[:]...)
		objs = append(objs, append(o, deflate(delta)...))
	}
	for i := 0; i < fillers; i++ {
		p := []byte{'f', byte(i), byte(i >> 8)}
		objs = append(objs, append(packHdr(3, uint64(len(p))), deflate(p)...))
	}
	return r2Pack(objs...)
}

func r3Access() fakeAccess {
	return fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}}
}

// HIGH: a thin pack names bases the repository holds; git index-pack --fix-thin
// (gitformat-pack, REF_DELTA; builtin/index-pack.c) reads every base whole and
// appends a copy to the pack it keeps. A 1636-byte push charged 380 bytes of a
// 1 MiB budget, was accepted and grew the repository by 128 MiB. The bases are
// charged now, from the repository's own sizes, before git runs.
func TestRound3ThinBasesAreCharged(t *testing.T) {
	const baseSize = 16 << 20
	const bases = 8
	f := srNew(t)
	ids := r3StoreBases(t, f.bare, bases, baseSize)
	pack := r3ThinPack(ids, baseSize, 100)
	lim := Limits{MaxObjectBytes: baseSize, MaxInflatedBytes: 1 << 20, MaxPackBytes: 1 << 20}

	p := f.pusher(r3Access())
	p.Limits = lim
	before := r3DirBytes(filepath.Join(f.bare, "objects"))
	out := f.push(t, p, "bob", pack, cmdLine(ZeroID, f.base, "refs/heads/thin"))
	grew := r3DirBytes(filepath.Join(f.bare, "objects")) - before
	if strings.Contains(out, "ok refs/heads/thin") || f.ref(t, "refs/heads/thin") != "" {
		t.Errorf("a %d-byte thin pack over %d MiB of bases was accepted under a %d MiB budget: %q", len(pack), bases*baseSize>>20, lim.MaxInflatedBytes>>20, out)
	}
	if !strings.Contains(out, "thin pack's base") {
		t.Errorf("the refusal does not name the bases: %q", out)
	}
	if grew > lim.MaxInflatedBytes {
		t.Errorf("the repository grew by %d bytes under a budget of %d", grew, lim.MaxInflatedBytes)
	}
}

// The control: a thin pack whose bases fit the budget lands, and the bases are
// charged twice (read, then appended) -- 100 KiB of base is 200 KiB of 1 MiB.
func TestRound3ThinPackWithinBudgetLands(t *testing.T) {
	const baseSize = 100 << 10
	f := srNew(t)
	ids := r3StoreBases(t, f.bare, 2, baseSize)
	pack := r3ThinPack(ids, baseSize, 100)
	p := f.pusher(r3Access())
	p.Limits = Limits{MaxObjectBytes: 1 << 20, MaxInflatedBytes: 1 << 20, MaxPackBytes: 1 << 20}
	out := f.push(t, p, "bob", pack, cmdLine(ZeroID, f.base, "refs/heads/thin"))
	if !strings.Contains(out, "ok refs/heads/thin") {
		t.Errorf("a thin pack within the budget was refused: %q", out)
	}
	lim := PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000, MaxObjectBytes: 1 << 20, MaxInflatedBytes: 1 << 20}
	bud, got, err := scanPackBases(bufio.NewReader(bytes.NewReader(pack[12:])), uint32(2+100), lim)
	if err != nil || len(got) != 2 {
		t.Fatalf("scan: bases %d, err %v", len(got), err)
	}
	before := bud.spent
	if err := chargeThinBases(t.Context(), &GitObjects{Dir: f.bare}, nil, bud, got); err != nil {
		t.Fatal(err)
	}
	if d := bud.spent - before; d != 2*2*baseSize {
		t.Errorf("the bases were charged %d bytes, want %d (twice each)", d, 2*2*baseSize)
	}
}

// The same base named by many deltas is charged once: git reads it once.
func TestRound3ThinBaseNamedTwiceIsChargedOnce(t *testing.T) {
	const baseSize = 100 << 10
	f := srNew(t)
	ids := r3StoreBases(t, f.bare, 1, baseSize)
	pack := r3ThinPack([][20]byte{ids[0], ids[0], ids[0]}, baseSize, 0)
	lim := PackLimits{MaxBytes: 1 << 20, MaxObjects: 10, MaxObjectBytes: 1 << 20, MaxInflatedBytes: 1 << 20}
	bud, got, err := scanPackBases(bufio.NewReader(bytes.NewReader(pack[12:])), 3, lim)
	if err != nil || len(got) != 1 {
		t.Fatalf("scan: bases %d, err %v", len(got), err)
	}
	before := bud.spent
	if err := chargeThinBases(t.Context(), &GitObjects{Dir: f.bare}, nil, bud, got); err != nil {
		t.Fatal(err)
	}
	if d := bud.spent - before; d != 2*baseSize {
		t.Errorf("charged %d, want %d", d, 2*baseSize)
	}
}

// What the pack names that the repository does not hold costs nothing here (git
// refuses a missing base itself), and what git answers is read as a stream.
func TestRound3ThinBaseSizeAnswers(t *testing.T) {
	b := &budget{limit: 1000}
	w := &baseSizes{b: b}
	w.Write([]byte("aaaa missing\nbbbb blob 100\ncc"))
	w.Write([]byte("cc commit 50\n"))
	if w.err != nil || w.finish() != nil || b.spent != 300 {
		t.Errorf("spent %d, err %v", b.spent, w.err)
	}
	for _, bad := range []string{"garbage\n", "a blob x\n", "a blob 99999999999999999999\n", "a blob 5000\n", strings.Repeat("x", 300) + "\n"} {
		w := &baseSizes{b: &budget{limit: 1000}}
		n, err := w.Write([]byte(bad))
		if err != nil || n != len(bad) || w.err == nil {
			t.Errorf("%.20q: write=(%d,%v) err=%v", bad, n, err, w.err)
		}
	}
}

// r3Commit is a commit over the tree git mktree makes of lines.
func r3Commit(t *testing.T, f *srFix, lines string) string {
	t.Helper()
	tree := git(t, f.work, lines, "mktree")
	return git(t, f.work, "", "commit-tree", "-m", "x", tree)
}

func r3TreeEntry(mode, name string) []byte {
	return append(append([]byte(mode+" "+name), 0), make([]byte, 20)...)
}

// LOW/MEDIUM: checkTreeStream read names with a 4096-byte ReadSlice: a name that
// did not fit ended the check of the tree WITHOUT a verdict, and every later
// entry of that tree went unread.
func TestRound3BackslashCheckSeesPastALongName(t *testing.T) {
	for _, n := range []int{4095, 4096, 5000, 70000} {
		tree := append(r3TreeEntry("100644", strings.Repeat("A", n)), r3TreeEntry("100644", `a\..\..\x`)...)
		stream := fmt.Sprintf("%040d tree %d\n%s\n", 0, len(tree), tree)
		if err := checkTreeStream(bufio.NewReader(strings.NewReader(stream))); err == nil {
			t.Errorf("the backslash entry after a %d-byte name is not refused", n)
		}
		// ... and a backslash INSIDE the long name
		tree = r3TreeEntry("100644", strings.Repeat("A", n)+`\x`)
		stream = fmt.Sprintf("%040d tree %d\n%s\n", 0, len(tree), tree)
		if err := checkTreeStream(bufio.NewReader(strings.NewReader(stream))); err == nil {
			t.Errorf("the backslash inside a %d-byte name is not refused", n)
		}
		// a long clean name is accepted
		tree = append(r3TreeEntry("100644", strings.Repeat("A", n)), r3TreeEntry("100644", "ok")...)
		stream = fmt.Sprintf("%040d tree %d\n%s\n", 0, len(tree), tree)
		if err := checkTreeStream(bufio.NewReader(strings.NewReader(stream))); err != nil {
			t.Errorf("a clean tree with a %d-byte name was refused: %v", n, err)
		}
	}
	// A mode that fills the buffer is no tree entry: fail closed.
	tree := []byte(strings.Repeat("1", 5000) + " x\x00" + strings.Repeat("\x00", 20))
	stream := fmt.Sprintf("%040d tree %d\n%s\n", 0, len(tree), tree)
	if err := checkTreeStream(bufio.NewReader(strings.NewReader(stream))); err == nil {
		t.Error("a 5000-byte mode was passed")
	}
}

// End to end, with the git that is installed: the push does not land.
func TestRound3BackslashPushAfterALongName(t *testing.T) {
	f := srNew(t)
	p := f.pusher(r3Access())
	p.Objects = func(dir string) Objects { return &GitObjects{Dir: dir, UnpackLimit: 1} }
	blob := git(t, f.work, "x\n", "hash-object", "-w", "--stdin")
	for _, n := range []int{1, 4096, 5000} {
		c := r3Commit(t, f, "100644 blob "+blob+"\t"+strings.Repeat("A", n)+"\n100644 blob "+blob+"\ta\\..\\..\\x\n")
		pack := gitRaw(t, f.work, c+"\n", "pack-objects", "--revs", "--stdout", "-q")
		ref := fmt.Sprintf("refs/heads/long%d", n)
		out := f.push(t, p, "bob", pack, cmdLine(ZeroID, c, ref))
		if f.ref(t, ref) == c {
			t.Errorf("a tree with the entry a\\..\\..\\x was stored (after a %d-byte name): %q", n, out)
		}
	}
}

// MEDIUM: git holds refs/heads/main as the file refs/heads/main.lock while it
// updates it. CheckRefName refuses the byte suffix only: "main.LOCK" was accepted
// and on APFS IS that lock file, so the owner's push to main failed as "locked"
// and ClearStaleLocks left it. A name that folds to .lock is refused, and so is
// a component that does.
func TestRound3LockSuffixAliasIsRefused(t *testing.T) {
	f := srNew(t)
	acc := fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}, ProtectedRefs: []string{"refs/heads/main"}}}
	p := f.pusher(acc)
	for _, name := range []string{
		"refs/heads/main.LOCK", "refs/heads/main.Lock", "refs/heads/a.LoCk/b", "refs/heads/x/main.LOCK",
		"refs/tags/v1.LOCK", "refs/heads/main.l​ock",
	} {
		out := f.push(t, p, "bob", r2Pack(), cmdLine(ZeroID, f.base, name))
		if f.ref(t, name) != "" || !strings.Contains(out, "ng "+name) {
			t.Errorf("%+q was accepted: %q", name, out)
		}
	}
	for _, name := range []string{"refs/heads/locker", "refs/heads/lock", "refs/heads/a.locks", "refs/heads/dolock/x"} {
		if lockAlias(name) {
			t.Errorf("%q is not a lock file name", name)
		}
	}
	// The owner's fast-forward of main still lands.
	c2 := f.commit(t, "two")
	pack := gitRaw(t, f.work, c2+"\n^"+f.base+"\n", "pack-objects", "--revs", "--stdout", "-q")
	out := f.push(t, p, "alice", pack, cmdLine(f.base, c2, "refs/heads/main"))
	if f.ref(t, "refs/heads/main") != c2 {
		t.Errorf("the owner's fast-forward of main: %q", out)
	}
}

// An existing ref with such a name can still be deleted (nothing else could ever
// remove it), but not moved.
func TestRound3LockAliasRefCanOnlyBeDeleted(t *testing.T) {
	refs := []Ref{{Name: "refs/heads/old.LOCK", ID: idA}}
	for _, c := range []struct {
		cmd  Command
		deny bool
	}{
		{Command{Old: idA, New: ZeroID, Ref: "refs/heads/old.LOCK"}, false},
		{Command{Old: idA, New: idB, Ref: "refs/heads/old.LOCK"}, true},
	} {
		d := &decision{req: &Request{Commands: []Command{c.cmd}}, why: []string{""}}
		refPolicy(store.RepoAccess{}, "refs/heads/main", refs, d, DefaultNamespaces)
		if (d.why[0] != "") != c.deny {
			t.Errorf("%+v: refPolicy = %q", c.cmd, d.why[0])
		}
	}
}

// r3ManyBlobs is a pack of n distinct 8-byte blobs.
func r3ManyBlobs(n int) []byte {
	var body, z bytes.Buffer
	w, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed)
	hdr := packHdr(3, 8)
	var p [8]byte
	for i := 0; i < n; i++ {
		p[0], p[1], p[2], p[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
		z.Reset()
		w.Reset(&z)
		w.Write(p[:])
		w.Close()
		body.Write(hdr)
		body.Write(z.Bytes())
	}
	pk := []byte("PACK\x00\x00\x00\x02")
	pk = append(pk, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	pk = append(pk, body.Bytes()...)
	sum := sha1.Sum(pk)
	return append(pk, sum[:]...)
}

// What the FORGE process itself holds for a push at the default object count: a
// million objects charged 7 MiB made it hold 166 MiB (the listing of the whole
// quarantine in memory, a 40 KiB zlib window allocated per object).
func TestRound3ForgeHeapDoesNotGrowWithObjectCount(t *testing.T) {
	n := 1_000_000
	if testing.Short() {
		n = 200_000
	}
	f := srNew(t)
	pack := r3ManyBlobs(n)
	lim := PackLimits{MaxBytes: DefaultMaxPackBytes, MaxObjects: DefaultMaxObjects, MaxObjectBytes: DefaultMaxObjectBytes, MaxInflatedBytes: DefaultMaxInflatedBytes}
	g := &GitObjects{Dir: f.bare}
	runtime.GC()
	var m0 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}
	}()
	in, err := g.Receive(t.Context(), bytes.NewReader(pack), lim)
	close(stop)
	wg.Wait()
	var m1 runtime.MemStats
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatal(err)
	}
	in.Abort()
	over := int64(peak.Load()) - int64(m0.HeapAlloc)
	alloc := int64(m1.TotalAlloc - m0.TotalAlloc)
	t.Logf("%d objects: forge heap peaked %d MiB over its start, allocated %d MiB in all", n, over>>20, alloc>>20)
	if over > 48<<20 {
		t.Errorf("a pack of %d objects made the forge hold %d MiB (it was 166 MiB at 1,000,000)", n, over>>20)
	}
	// 71 MiB per million objects on a plain build (75 B per object); -race
	// allocates 2 GiB for the same work (its own shadow allocations), so no bound
	// there. The bound is about twice the measure: a zlib reader per object is
	// 7.7 GiB per million, 4 KiB of leak per object 4 GiB.
	if !raceBuild && alloc > int64(n)*160 {
		t.Errorf("a pack of %d objects made the forge allocate %d MiB, over %d B per object", n, alloc>>20, 160)
	}
}

// r3Measure runs f and returns how far the heap peaked over its start and what
// was allocated in all.
func r3Measure(f func()) (over, alloc int64) {
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}
	}()
	f()
	close(stop)
	wg.Wait()
	runtime.ReadMemStats(&m1)
	return int64(peak.Load()) - int64(m0.HeapAlloc), int64(m1.TotalAlloc - m0.TotalAlloc)
}

// r3ManyRefDeltas is a pack of n REF_DELTA entries naming n distinct bases.
func r3ManyRefDeltas(n int) []byte {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write([]byte{0, 0}) // a delta header
	zw.Close()
	var body bytes.Buffer
	for i := 0; i < n; i++ {
		var id [20]byte
		id[0], id[1], id[2], id[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
		body.WriteByte(0x72)
		body.Write(id[:])
		body.Write(z.Bytes())
	}
	body.Write(make([]byte, 20)) // the trailer
	return body.Bytes()
}

// What the forge retains for the list of bases (refBaseCost per entry) is no
// more than it charged: a million REF_DELTAs in a 30 MiB pack peaked the heap at
// 109 MiB, 109 B an entry, against the 96 charged.
func TestRound3RefBaseRetentionIsWhatIsCharged(t *testing.T) {
	n := 1_000_000
	if testing.Short() {
		n = 200_000
	}
	pack := r3ManyRefDeltas(n)
	lim := PackLimits{MaxInflatedBytes: 1 << 40, MaxObjectBytes: 1 << 30}
	var bases int
	var serr error
	over, _ := r3Measure(func() {
		_, b, err := scanPackBases(bufio.NewReaderSize(bytes.NewReader(pack), 64<<10), uint32(n), lim)
		bases, serr = len(b), err
		runtime.KeepAlive(b)
	})
	if serr != nil || bases != n {
		t.Fatalf("%d bases, err %v", bases, serr)
	}
	t.Logf("%d REF_DELTA bases: heap peaked %d MiB over its start (%d B an entry, charged %d)", n, over>>20, over/int64(n), refBaseCost)
	// the pack itself is already in memory at the start: only the scan's own growth is counted
	// (not under -race: its shadow memory and sampling inflate the heap it reads)
	if !raceBuild && over > int64(n)*refBaseCost {
		t.Errorf("the forge retained %d B per base, it charges %d", over/int64(n), refBaseCost)
	}
}

// The listing filter hands on the ids of trees only, whatever else is listed, and
// survives a reader that has gone.
func TestRound3TreeIDsFilter(t *testing.T) {
	in := "aaaa tree 5\nbbbb blob 7\ncccc tree 9\ndddd commit 1\neeee treeish 2\nffff tree 1"
	var out bytes.Buffer
	treeIDs(strings.NewReader(in), &out)
	if got := out.String(); got != "aaaa\ncccc\nffff\n" {
		t.Errorf("got %q", got)
	}
	treeIDs(strings.NewReader(strings.Repeat("a tree 1\n", 100000)), r3GoneWriter{}) // must return
}

type r3GoneWriter struct{}

func (r3GoneWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("gone") }
