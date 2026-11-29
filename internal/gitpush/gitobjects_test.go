// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-vcs/forge/internal/gitrepo"
	"github.com/go-vcs/forge/internal/store"
)

func git(t *testing.T, dir, stdin string, args ...string) string {
	t.Helper()
	return strings.TrimSpace(string(gitRaw(t, dir, stdin, args...)))
}

// gitRaw returns git's stdout untouched (a pack may end in a whitespace byte).
func gitRaw(t *testing.T, dir, stdin string, args ...string) []byte {
	t.Helper()
	c := exec.CommandContext(t.Context(), "git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@x", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@x")
	c.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, errb.String())
	}
	return out.Bytes()
}

// fixture is a bare repository with one commit on main, and a work clone able
// to produce packs for further commits.
type fixture struct {
	bare, work string
	base       string // the commit on main
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{bare: filepath.Join(root, "bare.git"), work: filepath.Join(root, "work")}
	git(t, root, "", "init", "-q", "--bare", "-b", "main", f.bare)
	git(t, root, "", "init", "-q", "-b", "main", f.work)
	f.base = f.commit(t, "one")
	git(t, f.work, "", "push", "-q", f.bare, "main")
	return f
}

func (f *fixture) commit(t *testing.T, name string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.work, name), []byte(name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, f.work, "", "add", name)
	git(t, f.work, "", "commit", "-q", "-m", name)
	return git(t, f.work, "", "rev-parse", "HEAD")
}

// pack returns the pack that carries new and what it needs beyond old.
func (f *fixture) pack(t *testing.T, new, old string) []byte {
	t.Helper()
	in := new + "\n"
	if old != "" {
		in += "^" + old + "\n"
	}
	return gitRaw(t, f.work, in, "pack-objects", "--revs", "--stdout", "--thin", "-q")
}

func (f *fixture) incomingDirs(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(f.bare, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), incomingPrefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

func (f *fixture) has(t *testing.T, id string) bool {
	t.Helper()
	c := exec.Command("git", "-C", f.bare, "cat-file", "-e", id)
	return c.Run() == nil
}

func (f *fixture) ref(t *testing.T, name string) string {
	t.Helper()
	c := exec.Command("git", "-C", f.bare, "rev-parse", "-q", "--verify", name)
	out, _ := c.Output()
	return strings.TrimSpace(string(out))
}

func TestReceiveRefusesAndLeavesNothing(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	hdr := func(version, n uint32) []byte {
		b := []byte("PACK")
		b = binary.BigEndian.AppendUint32(b, version)
		return binary.BigEndian.AppendUint32(b, n)
	}
	cases := []struct {
		name string
		pack []byte
		lim  PackLimits
		want string
	}{
		{"truncated mid-object", good[:len(good)/2], PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "bad zlib stream"},
		{"truncated before the trailer", good[:len(good)-5], PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "pack truncated"},
		{"truncated header", good[:7], PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "truncated before its header"},
		{"empty", nil, PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "truncated before its header"},
		{"not a pack", []byte("hello, this is not a pack at all"), PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "no pack follows"},
		{"bad version", hdr(9, 1), PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "unsupported pack version 9"},
		{"too many objects", hdr(2, 5000), PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "5000 objects, the limit is 1000"},
		{"too many bytes", good, PackLimits{MaxBytes: int64(len(good) - 1), MaxObjects: 1000}, "byte limit"},
		{"corrupt body", append(append([]byte{}, good[:20]...), bytes.Repeat([]byte{0xff}, len(good)-20)...), PackLimits{MaxBytes: 1 << 20, MaxObjects: 1000}, "malformed pack"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := &GitObjects{Dir: f.bare}
			in, err := g.Receive(t.Context(), bytes.NewReader(c.pack), c.lim)
			if err == nil {
				in.Abort()
				t.Fatal("a refusable pack was accepted")
			}
			var rf *Refused
			if !asRefused(err, &rf) || !strings.Contains(rf.Msg, c.want) {
				t.Fatalf("err = %v, want a refusal saying %q", err, c.want)
			}
			if d := f.incomingDirs(t); len(d) != 0 {
				t.Errorf("quarantine left behind: %v", d)
			}
			if f.has(t, next) {
				t.Error("an object of the refused pack is visible")
			}
		})
	}
}

func asRefused(err error, out **Refused) bool {
	r, ok := err.(*Refused)
	if ok {
		*out = r
	}
	return ok
}

func TestReceiveAcceptsExactlyTheLimit(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	g := &GitObjects{Dir: f.bare}
	in, err := g.Receive(t.Context(), bytes.NewReader(good), PackLimits{MaxBytes: int64(len(good)), MaxObjects: 3})
	if err != nil {
		t.Fatalf("a pack of exactly MaxBytes bytes and MaxObjects objects was refused: %v", err)
	}
	in.Abort()
}

func TestReceiveKeepsAPackLargerThanTheUnpackLimit(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	g := &GitObjects{Dir: f.bare, UnpackLimit: 1}
	in, err := g.Receive(t.Context(), bytes.NewReader(good), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Abort()
	if err := in.Connected(t.Context(), []string{next}); err != nil {
		t.Fatal(err)
	}
	if err := in.Commit(); err != nil {
		t.Fatal(err)
	}
	if !f.has(t, next) {
		t.Fatal("the committed object is not visible")
	}
	packs, _ := filepath.Glob(filepath.Join(f.bare, "objects", "pack", "*.pack"))
	idx, _ := filepath.Glob(filepath.Join(f.bare, "objects", "pack", "*.idx"))
	if len(packs) != 1 || len(idx) != 1 {
		t.Errorf("packs %v, indexes %v: the received pack was not kept as a pack", packs, idx)
	}
	if d := f.incomingDirs(t); len(d) != 0 {
		t.Errorf("quarantine left behind: %v", d)
	}
}

func TestQuarantineIsInvisibleUntilCommit(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	g := &GitObjects{Dir: f.bare}
	in, err := g.Receive(t.Context(), bytes.NewReader(f.pack(t, next, f.base)), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	if f.has(t, next) {
		t.Fatal("objects are visible before Commit")
	}
	if ty, err := in.Type(t.Context(), next); err != nil || ty != "commit" {
		t.Fatalf("Type = %q, %v", ty, err)
	}
	if ok, err := in.IsAncestor(t.Context(), f.base, next); err != nil || !ok {
		t.Fatalf("IsAncestor(base, next) = %v, %v", ok, err)
	}
	if ok, err := in.IsAncestor(t.Context(), next, f.base); err != nil || ok {
		t.Fatalf("IsAncestor(next, base) = %v, %v", ok, err)
	}
	in.Abort()
	in.Abort() // twice is allowed
	if f.has(t, next) || len(f.incomingDirs(t)) != 0 {
		t.Fatal("Abort left objects or a quarantine")
	}
}

func TestConnectivityRefusesAMissingParent(t *testing.T) {
	f := newFixture(t)
	mid := f.commit(t, "two")
	tip := f.commit(t, "three")
	// a pack with only the tip: its parent mid is neither in the pack nor in the repository
	only := gitRaw(t, f.work, tip+"\n", "pack-objects", "--stdout", "-q")
	g := &GitObjects{Dir: f.bare, UnpackLimit: 1000}
	// Without fsck the pack is stored and the connectivity check refuses it; with
	// it (the default), git's strict unpack already refuses the broken link.
	if _, err := (&GitObjects{Dir: f.bare, UnpackLimit: 1000}).Receive(t.Context(), bytes.NewReader(only), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100}); err == nil {
		t.Error("strict receive stored a commit whose parent is missing")
	}
	g.SkipFsck = true
	in, err := g.Receive(t.Context(), bytes.NewReader(only), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Abort()
	if err := in.Connected(t.Context(), []string{tip}); err == nil {
		t.Fatalf("a commit whose parent %s is missing was judged connected", mid)
	}
}

func TestUpdateIsACompareAndSwap(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	other := f.commit(t, "three")
	pack := f.pack(t, other, f.base)
	g := &GitObjects{Dir: f.bare}
	in, err := g.Receive(t.Context(), bytes.NewReader(pack), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Commit(); err != nil {
		t.Fatal(err)
	}
	// the client thinks main is at next, but it is at base: refused, nothing moved
	res := g.Update(t.Context(), []Update{{Ref: "refs/heads/main", Old: next, New: other}}, false)
	if len(res) != 1 || res[0] == "" {
		t.Fatalf("a stale Old was accepted: %q", res)
	}
	if got := f.ref(t, "refs/heads/main"); got != f.base {
		t.Fatalf("main = %s after a refused update, want %s", got, f.base)
	}
	// creating a ref that exists is a stale create
	res = g.Update(t.Context(), []Update{{Ref: "refs/heads/main", Old: ZeroID, New: other}}, false)
	if res[0] == "" {
		t.Fatal("creating an existing ref was accepted")
	}
	// the right Old goes through
	res = g.Update(t.Context(), []Update{{Ref: "refs/heads/main", Old: f.base, New: other}}, false)
	if res[0] != "" || f.ref(t, "refs/heads/main") != other {
		t.Fatalf("res = %q, main = %s", res, f.ref(t, "refs/heads/main"))
	}
	// deleting with the wrong Old is refused, with the right one it goes
	if res = g.Update(t.Context(), []Update{{Ref: "refs/heads/main", Old: f.base, New: ZeroID}}, false); res[0] == "" {
		t.Fatal("a stale delete was accepted")
	}
	if res = g.Update(t.Context(), []Update{{Ref: "refs/heads/main", Old: other, New: ZeroID}}, false); res[0] != "" || f.ref(t, "refs/heads/main") != "" {
		t.Fatalf("delete: res = %q", res)
	}
}

func TestUpdateAtomicAppliesAllOrNone(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	g := &GitObjects{Dir: f.bare}
	in, err := g.Receive(t.Context(), bytes.NewReader(f.pack(t, next, f.base)), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Commit(); err != nil {
		t.Fatal(err)
	}
	res := g.Update(t.Context(), []Update{
		{Ref: "refs/heads/a", Old: ZeroID, New: next},
		{Ref: "refs/heads/main", Old: next, New: next}, // stale: main is at base
	}, true)
	if res[0] == "" && res[1] == "" {
		t.Fatalf("an atomic update with a stale command succeeded: %q", res)
	}
	if f.ref(t, "refs/heads/a") != "" {
		t.Fatal("an atomic push moved one ref although another was refused")
	}
	res = g.Update(t.Context(), []Update{
		{Ref: "refs/heads/a", Old: ZeroID, New: next},
		{Ref: "refs/heads/main", Old: f.base, New: next},
	}, true)
	if res[0] != "" || res[1] != "" || f.ref(t, "refs/heads/a") != next || f.ref(t, "refs/heads/main") != next {
		t.Fatalf("res = %q", res)
	}
}

// TestConcurrentPushesToOneRef is the chaos case: many pushes race on one ref
// from the same base. Exactly one wins, every other is refused cleanly, the ref
// holds the winner and no quarantine survives.
func TestConcurrentPushesToOneRef(t *testing.T) {
	f := newFixture(t)
	const n = 8
	tips := make([]string, n)
	packs := make([][]byte, n)
	for i := range n {
		git(t, f.work, "", "checkout", "-q", "-B", "side", f.base)
		tips[i] = f.commit(t, "c"+string(rune('a'+i)))
		packs[i] = f.pack(t, tips[i], f.base)
	}
	acc := store.RepoAccess{Owner: "alice"}
	p := &Pusher{Access: fakeAccess{acc: acc}}
	name := gitrepo.Name{Owner: "alice", Repo: "r"}
	var wg sync.WaitGroup
	reps := make([]*Report, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g := &GitObjects{Dir: f.bare}
			req := &Request{Commands: []Command{{Ref: "refs/heads/main", Old: f.base, New: tips[i]}}, WantsPack: true}
			reps[i], errs[i] = p.apply(t.Context(), name, "alice", g, acc, "refs/heads/main", []Ref{{Name: "refs/heads/main", ID: f.base}}, req, bytes.NewReader(packs[i]), Limits{}.withDefaults())
		}()
	}
	wg.Wait()
	winners := 0
	winner := ""
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("push %d: %v", i, errs[i])
		}
		if reps[i].Results[0].Err == "" {
			winners++
			winner = tips[i]
		}
	}
	if winners != 1 {
		t.Fatalf("%d pushes won the same ref, want exactly 1", winners)
	}
	if got := f.ref(t, "refs/heads/main"); got != winner {
		t.Fatalf("main = %s, want the winner %s", got, winner)
	}
	if d := f.incomingDirs(t); len(d) != 0 {
		t.Errorf("quarantines left behind: %v", d)
	}
	if p.locks.Held() != 0 {
		t.Errorf("%d locks left held", p.locks.Held())
	}
}

func TestInterruptedPushLeavesNothing(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	// a client that stalls after half the pack, then the session ends
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	pr, pw := pipeWith(good[:len(good)/2])
	defer pw.Close()
	g := &GitObjects{Dir: f.bare}
	start := time.Now()
	_, err := g.Receive(ctx, pr, PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err == nil {
		t.Fatal("a stalled pack was accepted")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("Receive took %v to give way to its context", time.Since(start))
	}
	if d := f.incomingDirs(t); len(d) != 0 {
		t.Errorf("quarantine left behind: %v", d)
	}
	if f.has(t, next) || f.ref(t, "refs/heads/main") != f.base {
		t.Error("an interrupted push changed the repository")
	}
}

func TestStaleQuarantineIsSwept(t *testing.T) {
	f := newFixture(t)
	old := filepath.Join(f.bare, "objects", incomingPrefix+"crashed")
	fresh := filepath.Join(f.bare, "objects", incomingPrefix+"live")
	for _, d := range []string{old, fresh} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	(&GitObjects{Dir: f.bare}).sweep()
	if _, err := os.Stat(old); err == nil {
		t.Error("a quarantine older than StaleAfter survived")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a recent quarantine, perhaps of a live push, was removed")
	}
}

// gitprotocol-pack: a create or update needs a pack even when the server has
// every object; the client then sends an empty one.
func TestReceiveAcceptsAnEmptyPack(t *testing.T) {
	f := newFixture(t)
	empty := gitRaw(t, f.work, "", "pack-objects", "--stdout", "-q")
	g := &GitObjects{Dir: f.bare}
	in, err := g.Receive(t.Context(), bytes.NewReader(empty), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatalf("an empty pack was refused: %v", err)
	}
	defer in.Abort()
	if err := in.Connected(t.Context(), []string{f.base}); err != nil {
		t.Fatalf("a tip already in the repository is not connected: %v", err)
	}
	if err := in.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestRefsAndHead(t *testing.T) {
	f := newFixture(t)
	g := &GitObjects{Dir: f.bare}
	refs, head, err := g.Refs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if head != "refs/heads/main" || len(refs) != 1 || refs[0].Name != "refs/heads/main" || refs[0].ID != f.base {
		t.Fatalf("refs = %v, head = %q", refs, head)
	}
}
