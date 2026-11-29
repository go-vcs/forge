// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-vcs/forge/internal/gitrepo"
	"github.com/go-vcs/forge/internal/store"
)

var (
	idA = strings.Repeat("a", 40)
	idB = strings.Repeat("b", 40)
)

// fakeObjects is an Objects whose answers a test scripts.
type fakeObjects struct {
	recvErr   error
	recvRead  int64 // bytes of the pack to read
	types     map[string]string
	ancestor  bool
	ancErr    error
	connErr   error
	commitErr error
	updateMsg map[string]string // ref -> refusal

	listed    []Ref
	received  bool
	committed bool
	aborted   int
	updates   []Update
	atomic    bool
	tips      []string
}

func (f *fakeObjects) Refs(context.Context) ([]Ref, string, error) {
	return f.listed, "refs/heads/main", nil
}

// setListed makes Refs list refs: the refs a test's update and delete commands
// act on exist, as they do in a real repository (policy refuses the others).
func (f *fakeObjects) setListed(refs []Ref) { f.listed = refs }

// existingRefs lists the refs the non-create commands of req act on.
func existingRefs(req *Request) []Ref {
	var refs []Ref
	for _, c := range req.Commands {
		if !c.Create() {
			refs = append(refs, Ref{Name: c.Ref, ID: c.Old})
		}
	}
	return refs
}

func listFor(obj Objects, req *Request) []Ref {
	refs := existingRefs(req)
	if s, ok := obj.(interface{ setListed([]Ref) }); ok {
		s.setListed(refs)
	}
	return refs
}

func (f *fakeObjects) Receive(_ context.Context, pack io.Reader, _ PackLimits) (Incoming, error) {
	f.received = true
	if f.recvRead > 0 {
		io.CopyN(io.Discard, pack, f.recvRead)
	}
	if f.recvErr != nil {
		return nil, f.recvErr
	}
	return fakeIncoming{f}, nil
}

func (f *fakeObjects) Update(_ context.Context, ups []Update, atomic bool) []string {
	f.updates, f.atomic = ups, atomic
	out := make([]string, len(ups))
	for i, u := range ups {
		out[i] = f.updateMsg[u.Ref]
	}
	return out
}

type fakeIncoming struct{ f *fakeObjects }

func (i fakeIncoming) Connected(_ context.Context, tips []string) error {
	i.f.tips = tips
	return i.f.connErr
}

func (i fakeIncoming) Type(_ context.Context, id string) (string, error) {
	if t, ok := i.f.types[id]; ok {
		return t, nil
	}
	return "", errors.New("unknown object")
}

func (i fakeIncoming) IsAncestor(context.Context, string, string) (bool, error) {
	return i.f.ancestor, i.f.ancErr
}

func (i fakeIncoming) Commit() error { i.f.committed = true; return i.f.commitErr }
func (i fakeIncoming) Abort()        { i.f.aborted++ }

// applyT runs apply as the account "tester", who may push: the access the lock
// re-reads is acc plus that collaborator.
func (p *Pusher) applyT(ctx context.Context, n gitrepo.Name, obj Objects, acc store.RepoAccess, head string, req *Request, pack io.Reader) (*Report, error) {
	acc.Collaborators = append(append([]string{}, acc.Collaborators...), "tester")
	p.Access = fakeAccess{acc: acc}
	return p.apply(ctx, n, "tester", obj, acc, head, listFor(obj, req), req, pack, Limits{}.withDefaults())
}

func run(t *testing.T, f *fakeObjects, acc store.RepoAccess, req *Request, pack string) (*Report, error, *bytes.Reader) {
	t.Helper()
	p := &Pusher{}
	r := bytes.NewReader([]byte(pack))
	rep, err := p.applyT(t.Context(), gitrepo.Name{Owner: "alice", Repo: "r"}, f, acc, "refs/heads/main", req, r)
	return rep, err, r
}

func results(t *testing.T, rep *Report) []string {
	t.Helper()
	out := make([]string, len(rep.Results))
	for i, r := range rep.Results {
		out[i] = r.Err
	}
	return out
}

func same(t *testing.T, name string, got, want []string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("%s: got %q, want %q", name, got, want)
	}
}

func cmd(ref, old, new string) Command { return Command{Ref: ref, Old: old, New: new} }

func TestApplyPolicy(t *testing.T) {
	prot := store.RepoAccess{ProtectedRefs: []string{"refs/heads/main", "refs/tags/*"}}
	commits := map[string]string{idA: "commit", idB: "commit"}
	cases := []struct {
		name   string
		f      *fakeObjects
		acc    store.RepoAccess
		req    *Request
		want   []string
		pack   bool // the pack must have been received
		commit bool
		upd    int
	}{
		{"create a branch", &fakeObjects{types: commits}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true},
			[]string{""}, true, true, 1},
		{"delete the current branch", &fakeObjects{}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/heads/main", idA, ZeroID)}},
			[]string{"deletion of the current branch refused"}, false, false, 0},
		{"delete a protected ref", &fakeObjects{}, prot,
			&Request{Commands: []Command{cmd("refs/tags/v1", idA, ZeroID)}},
			[]string{"protected ref: deletion refused"}, false, false, 0},
		{"delete an unprotected branch applies without a pack", &fakeObjects{}, prot,
			&Request{Commands: []Command{cmd("refs/heads/x", idA, ZeroID)}},
			[]string{""}, false, false, 1},
		{"a branch must be a commit", &fakeObjects{types: map[string]string{idA: "tree"}}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true},
			[]string{"a branch must point to a commit"}, true, false, 0},
		{"a tag may point to a tree", &fakeObjects{types: map[string]string{idA: "tree"}}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/tags/t", ZeroID, idA)}, WantsPack: true},
			[]string{""}, true, true, 1},
		{"missing objects", &fakeObjects{types: commits, connErr: errors.New("gap")}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true},
			[]string{"missing necessary objects"}, true, false, 0},
		{"protected non fast-forward", &fakeObjects{types: commits}, prot,
			&Request{Commands: []Command{cmd("refs/heads/main", idA, idB)}, WantsPack: true},
			[]string{"protected ref: non-fast-forward update refused"}, true, false, 0},
		{"protected fast-forward", &fakeObjects{types: commits, ancestor: true}, prot,
			&Request{Commands: []Command{cmd("refs/heads/main", idA, idB)}, WantsPack: true},
			[]string{""}, true, true, 1},
		{"protected ancestry unverifiable", &fakeObjects{types: commits, ancErr: errors.New("boom")}, prot,
			&Request{Commands: []Command{cmd("refs/heads/main", idA, idB)}, WantsPack: true},
			[]string{"protected ref: cannot verify a fast-forward"}, true, false, 0},
		{"protected creation needs no ancestry", &fakeObjects{types: commits}, prot,
			&Request{Commands: []Command{cmd("refs/heads/main", ZeroID, idB)}, WantsPack: true},
			[]string{""}, true, true, 1},
		{"atomic: one refusal refuses all", &fakeObjects{types: commits}, prot,
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA), cmd("refs/tags/v1", idA, ZeroID)}, Caps: Caps{Atomic: true}, WantsPack: true},
			[]string{atomicMsg, "protected ref: deletion refused"}, false, false, 0},
		{"atomic: a late refusal refuses all", &fakeObjects{types: commits}, prot,
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA), cmd("refs/heads/main", idA, idB)}, Caps: Caps{Atomic: true}, WantsPack: true},
			[]string{atomicMsg, "protected ref: non-fast-forward update refused"}, true, false, 0},
		{"non atomic: the others still apply", &fakeObjects{types: commits}, prot,
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA), cmd("refs/tags/v1", idA, ZeroID)}, WantsPack: true},
			[]string{"", "protected ref: deletion refused"}, true, true, 1},
		{"a store refusal is reported per ref", &fakeObjects{types: commits, updateMsg: map[string]string{"refs/heads/x": "stale info"}}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA), cmd("refs/heads/y", ZeroID, idB)}, WantsPack: true},
			[]string{"stale info", ""}, true, true, 2},
		{"a commit failure refuses every update", &fakeObjects{types: commits, commitErr: errors.New("disk")}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true},
			[]string{"internal error storing objects"}, true, true, 0},
		{"a refused pack", &fakeObjects{recvErr: &Refused{Msg: "pack too large"}}, store.RepoAccess{},
			&Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true},
			[]string{"unpacker error"}, true, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep, err, _ := run(t, c.f, c.acc, c.req, "PACK")
			if err != nil {
				t.Fatal(err)
			}
			same(t, "results", results(t, rep), c.want)
			if c.f.received != c.pack {
				t.Errorf("pack received = %v, want %v", c.f.received, c.pack)
			}
			if c.f.committed != c.commit {
				t.Errorf("committed = %v, want %v", c.f.committed, c.commit)
			}
			if len(c.f.updates) != c.upd {
				t.Errorf("updates = %v, want %d", c.f.updates, c.upd)
			}
			if c.f.received && c.f.recvErr == nil && c.f.aborted == 0 {
				t.Error("the quarantine was not discarded")
			}
		})
	}
}

func TestApplyAtomicFlagReachesTheStore(t *testing.T) {
	f := &fakeObjects{types: map[string]string{idA: "commit"}}
	req := &Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, Caps: Caps{Atomic: true}, WantsPack: true}
	if _, err, _ := run(t, f, store.RepoAccess{}, req, "PACK"); err != nil {
		t.Fatal(err)
	}
	if !f.atomic {
		t.Error("an atomic push reached Update as non-atomic")
	}
}

func TestApplyReportsTheUnpackError(t *testing.T) {
	f := &fakeObjects{recvErr: &Refused{Msg: "pack too large"}}
	req := &Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true}
	rep, err, _ := run(t, f, store.RepoAccess{}, req, "PACK")
	if err != nil || rep.UnpackErr != "pack too large" {
		t.Fatalf("report = %+v, err = %v", rep, err)
	}
}

func TestApplyFailsOnAnInfrastructureError(t *testing.T) {
	f := &fakeObjects{recvErr: errors.New("disk on fire")}
	req := &Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true}
	if _, err, _ := run(t, f, store.RepoAccess{}, req, "PACK"); err == nil || !strings.Contains(err.Error(), "disk on fire") {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyDrainsAPackNobodyWillUse(t *testing.T) {
	// Every command is refused, yet the client sends a pack: it is read away (so
	// the client does not block), and not handed to the object store.
	f := &fakeObjects{}
	req := &Request{Commands: []Command{cmd("refs/heads/main", idA, ZeroID)}, WantsPack: true}
	rep, err, r := run(t, f, store.RepoAccess{}, req, strings.Repeat("x", 1000))
	if err != nil {
		t.Fatal(err)
	}
	same(t, "results", results(t, rep), []string{"deletion of the current branch refused"})
	if f.received || r.Len() != 0 {
		t.Errorf("received = %v, %d bytes left unread", f.received, r.Len())
	}
}

func TestApplyStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	f := &fakeObjects{types: map[string]string{idA: "commit", idB: "commit"}, connErr: errors.New("cancelled"), ancestor: true}
	cancel()
	p := &Pusher{}
	req := &Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true}
	if _, err := p.applyT(ctx, gitrepo.Name{Owner: "a", Repo: "r"}, f, store.RepoAccess{}, "", req, strings.NewReader("PACK")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestApplyAncestryStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	f := &fakeObjects{types: map[string]string{idB: "commit"}, ancErr: errors.New("killed")}
	p := &Pusher{}
	acc := store.RepoAccess{ProtectedRefs: []string{"refs/heads/main"}}
	req := &Request{Commands: []Command{cmd("refs/heads/main", idA, idB)}, WantsPack: true}
	// cancel once the pack has been taken, before the ancestry question
	f2 := &cancelOnReceive{fakeObjects: f, cancel: cancel}
	if _, err := p.applyT(ctx, gitrepo.Name{Owner: "a", Repo: "r"}, f2, acc, "", req, strings.NewReader("PACK")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

type cancelOnReceive struct {
	*fakeObjects
	cancel func()
}

func (c *cancelOnReceive) Receive(ctx context.Context, pack io.Reader, l PackLimits) (Incoming, error) {
	in, err := c.fakeObjects.Receive(ctx, pack, l)
	c.cancel()
	return in, err
}

func TestLocksSerialize(t *testing.T) {
	var l Locks
	var wg sync.WaitGroup
	var mu sync.Mutex
	inside, worst := 0, 0
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := l.Lock(t.Context(), "alice/r")
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			inside++
			worst = max(worst, inside)
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			inside--
			mu.Unlock()
			unlock()
		}()
	}
	wg.Wait()
	if worst != 1 {
		t.Errorf("%d holders at once", worst)
	}
	if l.Held() != 0 {
		t.Errorf("%d locks left after every release", l.Held())
	}
}

func TestLockGivesWayToItsContext(t *testing.T) {
	var l Locks
	unlock, err := l.Lock(t.Context(), "k")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := l.Lock(ctx, "k"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	unlock()
	if l.Held() != 0 {
		t.Errorf("%d locks left", l.Held())
	}
}

func TestLimitsDefaults(t *testing.T) {
	d := Limits{}.withDefaults()
	if d.MaxCommands != DefaultMaxCommands || d.MaxRefNameBytes != DefaultMaxRefNameBytes || d.MaxRequestBytes != DefaultMaxRequestBytes ||
		d.MaxPackBytes != DefaultMaxPackBytes || d.MaxObjects != DefaultMaxObjects ||
		d.MaxObjectBytes != DefaultMaxObjectBytes || d.MaxInflatedBytes != DefaultMaxInflatedBytes || len(d.Namespaces) != 2 {
		t.Errorf("defaults = %+v", d)
	}
	c := Limits{MaxCommands: 1, MaxRefNameBytes: 2, MaxRequestBytes: 3, MaxPackBytes: 4, MaxObjects: 5, MaxObjectBytes: 6, MaxInflatedBytes: 7, Namespaces: []string{"refs/x/"}}.withDefaults()
	if c.MaxCommands != 1 || c.MaxRefNameBytes != 2 || c.MaxRequestBytes != 3 || c.MaxPackBytes != 4 || c.MaxObjects != 5 ||
		c.MaxObjectBytes != 6 || c.MaxInflatedBytes != 7 || len(c.Namespaces) != 1 {
		t.Errorf("an explicit limit was replaced: %+v", c)
	}
}
