// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-vcs/forge/internal/gitrepo"
	"github.com/go-vcs/forge/internal/store"
)

type fakeAccess struct {
	acc store.RepoAccess
	err error
}

func (f fakeAccess) GetRepoAccess(context.Context, string, string) (store.RepoAccess, error) {
	return f.acc, f.err
}

type refsFail struct{ *fakeObjects }

func (refsFail) Refs(context.Context) ([]Ref, string, error) {
	return nil, "", errors.New("refs unreadable")
}

// nthFails accepts n-1 writes and fails the n-th, so the failure of one
// particular write of Serve can be told from the others.
type nthFails struct{ n, seen int }

func (w *nthFails) Write(p []byte) (int, error) {
	w.seen++
	if w.seen == w.n {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}

func servePusher(t *testing.T, f Objects, acc fakeAccess) *Pusher {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "alice", "r.git")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Pusher{
		Repos: &gitrepo.Service{Root: root}, Access: acc, Wire: StdWire{},
		Objects: func(string) Objects { return f },
	}
}

var aliceR = gitrepo.Name{Owner: "alice", Repo: "r"}

func ownerAccess() fakeAccess {
	return fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r"}}
}

func createX(caps string) string {
	return request(caps, cmdLine(ZeroID, idA, "refs/heads/x")) + "PACK"
}

func TestServeRefusals(t *testing.T) {
	f := &fakeObjects{types: map[string]string{idA: "commit"}}
	var out bytes.Buffer

	p := servePusher(t, f, ownerAccess())
	if err := p.Serve(t.Context(), gitrepo.Name{Owner: "alice", Repo: "nope"}, "alice", strings.NewReader(""), &out); !errors.Is(err, gitrepo.ErrNotFound) {
		t.Errorf("a missing repository: got %v", err)
	}
	p = servePusher(t, f, fakeAccess{err: errors.New("db down")})
	if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), "reading repository access") {
		t.Errorf("an access failure: got %v", err)
	}
	p = servePusher(t, f, ownerAccess())
	out.Reset()
	if err := p.Serve(t.Context(), aliceR, "bob", strings.NewReader(""), &out); !errors.Is(err, gitrepo.ErrNotFound) && !errors.Is(err, ErrDenied) {
		t.Errorf("a stranger: got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("a refused account must see no advertisement: %q", out.String())
	}
	// A collaborator reads the repository (Collaborator) but only the owner or
	// a listed collaborator pushes: here the reader is not on the list.
	p.Repos.Collaborator = func(gitrepo.Name, string) bool { return true }
	if err := p.Serve(t.Context(), aliceR, "carol", strings.NewReader(""), &out); !errors.Is(err, ErrDenied) {
		t.Errorf("a reader who may not push: got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("a denied account must see no advertisement: %q", out.String())
	}
	p = servePusher(t, refsFail{f}, ownerAccess())
	if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), "listing references") {
		t.Errorf("a refs failure: got %v", err)
	}
	p = servePusher(t, f, ownerAccess())
	if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader(""), failWriter{}); err == nil {
		t.Error("an advertisement write failure must be returned")
	}
}

func TestServeRequestErrors(t *testing.T) {
	f := &fakeObjects{types: map[string]string{idA: "commit"}}
	p := servePusher(t, f, ownerAccess())
	var out bytes.Buffer
	var pe *ProtocolError
	if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader("zzzz"), &out); !errors.As(err, &pe) {
		t.Errorf("a malformed request: got %v", err)
	}
	for name, in := range map[string]string{"empty": "", "lone flush": "0000"} {
		if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader(in), &out); err != nil {
			t.Errorf("%s: nothing to push is not an error: %v", name, err)
		}
	}
	if f.received {
		t.Error("nothing was pushed, nothing may be received")
	}
	f.recvErr = errors.New("disk gone")
	if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader(createX("report-status")), &out); err == nil || !strings.Contains(err.Error(), "receiving pack") {
		t.Errorf("an infrastructure failure of apply: got %v", err)
	}
}

func TestServeReportWriteFailure(t *testing.T) {
	f := &fakeObjects{types: map[string]string{idA: "commit"}}
	p := servePusher(t, f, ownerAccess())
	// Two writes advertise (the line, the flush); the third is the report.
	if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader(createX("report-status")), &nthFails{n: 3}); err == nil {
		t.Error("a report write failure must be returned")
	}
}

func TestServeSummaryMessage(t *testing.T) {
	caps := "report-status side-band-64k"
	types := map[string]string{idA: "commit"}
	cases := []struct {
		name string
		f    *fakeObjects
		want bool
	}{
		{"refused", &fakeObjects{types: types, updateMsg: map[string]string{"refs/heads/x": "stale"}}, true},
		{"accepted", &fakeObjects{types: types}, false},
		{"unpack error", &fakeObjects{types: types, recvErr: &Refused{Msg: "too big"}}, false},
	}
	for _, c := range cases {
		p := servePusher(t, c.f, ownerAccess())
		var out bytes.Buffer
		if err := p.Serve(t.Context(), aliceR, "alice", strings.NewReader(createX(caps)), &out); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := strings.Contains(out.String(), "1 of 1 ref updates refused"); got != c.want {
			t.Errorf("%s: summary present = %v, want %v\n%q", c.name, got, c.want, out.String())
		}
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestApplyPackDrainFailureIsReturned(t *testing.T) {
	p := &Pusher{}
	req := &Request{Commands: []Command{cmd("refs/heads/main", idA, ZeroID)}, WantsPack: true}
	_, err := p.apply(t.Context(), aliceR, &fakeObjects{}, store.RepoAccess{}, "refs/heads/main", req, brokenReader{}, Limits{}.withDefaults())
	if err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Errorf("a pack that cannot be drained must fail the push: %v", err)
	}
}

func TestApplyLockFailureIsReturned(t *testing.T) {
	p := &Pusher{}
	unlock, err := p.locks.Lock(t.Context(), aliceR.String())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := &fakeObjects{types: map[string]string{idA: "commit"}}
	req := &Request{Commands: []Command{cmd("refs/heads/x", ZeroID, idA)}, WantsPack: true}
	_, err = p.apply(ctx, aliceR, f, store.RepoAccess{}, "refs/heads/main", req, strings.NewReader(""), Limits{}.withDefaults())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a lock that cannot be taken must fail the push: %v", err)
	}
	if f.committed {
		t.Error("nothing may be committed without the lock")
	}
}
