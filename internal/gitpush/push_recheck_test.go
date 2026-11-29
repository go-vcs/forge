// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-vcs/forge/internal/store"
)

// withRefs answers Refs with a script (apply asks only once the lock is held).
type withRefs struct {
	*fakeObjects
	refs   []Ref
	err    error
	onCall func()
}

func (w withRefs) Refs(context.Context) ([]Ref, string, error) {
	if w.onCall != nil {
		w.onCall()
	}
	return w.refs, "refs/heads/main", w.err
}

// ctxObjects hands out an Incoming whose connectivity check fails once the
// context has ended, as git killed with its context does.
type ctxObjects struct {
	*fakeObjects
	onReceive func()
	onRefs    func()
}

func (c ctxObjects) Refs(context.Context) ([]Ref, string, error) {
	if c.onRefs != nil {
		c.onRefs()
	}
	return c.fakeObjects.Refs(context.Background())
}

func (c ctxObjects) Receive(ctx context.Context, pack io.Reader, l PackLimits) (Incoming, error) {
	in, err := c.fakeObjects.Receive(ctx, pack, l)
	if c.onReceive != nil {
		c.onReceive()
	}
	return ctxIncoming{in.(fakeIncoming)}, err
}

type ctxIncoming struct{ fakeIncoming }

func (i ctxIncoming) Connected(ctx context.Context, tips []string) error {
	return ctx.Err()
}

type countAccess struct {
	acc   store.RepoAccess
	err   error
	calls atomic.Int32
}

func (c *countAccess) GetRepoAccess(context.Context, string, string) (store.RepoAccess, error) {
	c.calls.Add(1)
	return c.acc, c.err
}

var okAccess = store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"tester"}}

func create(ref string) *Request {
	return &Request{Commands: []Command{cmd(ref, ZeroID, idA)}, WantsPack: true}
}

func applyWith(ctx context.Context, p *Pusher, obj Objects, req *Request) (*Report, error) {
	return p.apply(ctx, aliceR, "tester", obj, okAccess, "refs/heads/main", listFor(obj, req), req, strings.NewReader(""), Limits{}.withDefaults())
}

func TestApplyUnderTheLock(t *testing.T) {
	commits := map[string]string{idA: "commit"}

	t.Run("access unreadable", func(t *testing.T) {
		f := &fakeObjects{types: commits}
		p := &Pusher{Access: &countAccess{err: errors.New("db down")}}
		if _, err := applyWith(t.Context(), p, f, create("refs/heads/x")); err == nil || !strings.Contains(err.Error(), "reading repository access") {
			t.Errorf("got %v", err)
		}
		if f.committed || f.updates != nil {
			t.Error("something was stored")
		}
	})

	t.Run("access revoked", func(t *testing.T) {
		f := &fakeObjects{types: commits}
		p := &Pusher{Access: &countAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r"}}}
		rep, err := applyWith(t.Context(), p, f, create("refs/heads/x"))
		if err != nil {
			t.Fatal(err)
		}
		if got := results(t, rep); len(got) != 1 || !strings.Contains(got[0], "access changed") {
			t.Errorf("got %q", got)
		}
		if f.committed || f.updates != nil {
			t.Error("a revoked collaborator's push was stored")
		}
	})

	t.Run("refs unreadable", func(t *testing.T) {
		f := &fakeObjects{types: commits}
		p := &Pusher{Access: &countAccess{acc: okAccess}}
		_, err := applyWith(t.Context(), p, withRefs{fakeObjects: f, err: errors.New("refs gone")}, create("refs/heads/x"))
		if err == nil || !strings.Contains(err.Error(), "listing references") {
			t.Errorf("got %v", err)
		}
		if f.committed || f.updates != nil {
			t.Error("something was stored")
		}
	})

	t.Run("a ref that appeared meanwhile collides", func(t *testing.T) {
		f := &fakeObjects{types: commits}
		p := &Pusher{Access: &countAccess{acc: okAccess}}
		rep, err := applyWith(t.Context(), p, withRefs{fakeObjects: f, refs: []Ref{{Name: "refs/heads/X", ID: idB}}}, create("refs/heads/x"))
		if err != nil {
			t.Fatal(err)
		}
		if got := results(t, rep); len(got) != 1 || !strings.Contains(got[0], "collides") {
			t.Errorf("got %q", got)
		}
		if f.committed || f.updates != nil {
			t.Error("a refused command was stored")
		}
	})

	t.Run("the context ends before the second object check", func(t *testing.T) {
		f := &fakeObjects{types: commits}
		p := &Pusher{Access: &countAccess{acc: okAccess}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, err := applyWith(ctx, p, ctxObjects{fakeObjects: f, onRefs: cancel}, create("refs/heads/x"))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		if f.committed || f.updates != nil {
			t.Error("something was stored")
		}
	})

	t.Run("a push refused by its objects does not take the lock", func(t *testing.T) {
		f := &fakeObjects{types: map[string]string{idA: "tree"}} // a branch must be a commit
		acc := &countAccess{acc: okAccess}
		p := &Pusher{Access: acc}
		rep, err := applyWith(t.Context(), p, f, create("refs/heads/x"))
		if err != nil {
			t.Fatal(err)
		}
		if got := results(t, rep); len(got) != 1 || got[0] == "" {
			t.Errorf("got %q", got)
		}
		if acc.calls.Load() != 0 {
			t.Errorf("access was re-read %d times for a push that was already refused", acc.calls.Load())
		}
	})

	t.Run("the context ends during the first object check", func(t *testing.T) {
		f := &fakeObjects{types: commits}
		acc := &countAccess{acc: okAccess}
		p := &Pusher{Access: acc}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, err := applyWith(ctx, p, ctxObjects{fakeObjects: f, onReceive: cancel}, create("refs/heads/x"))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		if acc.calls.Load() != 0 || strings.Contains(err.Error(), "waiting for the repository") {
			t.Errorf("the push went on to the lock after its context ended: %v", err)
		}
		if f.committed {
			t.Error("committed after the context ended")
		}
	})
}
