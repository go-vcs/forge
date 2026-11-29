// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package store_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/go-vcs/forge/internal/store"
)

func TestRepoAccessLifecycle(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	for _, l := range []string{"alice", "bob", "carol"} {
		if _, err := s.CreateUser(ctx, l, l); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "bob", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "bob", true); err != nil { // idempotent
		t.Fatal(err)
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "carol", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/main", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/release/*", true); err != nil {
		t.Fatal(err)
	}
	a, err := s.GetRepoAccess(ctx, "alice", "r")
	if err != nil || !slices.Equal(a.Collaborators, []string{"bob", "carol"}) ||
		!slices.Equal(a.ProtectedRefs, []string{"refs/heads/main", "refs/heads/release/*"}) {
		t.Fatalf("access = %+v, %v", a, err)
	}
	for ref, want := range map[string]bool{
		"refs/heads/main": true, "refs/heads/release/1.0": true, "refs/heads/release": false,
		"refs/heads/mainx": false, "refs/tags/v1": false,
	} {
		if a.Protects(ref) != want {
			t.Errorf("Protects(%q) = %v", ref, !want)
		}
	}
	if !a.MayPush("alice") || !a.MayPush("bob") || a.MayPush("mallory") || a.MayPush("") {
		t.Fatalf("MayPush wrong: %+v", a)
	}
	// Another repository is untouched.
	if o, _ := s.GetRepoAccess(ctx, "alice", "other"); len(o.Collaborators) != 0 || len(o.ProtectedRefs) != 0 {
		t.Fatalf("other = %+v", o)
	}
	// A disabled collaborator may no longer push.
	if err := s.DisableUser(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if a, _ = s.GetRepoAccess(ctx, "alice", "r"); a.MayPush("bob") {
		t.Fatal("a disabled user may push")
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "carol", false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/main", false); err != nil {
		t.Fatal(err)
	}
	if a, _ = s.GetRepoAccess(ctx, "alice", "r"); len(a.Collaborators) != 0 || len(a.ProtectedRefs) != 1 {
		t.Fatalf("after removal = %+v", a)
	}
}

func TestRepoAccessRefusals(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	if _, err := s.CreateUser(ctx, "alice", "Alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "ghost", true); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown collaborator = %v", err)
	}
	if err := s.SetCollaborator(ctx, "ghost", "r", "alice", true); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown owner = %v", err)
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "alice", true); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("owner as collaborator = %v", err)
	}
	if _, err := s.CreateUser(ctx, "bob", "Bob"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCollaborator(ctx, "alice", "../x", "bob", true); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("bad repo = %v", err)
	}
	for _, p := range []string{"", "main", "refs/", "refs/heads/*x", "refs/*/x", "refs/heads/a b", "refs/heads/../x",
		"refs/heads/x.lock", "refs/heads//x", "refs/heads/x/", "refs/heads/\x01", "refs/heads/a^b"} {
		if err := s.SetRefProtection(ctx, "alice", "r", p, true); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("pattern %q = %v", p, err)
		}
	}
	if _, err := s.GetRepoAccess(ctx, "Alice", "r"); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("bad owner = %v", err)
	}
	for i := range store.MaxRepoAccessRows {
		if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/b"+string(rune('a'+i%26))+string(rune('a'+i/26)), true); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/over", true); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("past the bound = %v", err)
	}
}

func TestRepoAccessMoreRefusals(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	if _, err := s.CreateUser(ctx, "alice", "Alice"); err != nil {
		t.Fatal(err)
	}
	// what only the dots, the "@{" and the trailing "." of a pattern refuse
	for _, p := range []string{"refs/heads/a..b", "refs/heads/a@{b", "refs/heads/x."} {
		if err := s.SetRefProtection(ctx, "alice", "r", p, true); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("pattern %q = %v", p, err)
		}
	}
	if err := s.SetRefProtection(ctx, "alice", "../x", "refs/heads/a", true); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("bad repo = %v", err)
	}
	if err := s.SetRefProtection(ctx, "ghost", "r", "refs/heads/a", true); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown owner = %v", err)
	}
	if err := s.SetCollaborator(ctx, "Bad Owner", "r", "alice", true); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("malformed owner = %v", err)
	}
	if (store.RepoAccess{}).MayPush("") {
		t.Error("an empty login may push to a repository with an empty owner")
	}
	if _, err := s.GetRepoAccess(ctx, "alice", "../x"); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("bad repo = %v", err)
	}
}

func TestRepoAccessCollaboratorBound(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	if _, err := s.CreateUser(ctx, "alice", "Alice"); err != nil {
		t.Fatal(err)
	}
	for i := range store.MaxRepoAccessRows + 1 {
		login := "u" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if _, err := s.CreateUser(ctx, login, login); err != nil {
			t.Fatal(err)
		}
		err := s.SetCollaborator(ctx, "alice", "r", login, true)
		if i < store.MaxRepoAccessRows && err != nil {
			t.Fatal(i, err)
		}
		if i == store.MaxRepoAccessRows && !errors.Is(err, store.ErrInvalid) {
			t.Fatalf("past the bound = %v", err)
		}
	}
}

func TestRepoAccessOnAClosedStore(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	if _, err := s.CreateUser(ctx, "alice", "Alice"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := s.GetRepoAccess(ctx, "alice", "r"); err == nil {
		t.Error("GetRepoAccess on a closed store succeeded")
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "bob", true); err == nil {
		t.Error("SetCollaborator on a closed store succeeded")
	}
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/a", true); err == nil {
		t.Error("SetRefProtection on a closed store succeeded")
	}
}
