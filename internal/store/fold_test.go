// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package store_test

import (
	"sync/atomic"
	"testing"

	"github.com/go-vcs/forge/internal/store"
)

func TestFoldRef(t *testing.T) {
	same := [][2]string{
		{"refs/heads/main", "refs/heads/MAIN"},
		{"refs/heads/café", "refs/heads/café"},
		{"refs/heads/k", "refs/heads/K"}, // the Kelvin sign
		{"refs/heads/ss", "refs/heads/ß"},
	}
	for _, c := range same {
		if store.FoldRef(c[0]) != store.FoldRef(c[1]) {
			t.Errorf("%q and %q do not fold together", c[0], c[1])
		}
	}
	if store.FoldRef("refs/heads/a") == store.FoldRef("refs/heads/b") {
		t.Error("distinct names fold together")
	}
}

func TestProtectsFolds(t *testing.T) {
	a := store.RepoAccess{ProtectedRefs: []string{"refs/heads/main", "refs/release/*"}}
	for _, ref := range []string{"refs/heads/main", "refs/heads/MAIN", "refs/RELEASE/v1"} {
		if !a.Protects(ref) {
			t.Errorf("%s is not protected", ref)
		}
	}
	if a.Protects("refs/heads/dev") {
		t.Error("an unrelated ref is protected")
	}
}

func TestDisabledOwnerFreezesTheRepository(t *testing.T) {
	s, err := store.Open(t.Context(), ":memory:", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	for _, l := range []string{"alice", "bob"} {
		if _, err := s.CreateUser(ctx, l, l); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetCollaborator(ctx, "alice", "r", "bob", true); err != nil {
		t.Fatal(err)
	}
	acc, err := s.GetRepoAccess(ctx, "alice", "r")
	if err != nil || !acc.MayPush("alice") || !acc.MayPush("bob") {
		t.Fatalf("before: %+v %v", acc, err)
	}
	var called atomic.Value
	s.OnUserDisabled(func(login string) { called.Store(login) })
	if err := s.DisableUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if called.Load() != "alice" {
		t.Errorf("the disable callback got %v", called.Load())
	}
	acc, err = s.GetRepoAccess(ctx, "alice", "r")
	if err != nil {
		t.Fatal(err)
	}
	if !acc.OwnerDisabled || acc.MayPush("alice") || acc.MayPush("bob") {
		t.Errorf("a disabled owner's repository still takes pushes: %+v", acc)
	}
}

func TestGrantLimitsHold(t *testing.T) {
	s, err := store.Open(t.Context(), ":memory:", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < store.MaxRepoAccessRows; i++ {
		if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/b"+string(rune('a'+i%26))+string(rune('a'+i/26)), true); err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/over", true); err == nil {
		t.Error("the limit was exceeded")
	}
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/baa", true); err != nil {
		t.Errorf("re-granting an existing pattern at the limit: %v", err)
	}
}
