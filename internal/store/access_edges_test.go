// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package store_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-vcs/forge/internal/store"
)

// Each clause of the first guard of ValidRefPattern, on both sides.
func TestValidRefPatternBounds(t *testing.T) {
	long := func(n int) string { return "refs/heads/" + strings.Repeat("a", n-len("refs/heads/")) }
	for _, c := range []struct {
		p  string
		ok bool
	}{
		{"refs/x", true},
		{"refs/", false},
		{"refs/*", false},
		{"refs", false},
		{"heads/main", false},
		{"xrefs/heads/main", false},
		{long(255), true},
		{long(256), false},
		{"refs/heads/*", true},
	} {
		err := store.ValidRefPattern(c.p)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%.40q (%d bytes): %v, want ok=%v", c.p, len(c.p), err, c.ok)
		}
	}
}

func TestGetRepoAccessRefusesABadOwner(t *testing.T) {
	s, err := store.Open(t.Context(), ":memory:", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.GetRepoAccess(t.Context(), "Bad Owner", "r"); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("a bad owner: %v", err)
	}
}

// A failure of the lookup that follows an ignored insert, or of the owner's, is
// the caller's error, not "disabled" or "at most N".
func TestAccessReportsFailedFollowUpQueries(t *testing.T) {
	defer store.UseDriver("sqlite-failquery")()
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
	if err := s.SetRefProtection(ctx, "alice", "r", "refs/heads/main", true); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, text string
		run        func() error
	}{
		{"owner lookup", "SELECT id FROM users", func() error { _, err := s.GetRepoAccess(ctx, "alice", "r"); return err }},
		{"membership lookup", "AND user_id = ?", func() error { return s.SetCollaborator(ctx, "alice", "r", "bob", true) }},
		{"protection lookup", "AND pattern = ?", func() error { return s.SetRefProtection(ctx, "alice", "r", "refs/heads/main", true) }},
	} {
		restore := failing(c.text)
		err := c.run()
		restore()
		wantErr(t, c.name, err, "injected query failure")
		if errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s: a database failure was reported as a refusal: %v", c.name, err)
		}
	}
}
