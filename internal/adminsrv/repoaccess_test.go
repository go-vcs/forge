// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package adminsrv_test

import (
	"slices"
	"testing"

	"google.golang.org/grpc/codes"

	adminv1 "github.com/go-vcs/forge/api/admin/v1"
)

func TestRepoAccessThroughTheAPI(t *testing.T) {
	f := newForge(t)
	f.mustEnrol()
	c := f.dial()
	ctx := t.Context()
	for _, l := range []string{"alice", "bob"} {
		if _, err := c.CreateUser(ctx, l, l); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SetCollaborator(ctx, "alice", "r", "bob", true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetRefProtection(ctx, "alice", "r", "refs/heads/main", true); err != nil {
		t.Fatal(err)
	}
	tok, err := c.OpenSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Admin.GetRepoAccess(ctx, &adminv1.GetRepoAccessRequest{SessionToken: tok, Owner: "alice", Repository: "r"})
	if err != nil || !slices.Equal(r.Access.Collaborators, []string{"bob"}) || !slices.Equal(r.Access.ProtectedRefs, []string{"refs/heads/main"}) {
		t.Fatalf("GetRepoAccess = %v, %v", r, err)
	}
	if _, err := c.Admin.GetRepoAccess(ctx, &adminv1.GetRepoAccessRequest{Owner: "alice", Repository: "r"}); code(err) != codes.Unauthenticated {
		t.Fatalf("without a session = %v", err)
	}
	if _, err := c.Admin.GetRepoAccess(ctx, &adminv1.GetRepoAccessRequest{SessionToken: tok, Owner: "alice", Repository: "../x"}); code(err) != codes.InvalidArgument {
		t.Fatalf("bad name = %v", err)
	}
	if err := c.SetCollaborator(ctx, "alice", "r", "ghost", true); code(err) != codes.NotFound {
		t.Fatalf("unknown login = %v", err)
	}
	if err := c.SetRefProtection(ctx, "alice", "r", "main", true); code(err) != codes.InvalidArgument {
		t.Fatalf("bad pattern = %v", err)
	}
	if err := c.SetCollaborator(ctx, "alice", "r", "bob", false); err != nil {
		t.Fatal(err)
	}
	if err := c.SetRefProtection(ctx, "alice", "r", "refs/heads/main", false); err != nil {
		t.Fatal(err)
	}
	if r, err = c.Admin.GetRepoAccess(ctx, &adminv1.GetRepoAccessRequest{SessionToken: tok, Owner: "alice", Repository: "r"}); err != nil ||
		len(r.Access.Collaborators) != 0 || len(r.Access.ProtectedRefs) != 0 {
		t.Fatalf("after removal = %v, %v", r, err)
	}
}
