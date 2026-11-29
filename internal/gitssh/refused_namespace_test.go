// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitssh

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-vcs/forge/internal/gitpush"
	"github.com/go-vcs/forge/internal/gitrepo"
	"github.com/go-vcs/forge/internal/gittest"
	"github.com/go-vcs/forge/internal/store"
)

// A real git client pushing to a namespace the engine refuses learns why, at
// once, and not when the request timeout ends.
func TestRealClientRefusedNamespaceIsAnsweredAtOnce(t *testing.T) {
	const timeout = 6 * time.Second
	r := newRig(t, func(s *Server) {
		st := s.Auth.(*store.Store)
		s.Repos.Collaborator = func(n gitrepo.Name, login string) bool {
			a, err := st.GetRepoAccess(t.Context(), n.Owner, n.Repo)
			return err == nil && a.MayPush(login)
		}
		s.Push = gitpush.New(s.Repos, st, gitpush.Limits{})
		s.RequestTimeout = timeout
	})
	ka := r.user(t, "alice")
	gittest.NewRepo(t, r.root, "alice", "proj", false)
	env := []string{"GIT_SSH_COMMAND=" + r.sshCommand(t, ka), "GIT_SSH_VARIANT=ssh"}
	a := filepath.Join(t.TempDir(), "a")
	if out, err := gitRun(t.TempDir(), env, "clone", "-q", r.url("alice/proj.git"), a); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	commitFile(t, a, "one.txt")
	start := time.Now()
	out, _ := gitRun(a, env, "push", "origin", "HEAD:refs/notes/x")
	took := time.Since(start)
	if !strings.Contains(out, "namespace not accepted") {
		t.Errorf("the client never learned why its push was refused:\n%s", out)
	}
	if took > timeout-time.Second {
		t.Errorf("the refused push was answered only by the %v request timeout", timeout)
	}
}
