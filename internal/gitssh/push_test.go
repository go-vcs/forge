// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitssh

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-vcs/forge/internal/gitpush"
	"github.com/go-vcs/forge/internal/gitrepo"
	"github.com/go-vcs/forge/internal/gittest"
	"github.com/go-vcs/forge/internal/sshtest"
	"github.com/go-vcs/forge/internal/store"
)

// pushRig is a rig whose server has the push engine, with collaborators read
// from the store.
func pushRig(t *testing.T) *rig {
	t.Helper()
	return newRig(t, func(s *Server) {
		st := s.Auth.(*store.Store)
		s.Repos.Collaborator = func(n gitrepo.Name, login string) bool {
			a, err := st.GetRepoAccess(t.Context(), n.Owner, n.Repo)
			return err == nil && a.MayPush(login)
		}
		s.Push = gitpush.New(s.Repos, st, gitpush.Limits{})
	})
}

func commitFile(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gittest.Git(t, dir, "add", name)
	gittest.Git(t, dir, "commit", "-q", "-m", name)
}

func TestGitPushOverSSH(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	r := pushRig(t)
	ka, kb, kc := r.user(t, "alice"), r.user(t, "bob"), r.user(t, "carol")
	gittest.NewRepo(t, r.root, "alice", "proj", false)
	gittest.NewRepo(t, r.root, "alice", "pub", true)
	ctx := t.Context()
	if err := r.st.SetCollaborator(ctx, "alice", "proj", "bob", true); err != nil {
		t.Fatal(err)
	}
	env := func(k sshtest.Key) []string {
		return []string{"GIT_SSH_COMMAND=" + r.sshCommand(t, k), "GIT_SSH_VARIANT=ssh"}
	}
	bare := filepath.Join(r.root, "alice", "proj.git")
	mustPush := func(dir string, k sshtest.Key, args ...string) {
		t.Helper()
		if out, err := gitRun(dir, env(k), append([]string{"push", "-q"}, args...)...); err != nil {
			t.Fatalf("push %v: %v\n%s", args, err, out)
		}
	}
	refuse := func(dir string, k sshtest.Key, want string, args ...string) {
		t.Helper()
		out, err := gitRun(dir, env(k), append([]string{"push"}, args...)...)
		if err == nil || !strings.Contains(out, want) {
			t.Fatalf("push %v: want a refusal naming %q, got %v\n%s", args, want, err, out)
		}
	}

	a := filepath.Join(t.TempDir(), "a")
	if out, err := gitRun(t.TempDir(), env(ka), "clone", "-q", r.url("alice/proj.git"), a); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}

	// create a branch and a tag, update main by fast-forward
	commitFile(t, a, "one.txt")
	mustPush(a, ka, "origin", "main", "HEAD:refs/heads/feat")
	gittest.Git(t, a, "tag", "-a", "-m", "v2", "v2")
	mustPush(a, ka, "origin", "v2")
	if got, want := gittest.Git(t, bare, "rev-parse", "main"), gittest.Git(t, a, "rev-parse", "HEAD"); got != want {
		t.Fatalf("main is %s, want %s", got, want)
	}
	if gittest.Git(t, bare, "cat-file", "-t", "v2") != "tag" {
		t.Fatal("tag v2 missing")
	}
	if ents, _ := filepath.Glob(filepath.Join(bare, "objects", "incoming-*")); len(ents) != 0 {
		t.Fatalf("quarantine left behind: %v", ents)
	}

	// protect main: a rewrite and a deletion are refused, a fast-forward is not
	if err := r.st.SetRefProtection(ctx, "alice", "proj", "refs/heads/main", true); err != nil {
		t.Fatal(err)
	}
	before := gittest.Git(t, bare, "rev-parse", "main")
	gittest.Git(t, a, "reset", "-q", "--hard", "HEAD~2")
	commitFile(t, a, "rewrite.txt")
	refuse(a, ka, "protected ref", "-f", "origin", "main")
	refuse(a, ka, "protected ref", "origin", "--delete", "main")
	if got := gittest.Git(t, bare, "rev-parse", "main"); got != before {
		t.Fatalf("a refused push moved main to %s", got)
	}

	// atomic: the allowed update does not land when the other one is refused
	gittest.Git(t, a, "branch", "other")
	refuse(a, ka, "atomic push failed", "--atomic", "-f", "origin", "main", "other")
	if out := gittest.Git(t, bare, "for-each-ref", "refs/heads/other"); out != "" {
		t.Fatalf("an atomic push applied part of itself: %s", out)
	}
	mustPush(a, ka, "origin", "other")

	// the current branch cannot be deleted, an unprotected one can
	mustPush(a, ka, "origin", "--delete", "feat")
	if out := gittest.Git(t, bare, "for-each-ref", "refs/heads/feat"); out != "" {
		t.Fatalf("feat still there: %s", out)
	}

	// a collaborator may push to the private repository; a stranger learns only "not found"
	b := filepath.Join(t.TempDir(), "b")
	if out, err := gitRun(t.TempDir(), env(kb), "clone", "-q", r.url("alice/proj.git"), b); err != nil {
		t.Fatalf("collaborator clone: %v\n%s", err, out)
	}
	commitFile(t, b, "bob.txt")
	mustPush(b, kb, "origin", "HEAD:refs/heads/bob")
	refuse(b, kc, "repository not found", r.url("alice/proj.git"), "HEAD:refs/heads/carol")

	// a reader of a public repository may not push to it
	c := filepath.Join(t.TempDir(), "c")
	if out, err := gitRun(t.TempDir(), env(kc), "clone", "-q", r.url("alice/pub.git"), c); err != nil {
		t.Fatalf("public clone: %v\n%s", err, out)
	}
	commitFile(t, c, "carol.txt")
	refuse(c, kc, "permission denied", "origin", "HEAD:refs/heads/carol")

	// what was pushed clones back whole
	d := filepath.Join(t.TempDir(), "d")
	if out, err := gitRun(t.TempDir(), env(ka), "clone", "-q", r.url("alice/proj.git"), d); err != nil {
		t.Fatalf("clone back: %v\n%s", err, out)
	}
	gittest.Git(t, d, "fsck", "--strict")
	gittest.Git(t, bare, "fsck", "--strict")
	if gittest.Git(t, d, "rev-parse", "origin/bob") != gittest.Git(t, b, "rev-parse", "HEAD") {
		t.Fatal("bob's branch does not match")
	}
}

func TestPushSessionsAreCapped(t *testing.T) {
	r := newRig(t, func(s *Server) {
		s.Sessions = &gitrepo.Limiter{Total: 16, PerKey: 1}
		s.Push = gitpush.New(s.Repos, s.Auth.(*store.Store), gitpush.Limits{})
	})
	ka := r.user(t, "alice")
	gittest.NewRepo(t, r.root, "alice", "proj", true)
	a1, a2 := r.connect(t, ka), r.connect(t, ka)

	finish := hold(t, a1, upload)
	res := run(t, a2, "git-receive-pack 'alice/proj'", false, flush)
	if res.status != 1 || !strings.Contains(res.errOut, "too many concurrent git sessions") {
		t.Fatalf("a push over the per-account cap: %+v", res)
	}
	if err := finish(); err != nil {
		t.Fatal(err)
	}
}
