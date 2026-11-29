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
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestGitExecutableIsHonoured(t *testing.T) {
	f := newFixture(t)
	g := &GitObjects{Dir: f.bare, Git: filepath.Join(t.TempDir(), "no-such-git")}
	if _, _, err := g.Refs(t.Context()); err == nil {
		t.Error("a git executable that does not exist must fail Refs, not fall back to PATH")
	}
}

func TestCountingReaderRefusesPastTheBound(t *testing.T) {
	cr := &countingReader{r: strings.NewReader("abcdef"), left: 4}
	got, err := readAllErr(cr)
	if err == nil || cr.over != true {
		t.Errorf("a source longer than the bound must be refused: %q, %v, over=%v", got, err, cr.over)
	}
	cr = &countingReader{r: strings.NewReader("abcd"), left: 4}
	got, err = readAllErr(cr)
	if err != nil || string(got) != "abcd" || cr.over {
		t.Errorf("a source of exactly the bound is accepted: %q, %v, over=%v", got, err, cr.over)
	}
}

func readAllErr(r *countingReader) ([]byte, error) {
	var out bytes.Buffer
	buf := make([]byte, 3)
	for {
		n, err := r.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			if err.Error() == "EOF" {
				err = nil
			}
			return out.Bytes(), err
		}
	}
}

func TestFirstLine(t *testing.T) {
	for in, want := range map[string]string{"": "invalid pack", "\nrest": "invalid pack", "one\ntwo": "one", "only": "only"} {
		if got := firstLine(in); got != want {
			t.Errorf("firstLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReceiveGivesWayToItsContext(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	pr, pw := pipeWith(good[:len(good)/2])
	defer pw.Close()
	_, err := (&GitObjects{Dir: f.bare}).Receive(ctx, pr, PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a stalled pack must fail with its context, not as a bad pack: %v", err)
	}
}

func TestReceiveQuarantineCreationFailure(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("permission bits do not bind root, nor Windows")
	}
	f := newFixture(t)
	objs := filepath.Join(f.bare, "objects")
	if err := os.Chmod(objs, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(objs, 0o755) })
	empty := gitRaw(t, f.work, "", "pack-objects", "--stdout", "-q")
	_, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(empty), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	var rf *Refused
	if err == nil || asRefused(err, &rf) {
		t.Errorf("an unwritable repository is an infrastructure failure, not a refused pack: %v", err)
	} else if !strings.Contains(err.Error(), incomingPrefix) || !errors.Is(err, os.ErrPermission) {
		t.Errorf("the quarantine's own failure must be the one reported: %v", err)
	}
}

func TestConnectedGuards(t *testing.T) {
	f := newFixture(t)
	empty := gitRaw(t, f.work, "", "pack-objects", "--stdout", "-q")
	in, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(empty), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Abort()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := in.Connected(ctx, nil); err != nil {
		t.Errorf("no tips: nothing to check, nothing to run: %v", err)
	}
	if err := in.Connected(ctx, []string{f.base}); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled check reports its context, not a missing object: %v", err)
	}
}

func TestCommitTwiceAndFailures(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	lim := PackLimits{MaxBytes: 1 << 20, MaxObjects: 100}

	in, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(good), lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := in.Commit(); err != nil {
		t.Errorf("a second Commit is a no-op: %v", err)
	}
	if !f.has(t, next) {
		t.Error("the committed objects are in the repository")
	}

	// the quarantine lost its pack directory
	g := &GitObjects{Dir: f.bare}
	in, err = g.Receive(t.Context(), bytes.NewReader(good), lim)
	if err != nil {
		t.Fatal(err)
	}
	q := in.(*incoming).dir
	os.RemoveAll(filepath.Join(q, "pack"))
	if err := in.Commit(); err == nil {
		t.Error("a quarantine without its pack directory cannot be committed")
	}
	in.Abort()

	// a kept pack cannot move: the destination directory is gone
	g = &GitObjects{Dir: f.bare, UnpackLimit: 1}
	in, err = g.Receive(t.Context(), bytes.NewReader(good), lim)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(f.bare, "objects", "pack")
	os.RemoveAll(dst)
	if err := in.Commit(); err == nil {
		t.Error("a pack that cannot be moved must fail Commit")
	}
	in.Abort()
}

func TestCommitFailsWhenALooseObjectCannotMove(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("permission bits do not bind root, nor Windows")
	}
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	in, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(good), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Abort()
	q := in.(*incoming).dir
	ents, err := os.ReadDir(q)
	if err != nil {
		t.Fatal(err)
	}
	locked := 0
	for _, e := range ents {
		if e.IsDir() && len(e.Name()) == 2 {
			d := filepath.Join(f.bare, "objects", e.Name())
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(d, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(d, 0o755) })
			locked++
		}
	}
	if locked == 0 {
		t.Fatal("the pack was expected to unpack to loose objects")
	}
	if err := in.Commit(); err == nil {
		t.Error("an object that cannot be moved must fail Commit, never be dropped silently")
	}
}

func TestUpdateReportsAnAbortedPush(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	g := &GitObjects{Dir: f.bare}
	for _, atomic := range []bool{false, true} {
		got := g.Update(ctx, []Update{{Ref: "refs/heads/x", Old: ZeroID, New: f.base}}, atomic)
		if len(got) != 1 || !strings.HasPrefix(got[0], "push aborted") {
			t.Errorf("atomic=%v: a cancelled update says so: %q", atomic, got)
		}
	}
	if len(g.Update(t.Context(), nil, false)) != 0 {
		t.Error("no updates, no results")
	}
}

func failReadDirOn(t *testing.T, nth int) {
	t.Helper()
	orig := osReadDir
	calls := 0
	osReadDir = func(name string) ([]os.DirEntry, error) {
		calls++
		if calls == nth {
			return nil, errors.New("injected readdir failure")
		}
		return orig(name)
	}
	t.Cleanup(func() { osReadDir = orig })
}

func TestCommitFailsOnEachReadDir(t *testing.T) {
	for _, nth := range []int{1, 2, 3} {
		f := newFixture(t)
		next := f.commit(t, "two")
		good := f.pack(t, next, f.base)
		in, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(good), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
		if err != nil {
			t.Fatal(err)
		}
		failReadDirOn(t, nth)
		if err := in.Commit(); err == nil || !strings.Contains(err.Error(), "injected readdir failure") {
			t.Errorf("ReadDir call %d failing must fail Commit with its error: %v", nth, err)
		}
		in.Abort()
	}
}

func TestCommitFailsWhenAnObjectDirectoryCannotBeMade(t *testing.T) {
	f := newFixture(t)
	next := f.commit(t, "two")
	good := f.pack(t, next, f.base)
	in, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(good), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Abort()
	ents, _ := os.ReadDir(in.(*incoming).dir)
	for _, e := range ents { // the destinations exist, so only the error of MkdirAll can stop Commit
		if e.IsDir() && len(e.Name()) == 2 {
			os.MkdirAll(filepath.Join(f.bare, "objects", e.Name()), 0o755)
		}
	}
	orig := osMkdirAll
	osMkdirAll = func(string, os.FileMode) error { return errors.New("injected mkdir failure") }
	t.Cleanup(func() { osMkdirAll = orig })
	if err := in.Commit(); err == nil || !strings.Contains(err.Error(), "injected mkdir failure") {
		t.Errorf("a failed MkdirAll must fail Commit: %v", err)
	}
}

func TestReceiveFailsWhenItsResourcesCannot(t *testing.T) {
	f := newFixture(t)
	empty := gitRaw(t, f.work, "", "pack-objects", "--stdout", "-q")
	lim := PackLimits{MaxBytes: 1 << 20, MaxObjects: 100}
	var rf *Refused

	origMkdir := osMkdir
	osMkdir = func(string, os.FileMode) error { return errors.New("injected mkdir failure") }
	_, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(empty), lim)
	osMkdir = origMkdir
	if err == nil || asRefused(err, &rf) {
		t.Errorf("a quarantine that cannot be laid out is an infrastructure failure: %v", err)
	}
	if d := f.incomingDirs(t); len(d) != 0 {
		t.Errorf("quarantine left behind: %v", d)
	}

	in, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(empty), lim)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Abort()
	origPipe := osPipe
	osPipe = func() (*os.File, *os.File, error) { return nil, nil, errors.New("injected pipe failure") }
	err = in.Connected(t.Context(), []string{f.base})
	osPipe = origPipe
	if err == nil || asRefused(err, &rf) {
		t.Errorf("a pipe that cannot be made is an infrastructure failure: %v", err)
	}
}
