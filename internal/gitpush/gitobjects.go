// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// GitObjects implements Objects with the git binary, the way git's own
// receive-pack does (git-receive-pack(1)): the pack is ingested into a
// quarantine directory that sees the repository's objects as an alternate, the
// objects are checked there, and only then migrated into the repository. No
// hook is ever run (core.hooksPath is /dev/null) and nothing the client sent is
// executed.
type GitObjects struct {
	Dir string // the bare repository
	Git string // the git executable ("" for the one on PATH)
	// UnpackLimit is the object count under which a pack is unpacked to loose
	// objects instead of kept as a pack (git's receive.unpackLimit; 0 is 100).
	UnpackLimit uint32
	// Strict makes git check every object it ingests (git's receive.fsckObjects).
	Strict bool
	// StaleAfter is the age after which a quarantine left by a crashed push is
	// removed (0 is one hour).
	StaleAfter time.Duration
}

const (
	incomingPrefix = "incoming-"
	maxStderr      = 4 << 10
)

var _ Objects = (*GitObjects)(nil)

// setupError is a failure of ours before git ran: not the client's pack.
type setupError struct{ error }

func (e *setupError) Unwrap() error { return e.error }

// The file-system calls whose failure cannot be provoked on a healthy disk, as
// variables so a test can make them fail and assert the push fails with them.
var (
	osPipe     = os.Pipe
	osMkdir    = os.Mkdir
	osMkdirAll = os.MkdirAll
	osReadDir  = os.ReadDir
)

func (g *GitObjects) git() string {
	if g.Git != "" {
		return g.Git
	}
	return "git"
}

// env is the environment every git process runs under: no user or system
// configuration, no prompt, no pager.
func env(extra ...string) []string {
	e := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.DevNull, "LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1",
	}
	return append(e, extra...)
}

type limitedBuf struct{ bytes.Buffer }

func (b *limitedBuf) Write(p []byte) (int, error) {
	if room := maxStderr - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// run runs git in the repository and returns its stdout, its trimmed stderr and
// its error. extraEnv adds to env().
func (g *GitObjects) run(ctx context.Context, extraEnv []string, stdin io.Reader, stdout io.Writer, args ...string) (stderr string, err error) {
	full := append([]string{"--git-dir=" + g.Dir, "-c", "core.hooksPath=" + os.DevNull, "-c", "core.fsmonitor=false"}, args...)
	c := exec.CommandContext(ctx, g.git(), full...)
	c.Env = env(extraEnv...)
	c.Stdout = stdout
	var eb limitedBuf
	c.Stderr = &eb
	c.WaitDelay = 5 * time.Second
	if stdin != nil {
		// exec's own stdin copier would block Wait for as long as stdin does,
		// WaitDelay or not (it forces the pipes shut, then still waits for the
		// copier, which sits in a Read of a stalled client). We own the pipe
		// instead: the child reads a real file, and the pump that feeds it is
		// abandoned when git is done, ending with the transport.
		pr, pw, perr := osPipe()
		if perr != nil {
			return "", &setupError{perr}
		}
		defer pr.Close()
		defer pw.Close()
		c.Stdin = pr
		go func() {
			io.Copy(pw, stdin)
			pw.Close()
		}()
	}
	err = c.Run()
	return strings.TrimSpace(eb.String()), err
}

func (g *GitObjects) out(ctx context.Context, extraEnv []string, args ...string) (string, error) {
	var b bytes.Buffer
	se, err := g.run(ctx, extraEnv, nil, &b, args...)
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, se)
	}
	return b.String(), nil
}

// Refs implements Objects.
func (g *GitObjects) Refs(ctx context.Context) ([]Ref, string, error) {
	s, err := g.out(ctx, nil, "for-each-ref", "--format=%(objectname) %(refname)")
	if err != nil {
		return nil, "", err
	}
	var refs []Ref
	for _, l := range strings.Split(s, "\n") {
		if l == "" {
			continue
		}
		id, name, ok := strings.Cut(l, " ")
		if !ok || !validID(id) || CheckRefName(name) != nil {
			continue // a ref git lists that this protocol cannot carry
		}
		refs = append(refs, Ref{Name: name, ID: id})
	}
	head, err := g.out(ctx, nil, "symbolic-ref", "-q", "HEAD")
	if err != nil { // a detached or missing HEAD
		head = ""
	}
	return refs, strings.TrimSpace(head), nil
}

type incoming struct {
	g    *GitObjects
	dir  string // the quarantine
	done bool
}

func (g *GitObjects) quarantineEnv(dir string) []string {
	return []string{"GIT_OBJECT_DIRECTORY=" + dir, "GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(g.Dir, "objects")}
}

func (g *GitObjects) sweep() {
	age := g.StaleAfter
	if age <= 0 {
		age = time.Hour
	}
	ents, _ := os.ReadDir(filepath.Join(g.Dir, "objects")) // unreadable: nothing to sweep
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), incomingPrefix) {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > age {
			os.RemoveAll(filepath.Join(g.Dir, "objects", e.Name()))
		}
	}
}

// countingReader refuses to read past max bytes, remembering that it did.
type countingReader struct {
	r    io.Reader
	left int64
	over bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		// Only an extra byte proves the pack is over the bound.
		var b [1]byte
		if n, _ := c.r.Read(b[:]); n > 0 {
			c.over = true
		}
		if c.over {
			return 0, errors.New("pack exceeds the size limit")
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// Receive implements Objects.
func (g *GitObjects) Receive(ctx context.Context, pack io.Reader, lim PackLimits) (Incoming, error) {
	g.sweep()
	var hdr [12]byte
	if _, err := io.ReadFull(pack, hdr[:]); err != nil {
		return nil, &Refused{Msg: "pack truncated before its header"}
	}
	if string(hdr[:4]) != "PACK" {
		return nil, &Refused{Msg: "no pack follows the commands"}
	}
	if v := binary.BigEndian.Uint32(hdr[4:8]); v != 2 && v != 3 {
		return nil, &Refused{Msg: fmt.Sprintf("unsupported pack version %d", v)}
	}
	n := binary.BigEndian.Uint32(hdr[8:12])
	if lim.MaxObjects > 0 && n > lim.MaxObjects {
		return nil, &Refused{Msg: fmt.Sprintf("pack holds %d objects, the limit is %d", n, lim.MaxObjects)}
	}
	q, err := os.MkdirTemp(filepath.Join(g.Dir, "objects"), incomingPrefix)
	if err != nil {
		return nil, err
	}
	in := &incoming{g: g, dir: q}
	ok := false
	defer func() {
		if !ok {
			in.Abort()
		}
	}()
	if err := osMkdir(filepath.Join(q, "pack"), 0o755); err != nil {
		return nil, err
	}
	cr := &countingReader{r: pack, left: lim.MaxBytes - int64(len(hdr))}
	src := io.MultiReader(bytes.NewReader(hdr[:]), cr)
	unpackLimit := g.UnpackLimit
	if unpackLimit == 0 {
		unpackLimit = 100
	}
	var args []string
	switch {
	case n < unpackLimit:
		args = []string{"unpack-objects", "-q"}
	default:
		args = []string{"index-pack", "--stdin", "--fix-thin"}
	}
	if g.Strict {
		args = append(args, "--strict")
	}
	se, err := g.run(ctx, g.quarantineEnv(q), src, io.Discard, args...)
	if cr.over {
		return nil, &Refused{Msg: fmt.Sprintf("pack exceeds the %d byte limit", lim.MaxBytes)}
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var su *setupError
		if errors.As(err, &su) {
			return nil, err
		}
		return nil, &Refused{Msg: "pack rejected: " + firstLine(se)}
	}
	ok = true
	return in, nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	if l == "" {
		return "invalid pack"
	}
	return l
}

func (in *incoming) env() []string { return in.g.quarantineEnv(in.dir) }

// Connected implements Incoming (git's own check: everything reachable from the
// new tips, and not from an existing ref, must be present).
func (in *incoming) Connected(ctx context.Context, tips []string) error {
	if len(tips) == 0 {
		return nil
	}
	se, err := in.g.run(ctx, in.env(), strings.NewReader(strings.Join(tips, "\n")+"\n"), io.Discard,
		"rev-list", "--objects", "--stdin", "--not", "--all", "--quiet")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("missing necessary objects: %s", firstLine(se))
	}
	return nil
}

// Type implements Incoming.
func (in *incoming) Type(ctx context.Context, id string) (string, error) {
	s, err := in.g.out(ctx, in.env(), "cat-file", "-t", id)
	return strings.TrimSpace(s), err
}

// IsAncestor implements Incoming.
func (in *incoming) IsAncestor(ctx context.Context, old, new string) (bool, error) {
	_, err := in.g.run(ctx, in.env(), nil, io.Discard, "merge-base", "--is-ancestor", old, new)
	var ee *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return false, nil
	}
	return false, err
}

// Commit implements Incoming: packs first (the .pack before its .idx, so an
// index never names a missing pack), then loose objects.
func (in *incoming) Commit() error {
	if in.done {
		return nil
	}
	in.done = true
	objs := filepath.Join(in.g.Dir, "objects")
	pdir := filepath.Join(in.dir, "pack")
	ents, err := osReadDir(pdir)
	if err != nil {
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return packRank(ents[i].Name()) < packRank(ents[j].Name()) })
	for _, e := range ents {
		if err := os.Rename(filepath.Join(pdir, e.Name()), filepath.Join(objs, "pack", e.Name())); err != nil {
			return err
		}
	}
	top, err := osReadDir(in.dir)
	if err != nil {
		return err
	}
	for _, d := range top {
		if !d.IsDir() || len(d.Name()) != 2 {
			continue
		}
		if err := osMkdirAll(filepath.Join(objs, d.Name()), 0o755); err != nil {
			return err
		}
		fs, err := osReadDir(filepath.Join(in.dir, d.Name()))
		if err != nil {
			return err
		}
		for _, f := range fs {
			if err := os.Rename(filepath.Join(in.dir, d.Name(), f.Name()), filepath.Join(objs, d.Name(), f.Name())); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(in.dir)
}

func packRank(name string) int {
	switch filepath.Ext(name) {
	case ".pack":
		return 0
	case ".idx":
		return 2
	}
	return 1
}

// Abort implements Incoming.
func (in *incoming) Abort() {
	in.done = true
	os.RemoveAll(in.dir)
}

// Update implements Objects with git update-ref, whose lock files and old-value
// check are the compare-and-swap: a ref that moved since the client looked is
// refused, never overwritten.
func (g *GitObjects) Update(ctx context.Context, ups []Update, atomic bool) []string {
	res := make([]string, len(ups))
	apply := func(group []int) string {
		var in strings.Builder
		in.WriteString("start\n")
		for _, i := range group {
			u := ups[i]
			if u.New == ZeroID {
				fmt.Fprintf(&in, "delete %s %s\n", u.Ref, u.Old)
			} else {
				fmt.Fprintf(&in, "update %s %s %s\n", u.Ref, u.New, u.Old)
			}
		}
		in.WriteString("prepare\ncommit\n")
		se, err := g.run(ctx, nil, strings.NewReader(in.String()), io.Discard, "update-ref", "--stdin")
		if err == nil {
			return ""
		}
		if ctx.Err() != nil {
			return "push aborted: " + ctx.Err().Error()
		}
		_ = se // git's own words name paths and locks; the client learns only the cause
		return "ref moved or is locked: fetch and retry"
	}
	if atomic {
		all := make([]int, len(ups))
		for i := range all {
			all[i] = i
		}
		if msg := apply(all); msg != "" {
			for i := range res {
				res[i] = msg
			}
		}
		return res
	}
	for i := range ups {
		res[i] = apply([]int{i})
	}
	return res
}
