// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	// SkipFsck turns off the check git runs on every object it ingests (git's
	// receive.fsckObjects, here on by default): a tree entry named ".git", a
	// ".gitmodules" that is a symlink or holds a hostile URL or path, a malformed
	// commit are refused instead of stored for a client to be hurt by.
	SkipFsck bool
	// StaleAfter is the age after which a quarantine left by a CRASHED push is
	// removed (0 is one hour). A quarantine of a push this process still serves
	// is never removed, however old.
	StaleAfter time.Duration
	// UnpackMaxBytes is the most a pack may be charged (every inflated byte and
	// delta result) to be unpacked by git unpack-objects, which holds its deltas
	// in memory; a larger pack goes to index-pack (0: DefaultUnpackMaxBytes).
	UnpackMaxBytes int64
	// PackTimeout bounds one git process that builds objects (0: 10 minutes).
	PackTimeout time.Duration
	// Observe, if set, is called with the arguments and the ProcessState of every
	// git process this runs once it has ended: a way to measure what git cost
	// (SysUsage), used by the tests that bound the memory a pack can make it hold.
	Observe func(args []string, ps *os.ProcessState)
	// Log receives what git said about a refused pack: the client is told only
	// that it was refused (nil: slog.Default()).
	Log *slog.Logger
}

const (
	incomingPrefix = "incoming-"
	maxStderr      = 4 << 10
	// DefaultUnpackMaxBytes is what unpack-objects may be asked to hold.
	DefaultUnpackMaxBytes = 32 << 20
)

// updateTimeout bounds one update-ref transaction, whatever the request does.
var updateTimeout = 30 * time.Second

// lockSettle is the age under which a lock file is left alone: a git process
// that is not ours may be about to remove it.
var lockSettle = 5 * time.Second

// ClearStaleLocks removes the lock files a killed git left in the repository
// (refs/**.lock, packed-refs.lock, HEAD.lock) and returns how many. The CALLER
// must hold the repository: no process of ours may be running git on it, which
// is what the push lock says. A file younger than lockSettle stays.
func (g *GitObjects) ClearStaleLocks() int {
	removed := 0
	rm := func(path string, d os.DirEntry) {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".lock") {
			return
		}
		if fi, err := d.Info(); err != nil || time.Since(fi.ModTime()) < lockSettle {
			return
		}
		if os.Remove(path) == nil {
			removed++
		}
	}
	filepath.WalkDir(filepath.Join(g.Dir, "refs"), func(path string, d os.DirEntry, err error) error {
		if err == nil {
			rm(path, d)
		}
		return nil
	})
	for _, f := range []string{"packed-refs.lock", "HEAD.lock"} {
		p := filepath.Join(g.Dir, f)
		if d, err := os.Lstat(p); err == nil {
			rm(p, fs.FileInfoToDirEntry(d))
		}
	}
	return removed
}

// live holds the quarantines of the pushes this process is serving. One process
// owns a repositories root (the push locks are in-process too), so the sweep
// of a crashed push's leftovers asks this set, not the clock, whether a
// directory is in use.
var live = struct {
	sync.Mutex
	dirs map[string]struct{}
}{dirs: map[string]struct{}{}}

func setLive(dir string, on bool) {
	live.Lock()
	defer live.Unlock()
	if on {
		live.dirs[dir] = struct{}{}
	} else {
		delete(live.dirs, dir)
	}
}

func isLive(dir string) bool {
	live.Lock()
	defer live.Unlock()
	_, ok := live.dirs[dir]
	return ok
}

func (g *GitObjects) log() *slog.Logger {
	if g.Log != nil {
		return g.Log
	}
	return slog.Default()
}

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

	createPackFile = func(name string) (packFile, error) { return os.Create(name) }
)

// packFile is the file the pack is received into.
type packFile interface {
	io.ReadWriteSeeker
	io.Closer
	Truncate(size int64) error
	Name() string
}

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
	return g.runCmd(ctx, false, extraEnv, stdin, stdout, args...)
}

// runCmd is run; with term, git is ended with SIGTERM (then killed after
// WaitDelay) so that it removes the lock files it holds: SIGKILL leaves them.
func (g *GitObjects) runCmd(ctx context.Context, term bool, extraEnv []string, stdin io.Reader, stdout io.Writer, args ...string) (stderr string, err error) {
	full := append([]string{"--git-dir=" + g.Dir, "-c", "core.hooksPath=" + os.DevNull, "-c", "core.fsmonitor=false"}, args...)
	c := exec.CommandContext(ctx, g.git(), full...)
	if term {
		// WaitDelay kills what SIGTERM did not end.
		c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	}
	c.Env = env(extraEnv...)
	c.Stdout = stdout
	var eb limitedBuf
	c.Stderr = &eb
	c.WaitDelay = 5 * time.Second
	if f, ok := stdin.(*os.File); ok {
		c.Stdin = f // a real file: nothing to pump, nothing to abandon
	} else if stdin != nil {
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
	if g.Observe != nil && c.ProcessState != nil {
		g.Observe(args, c.ProcessState)
	}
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
		dir := filepath.Join(g.Dir, "objects", e.Name())
		if isLive(dir) {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > age {
			os.RemoveAll(dir)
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
	setLive(q, true)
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
	if lim.MaxObjectBytes <= 0 {
		lim.MaxObjectBytes = DefaultMaxObjectBytes
	}
	if lim.MaxInflatedBytes <= 0 {
		lim.MaxInflatedBytes = DefaultMaxInflatedBytes
	}

	// The pack is read once from the client into a file, and walked as it comes,
	// so what it would inflate to is refused before git builds a byte of it.
	file, err := createPackFile(filepath.Join(q, "received.pack"))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// The scan has a deadline of its own, whatever the request's.
	sctx, scancel := context.WithTimeout(ctx, lim.scanTimeout())
	defer scancel()
	cr := &countingReader{r: &ctxReader{ctx: sctx, r: pack}, left: lim.MaxBytes - int64(len(hdr))}
	if _, err := file.Write(hdr[:]); err != nil {
		return nil, err
	}
	tee := &teeCount{r: cr, w: file}
	br := bufio.NewReaderSize(tee, 32<<10)
	bud, bases, serr := scanPackBases(br, n, lim)
	if cr.over {
		return nil, &Refused{Msg: fmt.Sprintf("pack exceeds the %d byte limit", lim.MaxBytes)}
	}
	if tee.err != nil {
		return nil, tee.err // the disk failed: ours, not the client's
	}
	if serr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if sctx.Err() != nil {
			return nil, &Refused{Msg: "pack not received in time"}
		}
		var rf *Refused
		if errors.As(serr, &rf) {
			return nil, serr
		}
		return nil, &Refused{Msg: "pack truncated or unreadable"}
	}
	// bufio may have read past the trailer: keep the pack, not what follows it.
	if err := file.Truncate(int64(len(hdr)) + tee.n - int64(br.Buffered())); err != nil {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	// A base the pack names and does not carry is read whole from the repository
	// by git (index-pack --fix-thin, unpack-objects) and a copy of it is appended
	// to what git keeps: charged here, from the repository's own sizes, BEFORE git
	// runs. The pack's own bytes were charged by the scan.
	if err := chargeThinBases(ctx, g, g.quarantineEnv(q), bud, bases); err != nil {
		return nil, err
	}
	charged := bud.spent

	unpackLimit := g.UnpackLimit
	if unpackLimit == 0 {
		unpackLimit = 100
	}
	unpackMax := g.UnpackMaxBytes
	if unpackMax <= 0 {
		unpackMax = DefaultUnpackMaxBytes
	}
	var args []string
	switch {
	// unpack-objects keeps every delta of the pack in memory until its base
	// arrives: above what it may hold, index-pack, which streams to disk.
	case n < unpackLimit && charged <= uint64(unpackMax):
		args = []string{"unpack-objects", "-q"}
	default:
		args = []string{"index-pack", "--stdin", "--fix-thin", "--max-input-size=" + strconv.FormatInt(lim.MaxBytes, 10)}
	}
	if !g.SkipFsck {
		args = append(args, "--strict")
	}
	// Bounds on what git may spend on a pack that passed the scan: no single
	// allocation above twice the largest object, one delta thread, a small delta
	// cache, and a wall-clock limit.
	args = append([]string{"-c", "pack.threads=1", "-c", "core.deltaBaseCacheLimit=32m"}, args...)
	env := append(g.quarantineEnv(q), "GIT_ALLOC_LIMIT="+strconv.FormatInt(2*lim.MaxObjectBytes, 10))
	to := g.PackTimeout
	if to <= 0 {
		to = 10 * time.Minute
	}
	pctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	se, err := g.run(pctx, env, file, io.Discard, args...)
	os.Remove(file.Name())
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// What git said names paths and objects of this server: the client learns
		// only that the pack was refused.
		g.log().Info("pack rejected", "repo", g.Dir, "git", firstLine(se))
		return nil, &Refused{Msg: "pack rejected: invalid or unsafe objects"}
	}
	if !g.SkipFsck {
		if err := g.checkTrees(ctx, q); err != nil {
			return nil, err // a *Refused, the context's error, or ours
		}
	}
	ok = true
	return in, nil
}

// ctxReader gives up a blocked read when ctx ends (a client that stalls). The
// abandoned read finishes into a private buffer when the source is closed.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	buf := make([]byte, len(p))
	go func() {
		n, err := c.r.Read(buf)
		ch <- res{buf[:n], err}
	}()
	select {
	case r := <-ch:
		return copy(p, r.b), r.err
	case <-c.ctx.Done():
		return 0, c.ctx.Err()
	}
}

// teeCount copies what is read to w and counts it; err keeps a failed write
// (the file system's fault, which the scan would otherwise report as the pack's).
type teeCount struct {
	r   io.Reader
	w   io.Writer
	n   int64
	err error
}

func (t *teeCount) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.n += int64(n)
		if _, werr := t.w.Write(p[:n]); werr != nil {
			t.err = werr
			return n, werr
		}
	}
	return n, err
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
	defer setLive(in.dir, false)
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
	setLive(in.dir, false)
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
		if ctx.Err() != nil { // not begun: nothing to undo
			return "push aborted: " + ctx.Err().Error()
		}
		// Once begun the transaction is not the request's to cancel: a SIGKILL
		// leaves the lock files it holds, and the ref then answers "locked"
		// forever. It runs on its own short deadline, ended by SIGTERM.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), updateTimeout)
		defer cancel()
		se, err := g.runCmd(uctx, true, nil, strings.NewReader(in.String()), io.Discard, "update-ref", "--stdin")
		if err == nil {
			return ""
		}
		if uctx.Err() != nil {
			return "push aborted: " + uctx.Err().Error()
		}
		// git's own words name paths and locks: the log keeps them, the client
		// learns only the cause.
		g.log().Info("ref update failed", "repo", g.Dir, "git", firstLine(se))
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
