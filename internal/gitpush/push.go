// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/go-vcs/forge/internal/gitrepo"
	"github.com/go-vcs/forge/internal/store"
)

// AccessReader reads a repository's collaborators and protected refs (the
// store, behind the admin API).
type AccessReader interface {
	GetRepoAccess(ctx context.Context, owner, repo string) (store.RepoAccess, error)
}

// Limits bound one push. A zero field takes its default.
type Limits struct {
	MaxCommands     int   // ref updates in one push (100)
	MaxRefNameBytes int   // one ref name (1024)
	MaxRequestBytes int64 // the command list (1 MiB)
	MaxPackBytes    int64 // the pack (512 MiB)
	MaxObjects      uint32
}

// Default bounds.
const (
	DefaultMaxCommands     = 100
	DefaultMaxRefNameBytes = 1024
	DefaultMaxRequestBytes = 1 << 20
	DefaultMaxPackBytes    = 512 << 20
	DefaultMaxObjects      = 1_000_000
)

func (l Limits) withDefaults() Limits {
	if l.MaxCommands <= 0 {
		l.MaxCommands = DefaultMaxCommands
	}
	if l.MaxRefNameBytes <= 0 {
		l.MaxRefNameBytes = DefaultMaxRefNameBytes
	}
	if l.MaxRequestBytes <= 0 {
		l.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if l.MaxPackBytes <= 0 {
		l.MaxPackBytes = DefaultMaxPackBytes
	}
	if l.MaxObjects == 0 {
		l.MaxObjects = DefaultMaxObjects
	}
	return l
}

// Pusher serves git-receive-pack for the forge.
type Pusher struct {
	Repos  *gitrepo.Service
	Access AccessReader
	Wire   Wire
	// Objects opens the object store of the bare repository in dir.
	Objects func(dir string) Objects
	Limits  Limits
	Agent   string

	locks Locks
}

// New returns a Pusher over the git binary, with StdWire.
func New(repos *gitrepo.Service, access AccessReader, lim Limits) *Pusher {
	return &Pusher{
		Repos: repos, Access: access, Wire: StdWire{}, Limits: lim,
		Objects: func(dir string) Objects { return &GitObjects{Dir: dir, Git: repos.Git} },
	}
}

// Locks serializes pushes per repository. A lock that is waited for gives way
// to its context, so a stalled client cannot queue others behind a dead one.
type Locks struct {
	mu sync.Mutex
	m  map[string]*lockEntry
}

type lockEntry struct {
	ch   chan struct{}
	refs int
}

// Lock takes the lock of key and returns its release.
func (l *Locks) Lock(ctx context.Context, key string) (func(), error) {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*lockEntry{}
	}
	e := l.m[key]
	if e == nil {
		e = &lockEntry{ch: make(chan struct{}, 1)}
		l.m[key] = e
	}
	e.refs++
	l.mu.Unlock()
	drop := func() {
		l.mu.Lock()
		if e.refs--; e.refs == 0 {
			delete(l.m, key)
		}
		l.mu.Unlock()
	}
	select {
	case e.ch <- struct{}{}:
		return func() { <-e.ch; drop() }, nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}

// Held reports how many repositories have a lock held or awaited.
func (l *Locks) Held() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// Serve runs one git-receive-pack session for login on repository n: it
// advertises the references, reads the commands and the pack, applies the push
// policy and answers. It returns ErrDenied for an account that may read the
// repository but not push to it, and gitrepo.ErrNotFound for one that may not
// read it. A push the policy refuses is reported to the client, not returned.
func (p *Pusher) Serve(ctx context.Context, n gitrepo.Name, login string, in io.Reader, out io.Writer) error {
	dir, err := p.Repos.Dir(n, login)
	if err != nil {
		return err
	}
	acc, err := p.Access.GetRepoAccess(ctx, n.Owner, n.Repo)
	if err != nil {
		return fmt.Errorf("reading repository access: %w", err)
	}
	if !acc.MayPush(login) {
		return ErrDenied
	}
	lim := p.Limits.withDefaults()
	obj := p.Objects(dir)
	refs, head, err := obj.Refs(ctx)
	if err != nil {
		return fmt.Errorf("listing references: %w", err)
	}
	if err := p.Wire.Advertise(out, refs, p.Agent); err != nil {
		return err
	}
	req, err := p.Wire.ParseRequest(in, RequestLimits{MaxCommands: lim.MaxCommands, MaxRefNameBytes: lim.MaxRefNameBytes, MaxBytes: lim.MaxRequestBytes})
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil // nothing to push
		}
		return err
	}
	rep, err := p.apply(ctx, n, obj, acc, head, req, in, lim)
	if err != nil {
		return err
	}
	if err := p.Wire.WriteReport(out, req.Caps, rep); err != nil {
		return err
	}
	refused := 0
	for _, r := range rep.Results {
		if r.Err != "" {
			refused++
		}
	}
	if refused > 0 && rep.UnpackErr == "" {
		return p.Wire.Message(out, req.Caps, fmt.Sprintf("forge: %d of %d ref updates refused", refused, len(rep.Results)))
	}
	return nil
}

const atomicMsg = "atomic push failed"

// noObjects is the Incoming of a push that carries no pack (only deletions, or
// every command already refused).
type noObjects struct{}

func (noObjects) Connected(context.Context, []string) error { return nil }
func (noObjects) Type(context.Context, string) (string, error) {
	return "", errors.New("no pack")
}
func (noObjects) IsAncestor(context.Context, string, string) (bool, error) {
	return false, errors.New("no pack")
}
func (noObjects) Commit() error { return nil }
func (noObjects) Abort()        {}

// decision is the state of one push while the policy is applied: why[i] is "" while
// command i is still allowed, else the reason it is refused.
type decision struct {
	req *Request
	why []string
}

func (d *decision) allowed(i int) bool { return d.why[i] == "" }

// atomicFails marks every still-allowed command refused if the push is atomic
// and any command is refused.
func (d *decision) atomicFails() bool {
	if !d.req.Caps.Atomic {
		return false
	}
	failed := false
	for _, w := range d.why {
		failed = failed || w != ""
	}
	if failed {
		for i := range d.why {
			if d.allowed(i) {
				d.why[i] = atomicMsg
			}
		}
	}
	return failed
}

func (p *Pusher) apply(ctx context.Context, n gitrepo.Name, obj Objects, acc store.RepoAccess, head string, req *Request, pack io.Reader, lim Limits) (*Report, error) {
	d := &decision{req: req, why: make([]string, len(req.Commands))}
	rep := &Report{Results: make([]RefResult, len(req.Commands))}
	finish := func() *Report {
		for i, c := range req.Commands {
			rep.Results[i] = RefResult{Ref: c.Ref, Err: d.why[i]}
		}
		return rep
	}
	for i, c := range req.Commands {
		switch {
		case c.Delete() && acc.Protects(c.Ref):
			d.why[i] = "protected ref: deletion refused"
		case c.Delete() && c.Ref == head:
			d.why[i] = "deletion of the current branch refused"
		}
	}
	d.atomicFails()

	needsPack := false
	for i, c := range req.Commands {
		needsPack = needsPack || (d.allowed(i) && !c.Delete())
	}
	var inc Incoming = noObjects{}
	switch {
	case needsPack:
		in, err := obj.Receive(ctx, pack, PackLimits{MaxBytes: lim.MaxPackBytes, MaxObjects: lim.MaxObjects})
		if err != nil {
			var rf *Refused
			if errors.As(err, &rf) {
				rep.UnpackErr = rf.Msg
				for i := range d.why {
					if d.allowed(i) {
						d.why[i] = "unpacker error"
					}
				}
				return finish(), nil
			}
			return nil, fmt.Errorf("receiving pack: %w", err)
		}
		defer in.Abort()
		inc = in
	case req.WantsPack:
		// Every command with a pack was refused, yet the client sends one: read it away, bounded.
		if _, err := io.Copy(io.Discard, io.LimitReader(pack, lim.MaxPackBytes)); err != nil {
			return nil, err
		}
	}

	var tips []string
	for i, c := range req.Commands {
		if !d.allowed(i) || c.Delete() {
			continue
		}
		if strings.HasPrefix(c.Ref, "refs/heads/") {
			if t, err := inc.Type(ctx, c.New); err != nil || t != "commit" {
				d.why[i] = "a branch must point to a commit"
				continue
			}
		}
		tips = append(tips, c.New)
	}
	if err := inc.Connected(ctx, tips); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		for i, c := range req.Commands {
			if d.allowed(i) && !c.Delete() {
				d.why[i] = "missing necessary objects"
			}
		}
	}
	for i, c := range req.Commands {
		if !d.allowed(i) || c.Create() || c.Delete() || !acc.Protects(c.Ref) {
			continue
		}
		ok, err := inc.IsAncestor(ctx, c.Old, c.New)
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err != nil:
			d.why[i] = "protected ref: cannot verify a fast-forward"
		case !ok:
			d.why[i] = "protected ref: non-fast-forward update refused"
		}
	}
	d.atomicFails()

	var ups []Update
	var idx []int
	for i, c := range req.Commands {
		if d.allowed(i) {
			ups = append(ups, Update{Ref: c.Ref, Old: c.Old, New: c.New})
			idx = append(idx, i)
		}
	}
	if len(ups) == 0 {
		return finish(), nil
	}
	unlock, err := p.locks.Lock(ctx, n.String())
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := inc.Commit(); err != nil {
		for _, i := range idx {
			d.why[i] = "internal error storing objects"
		}
		return finish(), nil
	}
	for k, msg := range obj.Update(ctx, ups, req.Caps.Atomic) {
		d.why[idx[k]] = msg
	}
	return finish(), nil
}
