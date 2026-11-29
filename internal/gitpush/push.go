// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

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
	// MaxObjectBytes bounds one inflated object and one delta's result (100 MiB);
	// MaxInflatedBytes bounds all of them together (1 GiB). Both are checked
	// before git builds anything. With the 4 sessions an account may hold, a push
	// is allowed about 4 x (2 x MaxObjectBytes) of git's memory (GIT_ALLOC_LIMIT
	// caps its single allocations at that figure).
	MaxObjectBytes   int64
	MaxInflatedBytes int64
	// ScanTimeout is the deadline of the scan of one pack (and of reading away a
	// refused push's pack), however slowly the client sends it (2 minutes).
	ScanTimeout time.Duration
	// Namespaces are the ref prefixes a push may create, move or delete (default
	// refs/heads/ and refs/tags/): refs/replace/, refs/notes/ and the rest change
	// what readers see and are an operator's choice.
	Namespaces []string
}

// Default bounds.
const (
	DefaultMaxCommands      = 100
	DefaultMaxRefNameBytes  = 1024
	DefaultMaxRequestBytes  = 1 << 20
	DefaultMaxPackBytes     = 512 << 20
	DefaultMaxObjects       = 1_000_000
	DefaultMaxObjectBytes   = 100 << 20
	DefaultMaxInflatedBytes = 1 << 30
)

// DefaultNamespaces are the ref prefixes a push may touch by default.
var DefaultNamespaces = []string{"refs/heads/", "refs/tags/"}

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
	if l.MaxObjectBytes <= 0 {
		l.MaxObjectBytes = DefaultMaxObjectBytes
	}
	if l.MaxInflatedBytes <= 0 {
		l.MaxInflatedBytes = DefaultMaxInflatedBytes
	}
	if len(l.Namespaces) == 0 {
		l.Namespaces = DefaultNamespaces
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

// lockClearer is implemented by an Objects that can remove the lock files a
// killed git left behind.
type lockClearer interface{ ClearStaleLocks() int }

// ClearStaleLocks removes, in every repository under the root, the ref lock
// files a killed git left, for each repository no push of this process holds. It
// returns how many it removed. Run it at startup and it finds no holder at all.
func (p *Pusher) ClearStaleLocks() int {
	dirs, _ := filepath.Glob(filepath.Join(p.Repos.Root, "*", "*.git"))
	n := 0
	for _, dir := range dirs {
		key := filepath.Base(filepath.Dir(dir)) + "/" + strings.TrimSuffix(filepath.Base(dir), ".git") // gitrepo.Name.String()
		unlock, err := p.locks.Lock(context.Background(), key)
		if err != nil {
			continue
		}
		if c, ok := p.Objects(dir).(lockClearer); ok {
			n += c.ClearStaleLocks()
		}
		unlock()
	}
	return n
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
	rep, err := p.apply(ctx, n, login, obj, acc, head, refs, req, in, lim)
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

func (d *decision) noneAllowed() bool {
	for i := range d.why {
		if d.allowed(i) {
			return false
		}
	}
	return true
}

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

// refPolicy refuses the commands that the ref names, the protection and the
// refs the repository holds forbid. It never trusts the bytes of a name: git
// keeps loose refs as files, so on a case- or normalisation-insensitive file
// system (APFS, HFS+, NTFS) "refs/heads/MAIN" IS "refs/heads/main". Names are
// therefore compared on store.FoldRef forms, whatever file system runs here, and
// a name that folds onto a DIFFERENT existing ref, or onto another command of
// the same push, is refused. A command already refused stays refused.
func refPolicy(acc store.RepoAccess, head string, refs []Ref, d *decision, namespaces []string) {
	exist := map[string][]string{}
	has := map[string]bool{}
	for _, r := range refs {
		k := store.FoldRef(r.Name)
		exist[k] = append(exist[k], r.Name)
		has[r.Name] = true
	}
	pushed := map[string]map[string]bool{} // fold -> the distinct names the commands use
	for _, c := range d.req.Commands {
		k := store.FoldRef(c.Ref)
		if pushed[k] == nil {
			pushed[k] = map[string]bool{}
		}
		pushed[k][c.Ref] = true
	}
	for i, c := range d.req.Commands {
		k := store.FoldRef(c.Ref)
		if !d.allowed(i) {
			continue
		}
		if len(pushed[k]) > 1 { // both commands are refused
			d.why[i] = "ref name collides with another ref of this push (case or normalisation)"
			continue
		}
		deleteOfExact := c.Delete() && has[c.Ref]
		collides := false
		for _, e := range exist[k] {
			collides = collides || e != c.Ref
		}
		switch {
		case !inNamespace(c.Ref, namespaces):
			d.why[i] = "ref namespace not accepted: only " + strings.Join(namespaces, " ") + " may be pushed"
		case aliasable(c.Ref):
			d.why[i] = "ref name holds characters a file system ignores or strips (zero-width, trailing dot or space)"
		case !c.Delete() && lockAlias(c.Ref):
			d.why[i] = "ref name ends in .lock (case or normalisation): it is the lock file of another ref"
		case c.Create() && !isASCII(c.Ref):
			d.why[i] = "new ref names must be ASCII"
		case collides && !deleteOfExact:
			d.why[i] = "ref name collides with an existing ref (case or normalisation)"
		case !c.Create() && !has[c.Ref]:
			// Only a name the repository lists is moved or deleted: any other
			// spelling may still be a file system's alias of a protected ref.
			d.why[i] = "ref does not exist under this exact name"
		case c.Delete() && acc.Protects(c.Ref):
			d.why[i] = "protected ref: deletion refused"
		case c.Delete() && head != "" && store.FoldRef(c.Ref) == store.FoldRef(head):
			d.why[i] = "deletion of the current branch refused"
		}
	}
}

func inNamespace(ref string, namespaces []string) bool {
	for _, ns := range namespaces {
		if strings.HasPrefix(ref, ns) && len(ref) > len(ns) {
			return true
		}
	}
	return false
}

// lockAlias reports a ref name one of whose components ends in ".lock" once
// folded the way a case- or normalisation-insensitive file system compares names
// (CheckRefName refuses the exact suffix only). git holds refs/heads/main as the
// FILE refs/heads/main.lock while it updates it: on APFS, HFS+ or NTFS the file
// of the branch "main.LOCK" is that lock, and a push to main finds it held.
// (A trailing dot or space, which NTFS strips, is refused by aliasable.)
func lockAlias(name string) bool {
	for _, comp := range strings.Split(store.FoldRef(name), "/") {
		if strings.HasSuffix(comp, ".lock") {
			return true
		}
	}
	return false
}

// aliasable reports a ref name a file system may store in another name's file:
// a default-ignorable code point (HFS+ skips U+200C, U+200D, U+FEFF and the
// like when it compares names) or a component that ends in '.' or ' ' (NTFS
// strips them). git keeps loose refs as files, so such a name can open the file
// of a protected ref.
func aliasable(name string) bool {
	for _, r := range name {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
			unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Cc, r) {
			return true
		}
	}
	for _, comp := range strings.Split(name, "/") {
		if strings.HasSuffix(comp, ".") || strings.HasSuffix(comp, " ") {
			return true
		}
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// objectPolicy refuses the commands whose objects are not what a push may set:
// a branch must be a commit, everything new must be connected, and a protected
// ref only moves forward.
func objectPolicy(ctx context.Context, inc Incoming, acc store.RepoAccess, d *decision) error {
	var tips []string
	for i, c := range d.req.Commands {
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
			return ctx.Err()
		}
		for i, c := range d.req.Commands {
			if d.allowed(i) && !c.Delete() {
				d.why[i] = "missing necessary objects"
			}
		}
	}
	for i, c := range d.req.Commands {
		if !d.allowed(i) || c.Create() || c.Delete() || !acc.Protects(c.Ref) {
			continue
		}
		ok, err := inc.IsAncestor(ctx, c.Old, c.New)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			d.why[i] = "protected ref: cannot verify a fast-forward"
		case !ok:
			d.why[i] = "protected ref: non-fast-forward update refused"
		}
	}
	return nil
}

func (p *Pusher) apply(ctx context.Context, n gitrepo.Name, login string, obj Objects, acc store.RepoAccess, head string, refs []Ref, req *Request, pack io.Reader, lim Limits) (*Report, error) {
	d := &decision{req: req, why: make([]string, len(req.Commands))}
	rep := &Report{Results: make([]RefResult, len(req.Commands))}
	finish := func() *Report {
		for i, c := range req.Commands {
			rep.Results[i] = RefResult{Ref: c.Ref, Err: d.why[i]}
		}
		return rep
	}
	refPolicy(acc, head, refs, d, lim.Namespaces)
	d.atomicFails()

	needsPack := false
	for i, c := range req.Commands {
		needsPack = needsPack || (d.allowed(i) && !c.Delete())
	}
	var inc Incoming = noObjects{}
	switch {
	case needsPack:
		in, err := obj.Receive(ctx, pack, PackLimits{
			MaxBytes: lim.MaxPackBytes, MaxObjects: lim.MaxObjects,
			MaxObjectBytes: lim.MaxObjectBytes, MaxInflatedBytes: lim.MaxInflatedBytes,
			Timeout: lim.ScanTimeout,
		})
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
		// Every command with a pack was refused, yet the client sends one: read it
		// away. The pack says where it ends, so the answer does not wait for EOF; the
		// read is bounded in bytes and in time.
		if err := drainPack(ctx, pack, PackLimits{
			MaxBytes: lim.MaxPackBytes, MaxObjects: lim.MaxObjects, MaxObjectBytes: lim.MaxObjectBytes,
			MaxInflatedBytes: lim.MaxInflatedBytes, Timeout: lim.ScanTimeout,
		}); err != nil {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	if err := objectPolicy(ctx, inc, acc, d); err != nil {
		return nil, err
	}
	d.atomicFails()
	if d.noneAllowed() {
		return finish(), nil
	}

	// The decision above used what was read before the client sent a byte, which
	// may be minutes old. Under the repository lock, immediately before the
	// compare-and-swap, access, protection and the refs are read again and the
	// whole policy is applied once more: a collaborator removed, an owner
	// disabled or a ref protected in the meantime is honoured; a command refused
	// stays refused.
	unlock, err := p.locks.Lock(ctx, n.String())
	if err != nil {
		return nil, fmt.Errorf("waiting for the repository: %w", err)
	}
	defer unlock()
	if c, ok := obj.(lockClearer); ok {
		c.ClearStaleLocks() // we hold the repository: no holder of ours owns these
	}
	acc, err = p.Access.GetRepoAccess(ctx, n.Owner, n.Repo)
	if err != nil {
		return nil, fmt.Errorf("reading repository access: %w", err)
	}
	if !acc.MayPush(login) {
		for i := range d.why {
			if d.allowed(i) {
				d.why[i] = "permission denied: access changed during the push"
			}
		}
		return finish(), nil
	}
	refs, head, err = obj.Refs(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing references: %w", err)
	}
	refPolicy(acc, head, refs, d, lim.Namespaces)
	if err := objectPolicy(ctx, inc, acc, d); err != nil {
		return nil, err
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
