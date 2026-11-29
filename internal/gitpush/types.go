// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

// Package gitpush is the forge side of git push (git-receive-pack,
// gitprotocol-pack): it decides, in process, who may move which ref, from the
// parsed command list and the received pack, BEFORE any ref moves. There are no
// hooks and no callback token: the policy is code in this package, fed by the
// admin API's collaborators and protected refs.
//
// The protocol bytes and the object store are behind two narrow interfaces, so
// the forge does not care who implements them:
//
//   - Wire parses the command list, writes the advertisement and the
//     report-status. StdWire is the implementation in this package; it is to be
//     replaced by go-vcs/gitproto/receivepack when that ships.
//   - Objects ingests a pack into a quarantine, checks connectivity, and moves
//     refs by compare-and-swap. GitObjects drives the git binary (index-pack,
//     unpack-objects, rev-list, update-ref), the way git's own receive-pack
//     does; gitproto's pack indexer may replace it where measurement says so.
package gitpush

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

// ZeroID is the all-zero object id: "no object" in a command.
var ZeroID = strings.Repeat("0", 40)

// Command is one reference update command.
type Command struct {
	Old string // the id the client believes the ref has; ZeroID creates it
	New string // the id to set; ZeroID deletes the ref
	Ref string // full ref name, already checked like git check-ref-format
}

// Create reports whether the command creates the ref.
func (c Command) Create() bool { return c.Old == ZeroID }

// Delete reports whether the command deletes the ref.
func (c Command) Delete() bool { return c.New == ZeroID }

// Caps are the capabilities the client asked for.
type Caps struct {
	ReportStatus bool
	Atomic       bool
	SideBand64k  bool
	Quiet        bool
	OfsDelta     bool
	Agent        string
}

// Request is a parsed command list. The pack, if any, follows it on the stream.
type Request struct {
	Commands []Command
	Caps     Caps
	// WantsPack is false only when every command is a delete: then no pack is sent.
	WantsPack bool
}

// RefResult is the outcome of one command; Err is "" for success, else one
// line shown to the client.
type RefResult struct {
	Ref string
	Err string
}

// Report is the outcome of a whole push.
type Report struct {
	UnpackErr string // "" for "unpack ok"
	Results   []RefResult
}

// Ref is an advertised reference.
type Ref struct{ Name, ID string }

// RequestLimits bound what the command list may cost.
type RequestLimits struct {
	MaxCommands     int   // commands in one push
	MaxRefNameBytes int   // one ref name
	MaxBytes        int64 // bytes read before the pack
}

// Wire is the protocol side: the part gitproto/receivepack is to provide.
type Wire interface {
	// Advertise writes the receive-pack reference advertisement.
	Advertise(w io.Writer, refs []Ref, agent string) error
	// ParseRequest reads the command list and nothing past it. It returns
	// io.EOF for a client that found nothing to push, and *ProtocolError for
	// anything malformed or over lim.
	ParseRequest(r io.Reader, lim RequestLimits) (*Request, error)
	// WriteReport writes the report-status reply in the form caps asked for.
	WriteReport(w io.Writer, caps Caps, rep *Report) error
	// Message writes a human-readable line the client shows as "remote: ...".
	Message(w io.Writer, caps Caps, msg string) error
}

// ProtocolError is a refusal caused by the client's request.
type ProtocolError struct{ Msg string }

func (e *ProtocolError) Error() string { return "gitpush: " + e.Msg }

// PackLimits bound one received pack.
type PackLimits struct {
	MaxBytes   int64  // bytes of pack read from the client
	MaxObjects uint32 // objects the pack header may announce
	// MaxObjectBytes bounds the inflated size of one object, and the size a delta
	// builds (0: DefaultMaxObjectBytes).
	MaxObjectBytes int64
	// MaxInflatedBytes bounds the sum of every object's inflated size and every
	// delta's result size (0: DefaultMaxInflatedBytes).
	MaxInflatedBytes int64
	// Timeout is the deadline of the scan of one pack, however slowly the client
	// sends it (0: DefaultScanTimeout).
	Timeout time.Duration
}

// DefaultScanTimeout bounds the scan of one pack.
const DefaultScanTimeout = 2 * time.Minute

func (l PackLimits) scanTimeout() time.Duration {
	if l.Timeout <= 0 {
		return DefaultScanTimeout
	}
	return l.Timeout
}

// Refused is returned by Objects.Receive for a pack the policy refuses (too
// big, too many objects, malformed); the message is shown to the client.
type Refused struct{ Msg string }

func (e *Refused) Error() string { return e.Msg }

// Update is one compare-and-swap ref change: Ref must hold Old (ZeroID: must
// not exist) and becomes New (ZeroID: deleted).
type Update struct{ Ref, Old, New string }

// Incoming is a received pack that is not yet visible in the repository.
type Incoming interface {
	// Connected checks that everything reachable from tips is present, in the
	// pack or already in the repository.
	Connected(ctx context.Context, tips []string) error
	// Type returns "commit", "tree", "blob" or "tag" for an object.
	Type(ctx context.Context, id string) (string, error)
	// IsAncestor reports whether old is an ancestor of new (or equal).
	IsAncestor(ctx context.Context, old, new string) (bool, error)
	// Commit makes the objects visible in the repository.
	Commit() error
	// Abort discards them. It is safe after Commit and may be called twice.
	Abort()
}

// Objects is the repository side: the part gitproto's pack reader is to provide.
type Objects interface {
	// Refs lists the references and the branch HEAD points to ("" if none).
	Refs(ctx context.Context) (refs []Ref, head string, err error)
	// Receive ingests a pack into a quarantine, enforcing lim.
	Receive(ctx context.Context, pack io.Reader, lim PackLimits) (Incoming, error)
	// Update applies ups by compare-and-swap and returns, per update, "" when it
	// was applied or the reason it was not. With atomic, all are applied or none.
	Update(ctx context.Context, ups []Update, atomic bool) []string
}

// ErrDenied is returned for an account that may not push to a repository it can
// read.
var ErrDenied = errors.New("permission denied: you may not push to this repository")
