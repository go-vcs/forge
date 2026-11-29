// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// chargeThinBases charges the budget for the bases a thin pack leaves in the
// repository. gitformat-pack ("Deltified representation", REF_DELTA) lets an
// entry name a base that is not in the pack, and git index-pack --fix-thin
// (builtin/index-pack.c, fix_unresolved_deltas) reads every such base whole from
// the object store, resolves the deltas against it and APPENDS a copy of the
// base to the pack it keeps; unpack-objects reads it too. The delta header
// announces a base size, but only the repository knows the real one, so each
// distinct id is asked of `cat-file --batch-check` (one line per id, read as a
// stream, bounded by the charge itself) and 2 x size is charged: the bytes
// inflated and the bytes appended. An id the repository does not hold is a base
// the pack carries (or a missing one, which git refuses): nothing to charge.
//
// It is a variable only so that a test can run the mutant that charges nothing.
var chargeThinBases = func(ctx context.Context, g *GitObjects, env []string, b *budget, ids [][20]byte) error {
	if len(ids) == 0 {
		return nil
	}
	to := g.PackTimeout
	if to <= 0 {
		to = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	out := &baseSizes{b: b}
	_, err := g.run(ctx, env, &idLines{ids: ids}, out, "cat-file", "--batch-check")
	if out.err != nil {
		return out.err
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("sizing the bases of a thin pack: %v", err)
	}
	return out.finish()
}

// idLines yields the ids as hex lines without ever holding them as one buffer.
type idLines struct {
	ids [][20]byte
	buf []byte
}

func (l *idLines) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(l.buf) == 0 {
			if len(l.ids) == 0 {
				return n, io.EOF // the last bytes and the end together, which io.Reader allows
			}
			l.buf = append(hex.AppendEncode(l.buf[:0], l.ids[0][:]), '\n')
			l.ids = l.ids[1:]
		}
		c := copy(p[n:], l.buf)
		l.buf = l.buf[c:]
		n += c
	}
	return n, nil
}

// baseSizes reads the lines of cat-file --batch-check ("<id> <type> <size>" or
// "<id> missing") and charges each size twice. Its error ends git (a failed
// write closes the pipe).
type baseSizes struct {
	b    *budget
	line []byte
	err  error
}

const maxBatchLine = 256

func (w *baseSizes) Write(p []byte) (int, error) {
	// After a failure the rest of git's answer is read away and dropped, so that
	// git ends by itself instead of blocking on a pipe nobody reads.
	for _, c := range p {
		if w.err != nil {
			break
		}
		if c != '\n' {
			if len(w.line) >= maxBatchLine {
				w.err = fmt.Errorf("sizing the bases of a thin pack: a line of git's answer is too long")
				break
			}
			w.line = append(w.line, c)
			continue
		}
		w.err = w.one(string(w.line))
		w.line = w.line[:0]
	}
	return len(p), nil
}

func (w *baseSizes) finish() error {
	if len(w.line) > 0 {
		return w.one(string(w.line))
	}
	return nil
}

func (w *baseSizes) one(l string) error {
	f := strings.Fields(l)
	switch {
	case len(f) == 2 && f[1] == "missing":
		return nil
	case len(f) != 3:
		return fmt.Errorf("sizing the bases of a thin pack: unexpected answer %q", clip(l))
	}
	size, err := strconv.ParseUint(f[2], 10, 63)
	if err != nil {
		return fmt.Errorf("sizing the bases of a thin pack: unexpected size %q", clip(f[2]))
	}
	if size > w.b.limit { // refused before it can overflow the sum
		return &Refused{Msg: fmt.Sprintf("a thin pack's base is %d bytes, the budget is %d", size, w.b.limit)}
	}
	return w.b.charge(2 * size)
}
