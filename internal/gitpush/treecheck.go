// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// checkTrees is forge's own check of the trees a push brought, over what git's
// fsck accepts: a tree entry whose name holds a backslash is refused, as git
// does where core.protectNTFS is on (Windows reads "a\..\x" as a path). It reads
// only the quarantine q, that is the objects of this push.
func (g *GitObjects) checkTrees(ctx context.Context, q string) error {
	env := []string{"GIT_OBJECT_DIRECTORY=" + q}
	// Nothing is retained in proportion to the number of objects: the listing of
	// the quarantine flows through a filter (tree ids only) into the reader of the
	// trees, and the trees flow through the check, each a line or a buffer at a
	// time. A push of a million objects costs the forge the same heap as one.
	lr, lw := io.Pipe() // git's listing -> the filter
	ir, iw := io.Pipe() // the filter -> the ids of the trees
	listed := make(chan error, 1)
	go func() {
		se, err := g.run(ctx, env, nil, lw, "cat-file", "--batch-all-objects", "--batch-check")
		lw.Close()
		if err != nil {
			err = fmt.Errorf("listing the objects of the push: %v: %s", err, firstLine(se))
		}
		listed <- err
	}()
	filtered := make(chan struct{})
	go func() {
		defer close(filtered)
		treeIDs(lr, iw)
		iw.Close()
	}()
	c := exec.CommandContext(ctx, g.git(), "--git-dir="+g.Dir, "cat-file", "--batch")
	c.Env = env2(env)
	c.Stdin = ir
	pr, pw := io.Pipe()
	c.Stdout = pw
	var eb limitedBuf
	c.Stderr = &eb
	c.WaitDelay = 5e9
	done := make(chan error, 1)
	go func() {
		err := c.Run()
		pw.Close()
		ir.CloseWithError(io.ErrClosedPipe) // a reader that is gone must not block the filter
		done <- err
	}()
	bad := checkTreeStream(bufio.NewReaderSize(pr, 64<<10))
	io.Copy(io.Discard, pr)
	werr := <-done
	lerr := <-listed
	<-filtered
	switch {
	case bad != nil:
		return bad
	case ctx.Err() != nil:
		return ctx.Err()
	case lerr != nil:
		return lerr
	case werr != nil:
		return fmt.Errorf("reading the trees of the push: %v: %s", werr, firstLine(eb.String()))
	}
	return nil
}

// treeIDs copies the ids of the trees listed in r (git cat-file --batch-check
// lines, "<id> <type> <size>") to w, one per line. A write that fails does not
// stop the reading: the listing is read to its end so that git can finish.
func treeIDs(r io.Reader, w io.Writer) {
	br := bufio.NewReaderSize(r, 64<<10)
	bw := bufio.NewWriterSize(w, 64<<10)
	ok := true
	for {
		line, err := br.ReadSlice('\n')
		if err == nil || err == io.EOF {
			// "<id> tree <size>": looked at in place, no allocation per line
			if sp := bytes.IndexByte(line, ' '); ok && sp > 0 && bytes.HasPrefix(line[sp+1:], []byte("tree ")) {
				bw.Write(line[:sp])
				if bw.WriteByte('\n') != nil { // bufio keeps the first write error
					ok = false
				}
			}
		}
		if err != nil && err != bufio.ErrBufferFull { // a line that long is not a listing line: dropped
			break
		}
	}
	if ok {
		bw.Flush()
	}
}

func env2(extra []string) []string { return env(extra...) }

// checkTreeStream parses the output of git cat-file --batch over trees ("<id>
// tree <size>\n<size bytes>\n" each) and returns a *Refused for the first entry
// name that holds a backslash. A stream it cannot parse ends the check without
// a verdict: git itself checked the structure of every tree.
func checkTreeStream(br *bufio.Reader) error {
	for {
		head, _ := br.ReadString('\n') // a read that fails leaves a head that is not one
		f := strings.Fields(head)
		if len(f) != 3 || f[1] != "tree" {
			return nil
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			return nil
		}
		body := &io.LimitedReader{R: br, N: size}
		bad, unread := false, false
		bb := bufio.NewReaderSize(body, 4096)
		for {
			// A mode is a few digits: one that fills the buffer is no tree entry.
			if _, err := bb.ReadSlice(' '); err != nil {
				unread = err == bufio.ErrBufferFull
				break
			}
			// A name may be longer than the buffer: every piece of it is searched,
			// and an entry is never skipped without a verdict.
			for {
				piece, err := bb.ReadSlice(0)
				if bytes.IndexByte(piece, '\\') >= 0 {
					bad = true
				}
				if err == bufio.ErrBufferFull {
					continue
				}
				if err != nil {
					unread = true // a name cut short: fail closed
				}
				break
			}
			if bad || unread {
				break
			}
			if _, err := bb.Discard(20); err != nil {
				break
			}
		}
		if bad {
			return &Refused{Msg: "pack rejected: a tree entry name holds a backslash"}
		}
		if unread {
			return &Refused{Msg: "pack rejected: a tree entry the check cannot read"}
		}
		io.Copy(io.Discard, body) // the rest of this tree
		br.ReadByte()             // the newline after it
	}
}
