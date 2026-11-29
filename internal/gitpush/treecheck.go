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
	var list bytes.Buffer
	se, err := g.run(ctx, env, nil, &list, "cat-file", "--batch-all-objects", "--batch-check")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("listing the objects of the push: %v: %s", err, firstLine(se))
	}
	var ids bytes.Buffer
	for _, l := range strings.Split(list.String(), "\n") {
		f := strings.Fields(l)
		if len(f) == 3 && f[1] == "tree" {
			ids.WriteString(f[0] + "\n")
		}
	}
	c := exec.CommandContext(ctx, g.git(), "--git-dir="+g.Dir, "cat-file", "--batch")
	c.Env = env2(env)
	c.Stdin = &ids
	pr, pw := io.Pipe()
	c.Stdout = pw
	var eb limitedBuf
	c.Stderr = &eb
	c.WaitDelay = 5e9
	done := make(chan error, 1)
	go func() {
		err := c.Run()
		pw.Close()
		done <- err
	}()
	bad := checkTreeStream(bufio.NewReaderSize(pr, 64<<10))
	io.Copy(io.Discard, pr)
	werr := <-done
	switch {
	case bad != nil:
		return bad
	case ctx.Err() != nil:
		return ctx.Err()
	case werr != nil:
		return fmt.Errorf("reading the trees of the push: %v: %s", werr, firstLine(eb.String()))
	}
	return nil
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
		bad := false
		bb := bufio.NewReaderSize(body, 4096)
		for {
			if _, err := bb.ReadSlice(' '); err != nil { // the mode
				break
			}
			name, err := bb.ReadSlice(0)
			if err != nil {
				break
			}
			if bytes.IndexByte(name, '\\') >= 0 {
				bad = true
				break
			}
			if _, err := bb.Discard(20); err != nil {
				break
			}
		}
		if bad {
			return &Refused{Msg: "pack rejected: a tree entry name holds a backslash"}
		}
		io.Copy(io.Discard, body) // the rest of this tree
		br.ReadByte()             // the newline after it
	}
}
