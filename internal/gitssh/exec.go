// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitssh

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-vcs/forge/internal/gitrepo"
)

// MaxCommandLen bounds an exec request's command line.
const MaxCommandLen = 512

// ErrPush is returned for git-receive-pack on a server that has no push engine.
var ErrPush = errors.New("push over SSH is not enabled on this forge; it serves clone and fetch only")

// ErrCommand is returned for any command that is not git-upload-pack or
// git-receive-pack.
var ErrCommand = errors.New("only git-upload-pack and git-receive-pack are available: no shell, no other command")

const (
	servUpload  = "git-upload-pack"
	servReceive = "git-receive-pack"
)

// ExecService returns the service a command line asks for (git-upload-pack or
// git-receive-pack, compared whole), or "" for anything else.
func ExecService(cmd string) string {
	name, _, _ := strings.Cut(cmd, " ")
	if name == servUpload || name == servReceive {
		return name
	}
	return ""
}

// ParseExec reads the command line git sends: git-upload-pack '<path>' or
// git-receive-pack '<path>' (the path always single-quoted, gitprotocol-pack).
// The command name is compared whole; the path must be owner/name and holds no
// quote, backslash or "!" (what git's own quoting would have to escape), so
// nothing is ever unquoted or interpreted: there is no shell.
func ParseExec(cmd string) (gitrepo.Name, error) {
	if len(cmd) > MaxCommandLen {
		return gitrepo.Name{}, fmt.Errorf("%w: command too long", ErrCommand)
	}
	name, arg, ok := strings.Cut(cmd, " ")
	if name != servUpload && name != servReceive {
		return gitrepo.Name{}, ErrCommand
	}
	if !ok || len(arg) < 3 || arg[0] != '\'' || arg[len(arg)-1] != '\'' {
		return gitrepo.Name{}, fmt.Errorf("%w: usage: %s '<owner>/<name>'", ErrCommand, name)
	}
	path := arg[1 : len(arg)-1]
	return gitrepo.ParsePath(path)
}

// wantsV2 reports whether a GIT_PROTOCOL value (colon-separated extra
// parameters) asks for protocol version 2.
func wantsV2(v string) bool {
	return slices.Contains(strings.Split(v, ":"), "version=2")
}
