// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package gitpush

import "syscall"

// childrenMaxRSS is the largest resident set of any child process so far.
func childrenMaxRSS() int64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_CHILDREN, &ru)
	return int64(ru.Maxrss)
}
