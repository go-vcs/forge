// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package gitpush

import (
	"os"
	"runtime"
	"syscall"
)

// peakRSS is the peak resident set of an ended process, in bytes (ru_maxrss is
// in bytes on darwin, in KiB elsewhere); 0 when the system does not say.
func peakRSS(ps *os.ProcessState) int64 {
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil {
		return 0
	}
	if runtime.GOOS == "darwin" {
		return int64(ru.Maxrss)
	}
	return int64(ru.Maxrss) << 10
}

// childrenMaxRSS is the largest resident set of any child process so far.
func childrenMaxRSS() int64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_CHILDREN, &ru)
	return int64(ru.Maxrss)
}
