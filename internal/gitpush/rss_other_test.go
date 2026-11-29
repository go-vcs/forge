// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package gitpush

import "os"

func peakRSS(*os.ProcessState) int64 { return 0 }

// childrenMaxRSS is not measured here: the memory bound is asserted on unix.
func childrenMaxRSS() int64 { return 0 }
