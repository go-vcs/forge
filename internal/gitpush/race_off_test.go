// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !race

package gitpush

// raceBuild is true under -race, which allocates far more than a plain build.
const raceBuild = false
