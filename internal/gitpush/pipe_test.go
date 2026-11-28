// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import "io"

// pipeWith returns a reader that yields data and then blocks, as a client that
// stalls does, until the closer is closed.
func pipeWith(data []byte) (io.Reader, io.Closer) {
	pr, pw := io.Pipe()
	go func() { pw.Write(data) }()
	return pr, pw
}
