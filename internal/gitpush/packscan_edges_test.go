// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// The malformed shapes of a pack entry, each refused with its own reason, and
// the longest well-formed one accepted: both sides of every guard.
func TestScanPackMalformedEntries(t *testing.T) {
	lim := PackLimits{MaxObjectBytes: 1 << 10, MaxInflatedBytes: 3 << 10}
	trailer := make([]byte, 20)
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	rep := func(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }
	delta := func(base, res uint64, pad int) []byte {
		return cat(uvarint(base), uvarint(res), make([]byte, pad))
	}
	entry := func(hdr, extra, content []byte) []byte { return cat(hdr, extra, deflate(content), trailer) }
	// a size varint of n bytes: type blob, value 0, every byte but the last continues
	longSize := func(n int) []byte { return cat([]byte{0xb0}, rep(0x80, n-2), []byte{0x00}) }

	// a delta whose zlib stream is cut short after its header
	cut := deflate(delta(1, 1000, 200))
	cut = cut[:len(cut)-4]
	overTotalThenBad := cat(
		packHdr(3, 1000), deflate(make([]byte, 1000)),
		packHdr(3, 1000), deflate(make([]byte, 1000)),
		packHdr(3, 1000), deflate(make([]byte, 1000)),
		packHdr(7, 203), make([]byte, 20), cut)

	cases := []struct {
		name string
		n    uint32
		in   []byte
		want string
	}{
		{"ofs-delta offset cut off", 1, cat(packHdr(6, 5), []byte{0x80}), "truncated"},
		{"ofs-delta offset of 10 continuation bytes", 1, entry(packHdr(6, 2), cat(rep(0x80, 10), []byte{0}), delta(1, 1, 0)), "offset too long"},
		{"ofs-delta offset of 9 continuation bytes", 1, entry(packHdr(6, 2), cat(rep(0x80, 9), []byte{0}), delta(1, 1, 0)), ""},
		{"ref-delta id cut off", 1, cat(packHdr(7, 5), make([]byte, 5)), "truncated"},
		{"delta without a header", 1, entry(packHdr(7, 0), make([]byte, 20), nil), "delta header"},
		{"delta whose base size overflows", 1, entry(packHdr(7, 11), make([]byte, 20), cat(rep(0x80, 10), []byte{1})), "delta header"},
		{"delta with half a header", 1, entry(packHdr(7, 1), make([]byte, 20), uvarint(1)), "delta header"},
		{"delta over the total, then a bad stream", 4, overTotalThenBad, "inflates to more than"},
		{"object size of 10 bytes", 1, cat(longSize(10), deflate(nil), trailer), "size too long"},
		{"object size of 9 bytes", 1, cat(longSize(9), deflate(nil), trailer), ""},
		{"object size cut off", 1, []byte{0xb0}, "truncated"},
		{"no trailer", 1, cat(packHdr(3, 1), deflate([]byte("a")), make([]byte, 5)), "truncated"},
	}
	for _, c := range cases {
		err := scanPack(bufio.NewReader(bytes.NewReader(c.in)), c.n, lim)
		if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}
