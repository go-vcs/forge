// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bufio"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
)

// scanPack walks the objects of a pack stream (gitformat-pack: "Object
// types", "Deltified representation"), after its 12-byte header, and refuses
// the pack that would inflate to more than lim allows, BEFORE any object is
// built: the size every object announces is bounded and then checked against
// what its zlib stream really inflates to, and the result size a delta announces
// is bounded and added to the total. Git itself bounds neither (a 1 KiB pack of
// copy instructions stores a 64 MiB object), and what this does not pass, git
// never gets to build.
//
// It stops after the pack's trailing checksum, so a client that keeps the
// connection open to wait for the report is not waited on. It returns *Refused
// for the pack's faults; the checksum itself is verified by git.
func scanPack(br *bufio.Reader, count uint32, lim PackLimits) error {
	var total uint64
	for i := uint32(0); i < count; i++ {
		typ, size, err := readObjectHeader(br)
		if err != nil {
			return err
		}
		if size > uint64(lim.MaxObjectBytes) {
			return &Refused{Msg: fmt.Sprintf("an object announces %d bytes, the limit is %d", size, lim.MaxObjectBytes)}
		}
		switch typ {
		case 1, 2, 3, 4: // commit, tree, blob, tag
			total += size
		case 6: // ofs-delta: a varint offset follows
			for n := 0; ; n++ {
				b, err := br.ReadByte()
				if err != nil {
					return errTruncated
				}
				if b&0x80 == 0 {
					break
				}
				if n >= 9 {
					return &Refused{Msg: "malformed pack: offset too long"}
				}
			}
		case 7: // ref-delta: the base id follows
			var id [20]byte
			if _, err := io.ReadFull(br, id[:]); err != nil {
				return errTruncated
			}
		default:
			return &Refused{Msg: fmt.Sprintf("malformed pack: object type %d", typ)}
		}
		z, err := zlib.NewReader(br)
		if err != nil {
			return errBadZlib
		}
		cnt := &countReader{r: io.LimitReader(z, int64(size)+1)} // one byte more than announced proves a lie
		var cerr error
		if typ >= 6 {
			// A delta begins with the size of its base and the size of its result.
			db := bufio.NewReaderSize(cnt, 64)
			if _, err := binary.ReadUvarint(db); err != nil {
				return &Refused{Msg: "malformed pack: delta header"}
			}
			res, err := binary.ReadUvarint(db)
			if err != nil {
				return &Refused{Msg: "malformed pack: delta header"}
			}
			if res > uint64(lim.MaxObjectBytes) {
				return &Refused{Msg: fmt.Sprintf("a delta builds an object of %d bytes, the limit is %d", res, lim.MaxObjectBytes)}
			}
			total += res
			if total > uint64(lim.MaxInflatedBytes) {
				return overTotal(lim)
			}
			_, cerr = io.Copy(io.Discard, db)
		} else {
			_, cerr = io.Copy(io.Discard, cnt)
		}
		if cerr != nil || z.Close() != nil {
			return errBadZlib
		}
		if cnt.n != size {
			return &Refused{Msg: "malformed pack: an object is not the size it announces"}
		}
		if total > uint64(lim.MaxInflatedBytes) {
			return overTotal(lim)
		}
	}
	var sum [20]byte
	if _, err := io.ReadFull(br, sum[:]); err != nil {
		return errTruncated
	}
	return nil
}

// readObjectHeader reads the type and size of a pack entry: the type in bits
// 4-6 of the first byte, the size in its low 4 bits then 7 bits per byte.
func readObjectHeader(br *bufio.Reader) (typ byte, size uint64, err error) {
	b, err := br.ReadByte()
	if err != nil {
		return 0, 0, errTruncated
	}
	typ, size = (b>>4)&7, uint64(b&0x0f)
	for shift := uint(4); b&0x80 != 0; shift += 7 {
		if shift > 56 {
			return 0, 0, &Refused{Msg: "malformed pack: object size too long"}
		}
		if b, err = br.ReadByte(); err != nil {
			return 0, 0, errTruncated
		}
		size |= uint64(b&0x7f) << shift
	}
	return typ, size, nil
}

type countReader struct {
	r io.Reader
	n uint64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}

var (
	errTruncated = &Refused{Msg: "pack truncated"}
	errBadZlib   = &Refused{Msg: "malformed pack: bad zlib stream"}
)

func overTotal(lim PackLimits) error {
	return &Refused{Msg: fmt.Sprintf("the pack inflates to more than %d bytes", lim.MaxInflatedBytes)}
}
