// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bufio"
	"compress/zlib"
	"context"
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
	_, err := scanPackTotal(br, count, lim)
	return err
}

// scanPackTotal is scanPack, and returns the bytes the pack was charged: ONE
// budget per push, which every inflated byte (an object's, and a delta's own
// stream) and every delta result is charged to BEFORE the work it pays for.
func scanPackTotal(br *bufio.Reader, count uint32, lim PackLimits) (uint64, error) {
	b, _, err := scanPackBases(br, count, lim)
	return b.spent, err
}

// refBaseCost is what the forge itself retains for each distinct REF_DELTA base
// it remembers (the id, the map slot and the slice entry, rounded up): charged to
// the budget so that the list cannot cost the forge more than the budget buys.
//
// Measured (TestRound3RefBaseRetentionIsWhatIsCharged): 146 B an entry at the peak
// of the growth of the map and the slice, at a million entries; charged with a
// margin.
const refBaseCost = 192

// scanPackBases is scanPackTotal that returns the budget itself, and the distinct
// ids the pack's REF_DELTA entries name as their base, in the order met. A base
// that is not in the pack is a thin pack's base: git index-pack --fix-thin reads
// it whole from the repository and appends a copy to the pack it keeps, which
// the caller charges (chargeThinBases) before git runs.
func scanPackBases(br *bufio.Reader, count uint32, lim PackLimits) (bud *budget, bases [][20]byte, _ error) {
	bud = newBudget(lim)
	charge := bud.charge
	seen := map[[20]byte]struct{}{}
	var zr io.ReadCloser
	for i := uint32(0); i < count; i++ {
		typ, size, err := readObjectHeader(br)
		if err != nil {
			return bud, bases, err
		}
		if size > uint64(lim.MaxObjectBytes) {
			return bud, bases, &Refused{Msg: fmt.Sprintf("an object announces %d bytes, the limit is %d", size, lim.MaxObjectBytes)}
		}
		// A REF_DELTA entry also pays for the list the forge keeps of its base
		// (refBaseCost, charged for a repeated base too: never less than one per
		// distinct id), at the same place, so no entry is remembered unpaid.
		cost := size
		if typ == 7 {
			cost += refBaseCost
		}
		if err := charge(cost); err != nil { // before the stream is inflated
			return bud, bases, err
		}
		switch typ {
		case 1, 2, 3, 4: // commit, tree, blob, tag
		case 6: // ofs-delta: a varint offset follows
			for n := 0; ; n++ {
				b, err := br.ReadByte()
				if err != nil {
					return bud, bases, errTruncated
				}
				if b&0x80 == 0 {
					break
				}
				if n >= 9 {
					return bud, bases, &Refused{Msg: "malformed pack: offset too long"}
				}
			}
		case 7: // ref-delta: the base id follows
			var id [20]byte
			if _, err := io.ReadFull(br, id[:]); err != nil {
				return bud, bases, errTruncated
			}
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				bases = append(bases, id)
			}
		default:
			return bud, bases, &Refused{Msg: fmt.Sprintf("malformed pack: object type %d", typ)}
		}
		// One reader for the whole pack: a new one allocates its 40 KiB window, a
		// million objects would make the forge allocate 40 GiB of garbage.
		if zr == nil {
			zr, err = zlib.NewReader(br)
		} else {
			err = zr.(zlib.Resetter).Reset(br, nil)
		}
		if err != nil {
			zr = nil
			return bud, bases, errBadZlib
		}
		z := zr
		cnt := &countReader{r: io.LimitReader(z, int64(size)+1)} // one byte more than announced proves a lie
		var cerr error
		if typ >= 6 {
			// A delta begins with the size of its base and the size of its result.
			db := bufio.NewReaderSize(cnt, 64)
			if _, err := binary.ReadUvarint(db); err != nil {
				return bud, bases, &Refused{Msg: "malformed pack: delta header"}
			}
			res, err := binary.ReadUvarint(db)
			if err != nil {
				return bud, bases, &Refused{Msg: "malformed pack: delta header"}
			}
			if res > uint64(lim.MaxObjectBytes) {
				return bud, bases, &Refused{Msg: fmt.Sprintf("a delta builds an object of %d bytes, the limit is %d", res, lim.MaxObjectBytes)}
			}
			if err := charge(res); err != nil { // the unpacker holds the result
				return bud, bases, err
			}
			_, cerr = io.Copy(io.Discard, db)
		} else {
			_, cerr = io.Copy(io.Discard, cnt)
		}
		if cerr != nil || z.Close() != nil {
			return bud, bases, errBadZlib
		}
		if cnt.n != size {
			return bud, bases, &Refused{Msg: "malformed pack: an object is not the size it announces"}
		}
	}
	var sum [20]byte
	if _, err := io.ReadFull(br, sum[:]); err != nil {
		return bud, bases, errTruncated
	}
	return bud, bases, nil
}

// drainPack reads away the pack of a push every command of which was refused,
// up to the pack's own trailer, so a client that waits for the report with the
// connection open gets it without a wait for EOF. It reads at most lim.MaxBytes
// and for at most lim.Timeout. Whatever is wrong with the pack ends the read
// without an error (the refusal is already decided); only a failure of the
// transport itself is returned.
func drainPack(ctx context.Context, r io.Reader, lim PackLimits) error {
	sctx, cancel := context.WithTimeout(ctx, lim.scanTimeout())
	defer cancel()
	src := &errReader{r: &ctxReader{ctx: sctx, r: r}}
	br := bufio.NewReaderSize(&countingReader{r: src, left: lim.MaxBytes}, 32<<10)
	var hdr [12]byte
	if _, err := io.ReadFull(br, hdr[:]); err == nil && string(hdr[:4]) == "PACK" {
		if n := binary.BigEndian.Uint32(hdr[8:12]); lim.MaxObjects == 0 || n <= lim.MaxObjects {
			scanPack(br, n, lim)
		}
	}
	if src.err != nil && src.err != io.EOF && sctx.Err() == nil {
		return src.err
	}
	return nil
}

// errReader remembers the error its source returned.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil {
		e.err = err
	}
	return n, err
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

// budget is the ONE byte budget of a push. Every byte a pack makes anything
// inflate or build (an object's stream, a delta's own stream, a delta's result)
// is charged to it BEFORE the work it pays for; there is no other counter, and
// it is made only here, from the push's limits.
type budget struct {
	spent, limit uint64
}

func newBudget(lim PackLimits) *budget {
	return &budget{limit: uint64(lim.MaxInflatedBytes)}
}

func (b *budget) charge(n uint64) error {
	b.spent += n // every n is bounded by MaxObjectBytes before it is charged: no overflow
	if b.spent > b.limit {
		return &Refused{Msg: fmt.Sprintf("the pack inflates to more than %d bytes", b.limit)}
	}
	return nil
}

func overTotal(lim PackLimits) error {
	return &Refused{Msg: fmt.Sprintf("the pack inflates to more than %d bytes", lim.MaxInflatedBytes)}
}
