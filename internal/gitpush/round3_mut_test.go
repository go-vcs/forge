// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

// The guards of chargeThinBases: git is never started for no id, a git that
// cannot run is an error (not a free pass), and a cancelled context is reported
// as such.
func TestRound3ChargeThinBasesGuards(t *testing.T) {
	g := &GitObjects{Git: "/nonexistent/git", Dir: t.TempDir()}
	b := &budget{limit: 1000}
	if err := chargeThinBases(context.Background(), g, nil, b, nil); err != nil {
		t.Errorf("no id: %v (git must not be started)", err)
	}
	ids := [][20]byte{{1}}
	err := chargeThinBases(context.Background(), g, nil, b, ids)
	if err == nil || !strings.Contains(err.Error(), "sizing the bases of a thin pack") {
		t.Errorf("git that cannot run: err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := chargeThinBases(ctx, g, nil, b, ids); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: err = %v", err)
	}
}

// A last line without a newline is still charged.
func TestRound3BaseSizesChargesTheUnterminatedLine(t *testing.T) {
	b := &budget{limit: 1000}
	w := &baseSizes{b: b}
	w.Write([]byte("bbbb blob 100"))
	if err := w.finish(); err != nil || b.spent != 200 {
		t.Errorf("spent %d, err %v", b.spent, err)
	}
	w = &baseSizes{b: &budget{limit: 1000}}
	w.Write([]byte("bbbb blob 5000"))
	if err := w.finish(); err == nil {
		t.Error("an unterminated line over the budget is not refused")
	}
}

func TestRound3IDLinesYieldsEveryIDOnce(t *testing.T) {
	ids := [][20]byte{{1}, {2}, {3}}
	var want strings.Builder
	for _, id := range ids {
		want.WriteString(hex.EncodeToString(id[:]) + "\n")
	}
	// A reader that answers (0, nil) forever is a defect, not a hang: the loop
	// is bounded.
	drain := func(bufSize int) (string, error) {
		l := &idLines{ids: ids}
		var out []byte
		p := make([]byte, bufSize)
		for i := 0; i < 1000; i++ {
			n, err := l.Read(p)
			out = append(out, p[:n]...)
			if err != nil {
				return string(out), err
			}
		}
		return string(out), errors.New("no end of input after 1000 reads")
	}
	// a big buffer ends with the data in hand, a short one splits a line
	for _, size := range []int{512, 1, 7} {
		got, err := drain(size)
		if err != io.EOF || got != want.String() {
			t.Errorf("buffer %d: got %q, %v", size, got, err)
		}
	}
	if n, err := (&idLines{}).Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Errorf("no id: (%d, %v)", n, err)
	}
}

// The list of distinct REF_DELTA bases is paid for: refBaseCost per id, so a
// pack of many small entries cannot make the forge retain more than the budget
// buys.
func TestRound3RefBaseListIsCharged(t *testing.T) {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write([]byte{0, 0}) // a delta header: base size 0, result size 0
	zw.Close()
	var pack []byte
	for i := 0; i < 5; i++ {
		pack = append(pack, 0x72) // ref-delta, 2 bytes inflated
		id := make([]byte, 20)
		id[0] = byte(i + 1)
		pack = append(pack, id...)
		pack = append(pack, z.Bytes()...)
	}
	pack = append(pack, make([]byte, 20)...) // the trailer
	lim := PackLimits{MaxInflatedBytes: 1 << 20, MaxObjectBytes: 1 << 20}
	bud, bases, err := scanPackBases(bufio.NewReader(bytes.NewReader(pack)), 5, lim)
	if err != nil || len(bases) != 5 || bud.spent != 5*(refBaseCost+2) {
		t.Fatalf("within budget: spent %d, %d bases, err %v", bud.spent, len(bases), err)
	}
	// the budget runs out on the LAST id's list entry, after its own bytes were paid
	lim.MaxInflatedBytes = 5*(refBaseCost+2) - 10
	_, _, err = scanPackBases(bufio.NewReader(bytes.NewReader(pack)), 5, lim)
	var ref *Refused
	if !errors.As(err, &ref) {
		t.Errorf("a budget the last base's entry overruns: err = %v", err)
	}
}

// A stream the check cannot parse ends it without a verdict (git checked the
// structure itself): nil, not a refusal and not a panic.
func TestRound3CheckTreeStreamUnparseable(t *testing.T) {
	for _, s := range []string{"", "garbage\n", "a blob 3\nabc\n", "a tree\n", "a tree x\n", "a tree -1\n"} {
		if err := checkTreeStream(bufio.NewReader(strings.NewReader(s))); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}
