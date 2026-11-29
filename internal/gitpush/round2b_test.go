// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

// Both sides of the guards the round-2 fixes added.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A lock younger than lockSettle is left to the git that may hold it; an old one
// is removed.
func TestRound2StaleLockAgeSettles(t *testing.T) {
	f := srNew(t)
	old := lockSettle
	lockSettle = 5 * time.Second
	t.Cleanup(func() { lockSettle = old })
	lock := filepath.Join(f.bare, "refs", "heads", "main.lock")
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	g := &GitObjects{Dir: f.bare}
	if n := g.ClearStaleLocks(); n != 0 {
		t.Fatalf("removed %d young locks", n)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("the young lock is gone: %v", err)
	}
	past := time.Now().Add(-time.Minute)
	if err := os.Chtimes(lock, past, past); err != nil {
		t.Fatal(err)
	}
	if n := g.ClearStaleLocks(); n != 1 {
		t.Fatalf("removed %d old locks, want 1", n)
	}
	if _, err := os.Stat(lock); err == nil {
		t.Fatal("the old lock stayed")
	}
}

func TestAliasableEachClass(t *testing.T) {
	mid := func(r rune) string { return "refs/heads/a" + string(r) + "b" }
	for name, want := range map[string]bool{
		"refs/heads/main":      false,
		"refs/heads/a.b/c-d_e": false,
		"refs/heads/a.b":       false, // a dot inside is fine
		mid(0xe9):              false, // a plain letter outside ASCII
		mid(0x200c):            true,  // Cf: ZWNJ
		mid(0x3164):            true,  // Other_Default_Ignorable_Code_Point: Hangul filler
		mid(0xfe0f):            true,  // Variation_Selector
		mid(0x01):              true,  // Cc
		"refs/heads/a./b":      true,  // component ends in '.'
		"refs/heads/b/a ":      true,  // component ends in ' '
	} {
		if got := aliasable(name); got != want {
			t.Errorf("aliasable(%+q) = %v, want %v", name, got, want)
		}
	}
}

func treeRec(entries ...string) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString("100644 " + e + "\x00" + strings.Repeat("x", 20))
	}
	return fmt.Sprintf("%s tree %d\n%s\n", strings.Repeat("a", 40), b.Len(), b.String())
}

func streamVerdict(s string) error {
	return checkTreeStream(bufio.NewReader(strings.NewReader(s)))
}

// checkTreeStream gives a verdict only on a tree it parsed: what it cannot parse
// ends it, and a backslash in a LATER tree is not looked for after that.
func TestCheckTreeStreamParsesOrStops(t *testing.T) {
	bad := treeRec("a\\b")
	good := treeRec("ab", "cd")
	if err := streamVerdict(good + bad); err == nil {
		t.Error("a backslash after a good tree was missed")
	}
	if err := streamVerdict(good); err != nil {
		t.Errorf("a good tree refused: %v", err)
	}
	id := strings.Repeat("a", 40)
	for name, stream := range map[string]string{
		"empty":               "",
		"a blob":              id + " blob 3\nabc\n" + bad,
		"a size not a number": id + " tree zz\n" + bad,
		"a negative size":     id + " tree -1\n\n" + bad,
		"a short head":        "garbage\n" + bad,
	} {
		if err := streamVerdict(stream); err != nil {
			t.Errorf("%s: a verdict on a stream that cannot be parsed: %v", name, err)
		}
	}
}

// checkTrees tells what failed: the listing of the push, or the reading of its
// trees.
func TestCheckTreesFailuresAreNamed(t *testing.T) {
	f := srNew(t)
	q := t.TempDir()
	g := &GitObjects{Dir: f.bare, Git: "/nonexistent/git"}
	if err := g.checkTrees(t.Context(), q); err == nil || !strings.Contains(err.Error(), "listing the objects") {
		t.Errorf("listing failure: %v", err)
	}

	// A tree object cut short lists by its header, and cannot be read.
	body := []byte("tree 20000\x00")
	for i := 0; i < 20000; i++ {
		body = append(body, byte(i*7919>>3))
	}
	sum := sha1.Sum(body)
	id := fmt.Sprintf("%x", sum)
	z := deflate(body)
	z = z[:len(z)/2]
	if err := os.MkdirAll(filepath.Join(q, id[:2]), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(q, id[:2], id[2:]), z, 0o444); err != nil {
		t.Fatal(err)
	}
	g = &GitObjects{Dir: f.bare}
	if err := g.checkTrees(t.Context(), q); err == nil || !strings.Contains(err.Error(), "reading the trees") {
		t.Errorf("reading failure: %v", err)
	}
	// ... and a context that ended is the answer, whatever git said.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := g.checkTrees(ctx, q); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// An update-ref that runs out of its own deadline says the push was aborted, not
// that the ref moved.
func TestRound2UpdateDeadline(t *testing.T) {
	f := srNew(t)
	old := updateTimeout
	updateTimeout = time.Nanosecond
	t.Cleanup(func() { updateTimeout = old })
	g := &GitObjects{Dir: f.bare}
	res := g.Update(t.Context(), []Update{{Ref: "refs/heads/x", Old: ZeroID, New: f.base}}, false)
	if len(res) != 1 || !strings.Contains(res[0], "push aborted") {
		t.Fatalf("got %q", res)
	}
}

// A pack that stops short of a delta's header, or of its result size, is
// malformed.
func TestScanPackDeltaHeaderTruncated(t *testing.T) {
	lim := PackLimits{MaxObjectBytes: 1 << 20, MaxInflatedBytes: 1 << 20}
	for name, stream := range map[string][]byte{"empty": nil, "base only": {0x05}} {
		z := deflate(stream)
		var id [20]byte
		o := append(packHdr(7, uint64(len(stream))), id[:]...)
		pack := r2Pack(append(o, z...))
		_, err := scanPackTotal(bufio.NewReader(bytes.NewReader(pack[12:])), 1, lim)
		if err == nil || !strings.Contains(err.Error(), "delta header") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// The limits are 1 GiB inflated in all, 100 MiB per object or delta result, 1 000 000
// objects (the defaults): a push of a repository with history, every object of
// every ref, into a new repository fits them, and is charged what it costs.
// FORGE_REALPUSH_REPO names a full clone to push instead of the synthetic one
// (CI checks out one commit, whose pack is not a whole history).
func TestRealPushFitsTheDefaults(t *testing.T) {
	e := newDetEnv(t)
	e.g.UnpackMaxBytes = 0 // the production default
	src := os.Getenv("FORGE_REALPUSH_REPO")
	if src == "" {
		var err error
		if src, err = os.MkdirTemp("", "detsrc-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(src) })
		detGit(t, src, nil, "init", "-q", "-b", "main", src)
		for c := 0; c < 40; c++ {
			for f := 0; f < 25; f++ {
				dir := filepath.Join(src, fmt.Sprintf("pkg%d", f%7))
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				body := strings.Repeat(fmt.Sprintf("// file %d, revision %d\nfunc f%d() {}\n", f, c, f), 200+f)
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.go", f)), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			detGit(t, src, nil, "add", ".")
			detGit(t, src, nil, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", fmt.Sprint("c", c))
			if c%10 == 0 {
				detGit(t, src, nil, "branch", fmt.Sprint("b", c))
			}
		}
	}
	pack := detGit(t, src, nil, "pack-objects", "--all", "--revs", "--stdout", "-q")
	measured, ok := measureInflated(pack)
	if !ok {
		t.Fatal("the independent walker cannot read the pack of this repository")
	}
	lim := PackLimits{MaxBytes: 1 << 30}
	in, err := e.g.Receive(t.Context(), bytes.NewReader(pack), lim)
	if err != nil {
		t.Fatalf("a push of this repository (%d bytes, %d inflated) was refused: %v", len(pack), measured, err)
	}
	in.Abort()
	t.Logf("pack %d bytes, %d inflated, budget %d: %d%% of it", len(pack), measured, DefaultMaxInflatedBytes, measured*100/DefaultMaxInflatedBytes)
	if measured >= DefaultMaxInflatedBytes/2 {
		t.Fatalf("this repository takes %d of the %d budget: the limit is too near", measured, DefaultMaxInflatedBytes)
	}
}

// The result a LAST delta announces is charged and refused on its own: a 5 MiB
// blob and then a delta that builds 4 MiB, under a budget of 8 MiB.
func TestScanPackLastDeltaResultIsCharged(t *testing.T) {
	lim := PackLimits{MaxObjectBytes: 6 << 20, MaxInflatedBytes: 8 << 20}
	blob := make([]byte, 5<<20)
	stream := binary.AppendUvarint(binary.AppendUvarint(nil, 0), 4<<20)
	var id [20]byte
	pack := r2Pack(
		append(packHdr(3, uint64(len(blob))), deflate(blob)...),
		append(append(packHdr(7, uint64(len(stream))), id[:]...), deflate(stream)...),
	)
	_, err := scanPackTotal(bufio.NewReader(bytes.NewReader(pack[12:])), 2, lim)
	var rf *Refused
	if !errors.As(err, &rf) || !strings.Contains(rf.Msg, "inflates to more than") {
		t.Fatalf("got %v", err)
	}
	lim.MaxInflatedBytes = 10 << 20
	if _, err := scanPackTotal(bufio.NewReader(bytes.NewReader(pack[12:])), 2, lim); err != nil {
		t.Fatalf("under the budget: %v", err)
	}
}

// A push refused outright whose context has ended is not answered as if it
// ran to its end.
func TestRound2RefusedPushWithEndedContext(t *testing.T) {
	f := &fakeObjects{types: map[string]string{idA: "commit"}}
	p := &Pusher{Access: &countAccess{acc: okAccess}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := applyWith(ctx, p, f, create("refs/notes/x"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}
