// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

// A generic detector of the defect class "something a pack makes us inflate or
// build is not charged to the budget" (a delta's own stream, a delta's result,
// an object that lies about its size...). Point fixes did not converge on it, so
// this does not look for one bug: for EVERY pack that gets through, it measures
// what the pack really costs with a counter that shares no code with the scanner
// and asserts it fits the budget and that git's peak memory fits a stated bound.
// A test that only feeds packs that are refused proves nothing about this: the
// bug is a pack that is ACCEPTED.

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	detBudget = 8 << 20   // PackLimits.MaxInflatedBytes
	detObject = 4 << 20   // PackLimits.MaxObjectBytes
	detUnpack = 2 << 20   // UnpackMaxBytes: packs charged more go to index-pack
	detRSS    = 128 << 20 // the stated bound on the peak RSS of any git child
	detGenMax = 6 << 20   // the largest entry the generator makes
)

func detLimits() PackLimits {
	return PackLimits{MaxBytes: 64 << 20, MaxObjects: 200, MaxObjectBytes: detObject, MaxInflatedBytes: detBudget}
}

// detCount counts what is read through it: the independent counter.
type detCount struct {
	r io.Reader
	n uint64
}

func (c *detCount) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}

// measureInflated walks a whole pack with its own parser and returns what it
// costs: every byte that comes out of any entry's zlib stream (object or delta
// stream) plus the result size every delta announces. ok is false for a pack it
// cannot walk.
func measureInflated(pack []byte) (total uint64, ok bool) {
	if len(pack) < 32 || string(pack[:4]) != "PACK" {
		return 0, false
	}
	n := binary.BigEndian.Uint32(pack[8:12])
	r := bytes.NewReader(pack[12 : len(pack)-20]) // a bytes.Reader: zlib reads no byte past its stream
	for i := uint32(0); i < n; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return total, false
		}
		typ := (b >> 4) & 7
		for b&0x80 != 0 { // the announced size is not trusted: only the type is read
			if b, err = r.ReadByte(); err != nil {
				return total, false
			}
		}
		switch typ {
		case 1, 2, 3, 4:
		case 6:
			for {
				if b, err = r.ReadByte(); err != nil {
					return total, false
				}
				if b&0x80 == 0 {
					break
				}
			}
		case 7:
			if _, err := r.Seek(20, io.SeekCurrent); err != nil {
				return total, false
			}
		default:
			return total, false
		}
		zr, err := zlib.NewReader(r)
		if err != nil {
			return total, false
		}
		cr := &detCount{r: io.LimitReader(zr, 1<<30)}
		if typ >= 6 {
			db := bufio.NewReader(cr)
			if _, err := binary.ReadUvarint(db); err != nil {
				return total, false
			}
			res, err := binary.ReadUvarint(db)
			if err != nil {
				return total, false
			}
			total += res
			io.Copy(io.Discard, db)
		} else {
			io.Copy(io.Discard, cr)
		}
		total += cr.n
		if zr.Close() != nil {
			return total, false
		}
	}
	return total, true
}

// detEnv is a bare repository, and the git processes run against it measured.
type detEnv struct {
	tb   testing.TB
	bare string
	mu   sync.Mutex
	rss  int64
	g    *GitObjects
}

func detGit(tb testing.TB, dir string, stdin []byte, args ...string) []byte {
	tb.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@x", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@x")
	c.Stdin = bytes.NewReader(stdin)
	var out, eb bytes.Buffer
	c.Stdout, c.Stderr = &out, &eb
	if err := c.Run(); err != nil {
		tb.Fatalf("git %v: %v\n%s", args, err, eb.String())
	}
	return out.Bytes()
}

func newDetEnv(tb testing.TB) *detEnv {
	tb.Helper()
	root, err := os.MkdirTemp("", "detenv-")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { os.RemoveAll(root) })
	e := &detEnv{tb: tb, bare: filepath.Join(root, "r.git")}
	detGit(tb, root, nil, "init", "-q", "--bare", "-b", "main", e.bare)
	e.g = &GitObjects{Dir: e.bare, UnpackMaxBytes: detUnpack, Observe: func(_ []string, ps *os.ProcessState) {
		if m := peakRSS(ps); m > 0 {
			e.mu.Lock()
			if m > e.rss {
				e.rss = m
			}
			e.mu.Unlock()
		}
	}}
	return e
}

// check pushes a pack through the whole path (scanner, then unpack-objects or
// index-pack) and asserts the invariants. It returns whether git accepted it.
func (e *detEnv) check(pack []byte) (accepted bool) {
	e.tb.Helper()
	accepted, violation := e.detect(pack)
	if violation != "" {
		e.tb.Fatal(violation)
	}
	return accepted
}

// thinCost is what the pack's bases in the repository cost, by the detector's own
// count (it shares no code with the scanner or with chargeThinBases): git reads
// each distinct REF_DELTA base whole and appends a copy of it, so twice its size,
// taken from `git cat-file -s` on the repository. A base the repository does not
// hold costs nothing.
func (e *detEnv) thinCost(pack []byte) (cost uint64) {
	if len(pack) < 32 || string(pack[:4]) != "PACK" {
		return 0
	}
	n := binary.BigEndian.Uint32(pack[8:12])
	r := bytes.NewReader(pack[12 : len(pack)-20])
	seen := map[[20]byte]bool{}
	for i := uint32(0); i < n; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return cost
		}
		typ := (b >> 4) & 7
		for b&0x80 != 0 {
			if b, err = r.ReadByte(); err != nil {
				return cost
			}
		}
		switch typ {
		case 6:
			for {
				if b, err = r.ReadByte(); err != nil {
					return cost
				}
				if b&0x80 == 0 {
					break
				}
			}
		case 7:
			var id [20]byte
			if _, err := io.ReadFull(r, id[:]); err != nil {
				return cost
			}
			if !seen[id] {
				seen[id] = true
				c := exec.Command("git", "--git-dir="+e.bare, "cat-file", "-s", hex.EncodeToString(id[:]))
				if out, err := c.Output(); err == nil {
					var sz uint64
					fmt.Sscan(string(out), &sz)
					cost += 2 * sz
				}
			}
		}
		zr, err := zlib.NewReader(r)
		if err != nil {
			return cost
		}
		io.Copy(io.Discard, zr)
		zr.Close()
	}
	return cost
}

// detect pushes a pack through the whole path and returns whether git accepted
// it and the first invariant it broke ("" for none): the scanner charged what the
// pack costs; the push is refused when the pack, with the bases of a thin pack,
// costs more than the budget; and what an ACCEPTED push left in the quarantine
// fits the budget.
func (e *detEnv) detect(pack []byte) (accepted bool, violation string) {
	if len(pack) < 32 {
		return false, ""
	}
	lim := detLimits()
	measured, mok := measureInflated(pack)
	thin := e.thinCost(pack)
	count := binary.BigEndian.Uint32(pack[8:12])
	if count <= lim.MaxObjects {
		charged, serr := scanPackTotal(bufio.NewReader(bytes.NewReader(pack[12:])), count, lim)
		if serr == nil && mok {
			if measured > detBudget {
				return false, fmt.Sprintf("the scanner ACCEPTED a pack that inflates to %d bytes, the budget is %d (charged %d)", measured, detBudget, charged)
			}
			if measured > charged {
				return false, fmt.Sprintf("the scanner charged %d for a pack that really costs %d", charged, measured)
			}
		}
	}
	// On Linux a child's peak RSS starts at the RSS of the process that forked it
	// (the race detector makes that 135 MiB): what git itself cost is the excess
	// over a child that does nothing, forked from this very process now.
	var base int64
	probe := exec.Command("git", "--version")
	if probe.Run() == nil {
		base = int64(peakRSS(probe.ProcessState))
	}
	e.mu.Lock()
	e.rss = 0
	e.mu.Unlock()
	in, err := e.g.Receive(e.tb.Context(), bytes.NewReader(pack), lim)
	if err == nil {
		defer in.Abort()
		accepted = true
		if mok && measured+thin > detBudget {
			return true, fmt.Sprintf("Receive ACCEPTED a pack that costs %d bytes inflated and %d more for its thin bases (%d bytes in all), the budget is %d",
				measured, thin, measured+thin, detBudget)
		}
		// What an accepted push left on the disk: git wrote it, the budget pays for it.
		if grew := r3DirBytes(in.(*incoming).dir); grew > detBudget {
			return true, fmt.Sprintf("an accepted pack of %d bytes (measured %d, thin bases %d) grew the quarantine by %d bytes, the budget is %d",
				len(pack), measured, thin, grew, detBudget)
		}
	}
	e.mu.Lock()
	rss := e.rss - base
	e.mu.Unlock()
	if rss > detRSS {
		return accepted, fmt.Sprintf("a pack of %d bytes (accepted=%v, measured %d) made a git child hold %d MiB, the bound is %d MiB",
			len(pack), accepted, measured, rss>>20, detRSS>>20)
	}
	return accepted, ""
}

// detGenerate builds a pack from fuzz bytes: groups of four select an entry (kind,
// size, whether its announced size lies). Sizes are bounded so that the fuzzer
// does not exhaust the machine itself.
func detGenerate(data []byte) []byte {
	var objs [][]byte
	for len(data) >= 4 && len(objs) < 64 {
		kind, b1, b2, lie := data[0]%5, data[1], data[2], data[3]
		data = data[4:]
		size := int(uint32(b1)+1) << (b2 % 17)
		if size > detGenMax {
			size = detGenMax
		}
		var hdr, payload []byte
		switch kind {
		case 0, 1: // blob, commit: size zero bytes
			payload = make([]byte, size)
			hdr = packHdr(3, uint64(size))
		case 2: // ref-delta: base nobody has; the delta stream is size bytes, announcing a result of 0
			payload = make([]byte, size)
			var id [20]byte
			id[0], id[19] = b1, 0xaa
			hdr = append(packHdr(7, uint64(size)), id[:]...)
		case 3: // ofs-delta: a tiny stream that announces a result of size bytes
			payload = binary.AppendUvarint(binary.AppendUvarint(nil, 0), uint64(size))
			hdr = append(packHdr(6, uint64(len(payload))), 1)
		default: // ref-delta: a tiny stream that announces a result of size bytes
			payload = binary.AppendUvarint(binary.AppendUvarint(nil, 0), uint64(size))
			var id [20]byte
			id[19] = 0xbb
			hdr = append(packHdr(7, uint64(len(payload))), id[:]...)
		}
		if lie&1 == 1 { // the entry announces a size that is not its own
			hdr[0] = hdr[0]&0xf0 | (hdr[0]+1)&0x0f
		}
		objs = append(objs, append(hdr, deflate(payload)...))
	}
	return r2Pack(objs...)
}

// detRawBody makes a pack of count entries from the bytes after a pack's header,
// with the checksum a pack needs, so that mutated real packs get past it.
func detRawBody(count byte, body []byte) []byte {
	p := []byte("PACK")
	p = binary.BigEndian.AppendUint32(p, 2)
	p = binary.BigEndian.AppendUint32(p, uint32(count))
	p = append(p, body...)
	sum := sha1.Sum(p)
	return append(p, sum[:]...)
}

// detRealPacks are packs git itself makes, with real deltas: a large file in
// several versions, and a small commit.
func detRealPacks(tb testing.TB) [][]byte {
	tb.Helper()
	root, err := os.MkdirTemp("", "detseed-")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { os.RemoveAll(root) })
	detGit(tb, root, nil, "init", "-q", "-b", "main", root)
	var big strings.Builder
	for i := 0; i < 40000; i++ {
		fmt.Fprintf(&big, "line %d of a file that is edited a little at a time\n", i)
	}
	text := big.String()
	for v := 0; v < 3; v++ {
		if err := os.WriteFile(filepath.Join(root, "big.txt"), []byte(strings.Replace(text, "line 7 ", fmt.Sprintf("edit %d ", v), 1)), 0o644); err != nil {
			tb.Fatal(err)
		}
		detGit(tb, root, nil, "add", "big.txt")
		detGit(tb, root, nil, "commit", "-q", "-m", fmt.Sprint("v", v))
	}
	deltas := detGit(tb, root, []byte("HEAD\n"), "pack-objects", "--revs", "--stdout", "-q", "--window=10", "--depth=50")
	small := detGit(tb, root, []byte("HEAD~2\n"), "pack-objects", "--revs", "--stdout", "-q")
	return [][]byte{deltas, small}
}

// detSeeds are the generator seeds: the reviewer's reproductions of this defect
// class (the delta stream bomb, copy-instruction results, lying sizes) and controls.
func detSeeds() [][]byte {
	rep := func(n int, rec ...byte) []byte { return bytes.Repeat(rec, n) }
	return [][]byte{
		rep(40, 2, 47, 16, 0), // 40 delta STREAMS of 3 MiB each: 120 MiB under an 8 MiB budget
		rep(40, 3, 47, 16, 0), // 40 deltas whose tiny streams announce 3 MiB results
		rep(40, 4, 47, 16, 0), // the same against a ref base
		rep(40, 0, 47, 16, 0), // 40 blobs of 3 MiB
		rep(3, 0, 47, 16, 0),  // 9 MiB: just over the budget
		rep(2, 0, 47, 16, 0),  // 6 MiB: just under it
		rep(40, 2, 47, 16, 1), // delta streams that lie about their size
		rep(20, 3, 0, 0, 1),   // small lies
		rep(1, 0, 0, 0, 0),    // a single byte
	}
}

// The detector over its own seeds, in every ordinary test run.
func TestBudgetDetectorSeeds(t *testing.T) {
	e := newDetEnv(t)
	for _, s := range detSeeds() {
		e.check(detGenerate(s))
	}
	real := detRealPacks(t)
	accepted := 0
	for _, p := range real {
		if m, ok := measureInflated(p); !ok || m == 0 {
			t.Fatalf("the independent walker cannot read a pack git made")
		}
		if e.check(p) {
			accepted++
		}
	}
	if accepted != len(real) {
		t.Fatalf("only %d of %d packs git made were accepted: the controls prove nothing", accepted, len(real))
	}
}

// A detector that only watches refused packs says nothing about the path it is
// meant to measure: every scenario here is ACCEPTED (asserted), reaches git, and
// is charged and measured. The packs are real (git made them, with deltas), the
// last is a legitimate push at 3/4 of the budget, which must not be refused.
func TestBudgetDetectorAcceptedScenarios(t *testing.T) {
	e := newDetEnv(t)
	packs := detRealPacks(t)
	var blobs [][]byte
	for i := 0; i < 3; i++ { // 3 x 2 MiB of distinct bytes: 6 MiB under the 8 MiB budget
		p := make([]byte, 2<<20)
		for j := range p {
			p[j] = byte(j*31 + i*7 + j>>9)
		}
		hdr := packHdr(3, uint64(len(p)))
		blobs = append(blobs, append(hdr, deflate(p)...))
	}
	packs = append(packs, r2Pack(blobs...))
	viaIndexPack := 0
	for i, p := range packs {
		measured, ok := measureInflated(p)
		if !ok || measured == 0 || measured > detBudget {
			t.Fatalf("scenario %d is not a pack under the budget (measured %d, ok=%v)", i, measured, ok)
		}
		if !e.check(p) {
			t.Fatalf("scenario %d, a legitimate pack of %d bytes (%d inflated), was REFUSED", i, len(p), measured)
		}
		if measured > detUnpack {
			viaIndexPack++
			if e.rssSeen() == 0 {
				t.Logf("scenario %d: no child peak RSS was observed on this platform", i)
			}
		}
	}
	if viaIndexPack == 0 {
		t.Fatal("no accepted scenario was charged above UnpackMaxBytes: index-pack was never measured")
	}
}

// detThinScenarios are thin packs over a NON-empty repository: the bases are in
// the repository, so index-pack --fix-thin (and unpack-objects) really resolve
// them. On an empty repository a ref-delta names nothing git holds, fix-thin
// never reads a base, and the detector could not see what a base costs. Each
// pack is built against bases stored in e's repository; the cost column is what
// the budget must be charged (2 x each distinct base, plus the pack's own bytes).
func detThinScenarios(t testing.TB, e *detEnv) (accepted, refused map[string][]byte) {
	t.Helper()
	const mb = 1 << 20
	small := r3StoreBases(t, e.bare, 1, 256<<10) // 0.5 MiB charged: under UnpackMaxBytes, unpack-objects
	one := r3StoreBases(t, e.bare, 2, mb)        // 2 x 1 MiB: 4 MiB of the 8 MiB budget
	three := r3StoreBases(t, e.bare, 1, 3*mb)    // 6 MiB of it
	five := r3StoreBases(t, e.bare, 5, 2*mb)     // 20 MiB
	big := r3StoreBases(t, e.bare, 16, 6*mb)     // 192 MiB of bases under an 8 MiB budget
	accepted = map[string][]byte{
		"one 256 KiB base, unpack-objects": r3ThinPack(small, 256<<10, 0),
		"two 1 MiB bases, index-pack":      r3ThinPack(one, mb, 100),
		"one 3 MiB base":                   r3ThinPack(three, 3*mb, 100),
		"one base named three times":       r3ThinPack([][20]byte{one[0], one[0], one[0]}, mb, 100),
	}
	refused = map[string][]byte{
		"five 2 MiB bases":    r3ThinPack(five, 2*mb, 100),
		"sixteen 6 MiB bases": r3ThinPack(big, 6*mb, 100),
	}
	return accepted, refused
}

// The detector over thin packs and a repository that holds their bases: the
// legitimate ones are ACCEPTED and cost what the budget says, and the bomb is
// refused; none leaves more in the quarantine than the budget.
func TestBudgetDetectorThinPacks(t *testing.T) {
	e := newDetEnv(t)
	accepted, refused := detThinScenarios(t, e)
	for name, p := range accepted {
		got, v := e.detect(p)
		if v != "" {
			t.Errorf("%s: %s", name, v)
		}
		if !got {
			t.Errorf("%s: a thin pack within the budget was REFUSED", name)
		}
	}
	for name, p := range refused {
		if thin := e.thinCost(p); thin <= detBudget {
			t.Fatalf("%s: the scenario costs only %d: it proves nothing", name, thin)
		}
		got, v := e.detect(p)
		if v != "" {
			t.Errorf("%s: %s", name, v)
		}
		if got {
			t.Errorf("%s: a thin pack whose bases cost %d bytes was accepted under a budget of %d", name, e.thinCost(p), detBudget)
		}
	}
}

// The mutant: the bases are not charged (the blind spot of round 3). The detector
// must FAIL on it, on the bomb and nothing else: if it passed, it would not see
// the defect it was written for.
func TestBudgetDetectorFailsOnTheUnchargedBaseMutant(t *testing.T) {
	old := chargeThinBases
	chargeThinBases = func(context.Context, *GitObjects, []string, *budget, [][20]byte) error { return nil }
	t.Cleanup(func() { chargeThinBases = old })
	e := newDetEnv(t)
	accepted, refused := detThinScenarios(t, e)
	for name, p := range accepted {
		if _, v := e.detect(p); v != "" {
			t.Errorf("%s: the mutant broke a legitimate scenario: %s", name, v)
		}
	}
	caught := 0
	for name, p := range refused {
		_, v := e.detect(p)
		t.Logf("%s: detector says %q", name, v)
		if v != "" {
			caught++
		}
	}
	if caught == 0 {
		t.Fatal("the detector did NOT fail on the mutant that charges no thin base")
	}
}

func (e *detEnv) rssSeen() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return int64(e.rss)
}

// The independent counter sees what the bug class hides: the delta stream bomb
// costs far more than the budget by its measure (120 MiB, though every delta
// announces a result of 0), and the scanner refuses it.
func TestBudgetDetectorMeasuresTheDeltaStreamBomb(t *testing.T) {
	bomb := detGenerate(bytes.Repeat([]byte{2, 47, 16, 0}, 40))
	measured, ok := measureInflated(bomb)
	if !ok || measured < 100<<20 {
		t.Fatalf("the bomb costs %d (ok=%v): the detector cannot see it", measured, ok)
	}
	if _, err := scanPackTotal(bufio.NewReader(bytes.NewReader(bomb[12:])), 40, detLimits()); err == nil {
		t.Fatal("the scanner accepted the delta stream bomb")
	}
}

// FuzzReceiveBudget is the detector over the whole push path.
func FuzzReceiveBudget(f *testing.F) {
	for _, s := range detSeeds() {
		f.Add(s, uint8(1), uint8(0))
	}
	for _, p := range detRealPacks(f) {
		f.Add(p[12:len(p)-20], uint8(0), p[11])
	}
	e := newDetEnv(f)
	f.Fuzz(func(t *testing.T, data []byte, mode, count uint8) {
		e.tb = t
		if mode%2 == 1 {
			e.check(detGenerate(data))
			return
		}
		e.check(detRawBody(count, data))
	})
}
