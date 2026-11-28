package gitpush

// Regression tests of the security review of go-vcs/forge#26: each one failed
// at 48418240 and passes on the fix. They run over real git repositories and
// real packs, on whatever file system the tests run on.

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-vcs/forge/internal/gitrepo"
	"github.com/go-vcs/forge/internal/gitview"
	"github.com/go-vcs/forge/internal/store"
)

type srFix struct {
	root, bare, work string
	base             string
}

func srNew(t *testing.T) *srFix {
	t.Helper()
	root := t.TempDir()
	f := &srFix{root: root, bare: filepath.Join(root, "alice", "r.git"), work: filepath.Join(root, "work")}
	if err := os.MkdirAll(filepath.Join(root, "alice"), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, root, "", "init", "-q", "--bare", "-b", "main", f.bare)
	git(t, root, "", "init", "-q", "-b", "main", f.work)
	f.base = f.commit(t, "one")
	git(t, f.work, "", "push", "-q", f.bare, "main")
	return f
}

func (f *srFix) commit(t *testing.T, name string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.work, name), []byte(name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, f.work, "", "add", name)
	git(t, f.work, "", "commit", "-q", "-m", name)
	return git(t, f.work, "", "rev-parse", "HEAD")
}

func (f *srFix) pusher(acc AccessReader) *Pusher {
	return &Pusher{
		Repos: &gitrepo.Service{Root: f.root, Collaborator: func(_ gitrepo.Name, l string) bool { return l == "bob" }}, Access: acc, Wire: StdWire{},
		Objects: func(dir string) Objects { return &GitObjects{Dir: dir} },
	}
}

func (f *srFix) ref(t *testing.T, name string) string {
	t.Helper()
	return git(t, f.bare, "", "for-each-ref", "--format=%(objectname)", name)
}

func (f *srFix) push(t *testing.T, p *Pusher, login string, pack []byte, cmds ...string) string {
	t.Helper()
	in := append([]byte(request("report-status", cmds...)), pack...)
	var out bytes.Buffer
	if err := p.Serve(t.Context(), aliceR, login, bytes.NewReader(in), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	return out.String()
}

// A protected ref and the current branch are rewritten and deleted through a
// name that differs only by case: on a case-insensitive file system (APFS) git
// resolves "refs/heads/MAIN" to the file of "refs/heads/main". The policy takes
// no account of the file system, so the test holds on every one of them.
func TestProtectedRefCaseVariantsRefused(t *testing.T) {
	f := srNew(t)
	acc := fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}, ProtectedRefs: []string{"refs/heads/main"}}}
	p := f.pusher(acc)

	// control: the honest names are refused
	git(t, f.work, "", "checkout", "-q", "--orphan", "evil")
	evil := f.commit(t, "evil")
	pack := gitRaw(t, f.work, evil+"\n", "pack-objects", "--revs", "--stdout", "-q")
	out := f.push(t, p, "bob", pack, cmdLine(f.base, evil, "refs/heads/main"))
	if !strings.Contains(out, "non-fast-forward update refused") || f.ref(t, "refs/heads/main") != f.base {
		t.Fatalf("control failed: %q", out)
	}

	out = f.push(t, p, "bob", pack, cmdLine(f.base, evil, "refs/heads/MAIN"))
	t.Logf("rewrite report: %q", out)
	got := f.ref(t, "refs/heads/main")
	t.Logf("refs after rewrite: %q", git(t, f.bare, "", "for-each-ref"))
	if got == evil {
		t.Errorf("BYPASS: protected refs/heads/main rewritten non-fast-forward to %s through refs/heads/MAIN", evil)
	}
	cur := got
	out = f.push(t, p, "bob", nil, cmdLine(cur, ZeroID, "refs/heads/Main"))
	t.Logf("delete report: %q", out)
	if got := f.ref(t, "refs/heads/main"); got != cur {
		t.Errorf("refs/heads/main moved from %s to %s", cur, got)
	}
	if all := git(t, f.bare, "", "for-each-ref"); !strings.Contains(all, "refs/heads/main") && !strings.Contains(all, "refs/heads/MAIN") {
		t.Errorf("BYPASS: protected current branch deleted through refs/heads/Main; refs now: %q", all)
	}
}

// A collaborator pushes refs/replace/<oid>; the web reader (gitview) then shows
// other content for that object than what a clone receives.
func TestReplaceRefRefusedAndWebViewNotSpoofed(t *testing.T) {
	f := srNew(t)
	p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})
	orig := git(t, f.work, "", "rev-parse", f.base+":one")
	fake := git(t, f.work, "SPOOFED\n", "hash-object", "-w", "--stdin")
	pack := gitRaw(t, f.work, fake+"\n", "pack-objects", "--stdout", "-q")
	out := f.push(t, p, "bob", pack, cmdLine(ZeroID, fake, "refs/replace/"+orig))
	if !strings.Contains(out, "namespace not accepted") || f.ref(t, "refs/replace/"+orig) != "" {
		t.Errorf("refs/replace was not refused: %q", out)
	}
	// Even a replace ref that is there (set by the operator, or before the
	// allow-list) must not change what the web view shows.
	git(t, f.bare, "SPOOFED\n", "hash-object", "-w", "--stdin")
	git(t, f.bare, "", "replace", orig, fake)
	v := &gitview.Repo{Dir: f.bare}
	b, _, err := v.Blob(t.Context(), f.base, "one", 1<<10)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) == "SPOOFED\n" {
		t.Errorf("SPOOF: gitview shows %q for %s:one, the real blob is %q", b, f.base, "one\n")
	}
}

func packHdr(typ byte, size uint64) []byte {
	b := []byte{typ<<4 | byte(size&0x0f)}
	size >>= 4
	for size > 0 {
		b[len(b)-1] |= 0x80
		b = append(b, byte(size&0x7f))
		size >>= 7
	}
	return b
}

func deflate(p []byte) []byte {
	var b bytes.Buffer
	w, _ := zlib.NewWriterLevel(&b, zlib.BestCompression)
	w.Write(p)
	w.Close()
	return b.Bytes()
}

func uvarint(n uint64) []byte {
	var b []byte
	for {
		c := byte(n & 0x7f)
		n >>= 7
		if n == 0 {
			return append(b, c)
		}
		b = append(b, c|0x80)
	}
}

func blobID(size int) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", size)
	z := make([]byte, 1<<20)
	for left := size; left > 0; left -= len(z) {
		h.Write(z[:min(left, len(z))])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A pack of a few hundred bytes makes git build an object of resultMiB MiB: the
// byte and object-count bounds do not bound what the pack inflates to.
func TestDeltaBombRefusedBeforeItIsBuilt(t *testing.T) {
	const baseSize = 1 << 20
	const resultMiB = 64 // kept small for the host; 2 bytes of pack per extra MiB
	f := srNew(t)
	p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})
	p.Limits = Limits{MaxObjectBytes: 16 << 20} // the reproduction is 64 MiB: over, with room to spare

	base := make([]byte, baseSize)
	baseID, _ := hex.DecodeString(blobID(baseSize))
	delta := append(uvarint(baseSize), uvarint(resultMiB<<20)...)
	for i := 0; i < resultMiB; i++ {
		delta = append(delta, 0x80|0x40, 0x10) // copy 0x100000 bytes from offset 0
	}
	pack := []byte("PACK")
	pack = binary.BigEndian.AppendUint32(pack, 2)
	pack = binary.BigEndian.AppendUint32(pack, 2)
	pack = append(pack, packHdr(3, baseSize)...)
	pack = append(pack, deflate(base)...)
	pack = append(pack, packHdr(7, uint64(len(delta)))...)
	pack = append(pack, baseID...)
	pack = append(pack, deflate(delta)...)
	sum := sha1.Sum(pack)
	pack = append(pack, sum[:]...)

	bomb := blobID(resultMiB << 20)
	out := f.push(t, p, "bob", pack, cmdLine(ZeroID, bomb, "refs/tags/bomb"))
	t.Logf("pack bytes: %d, report: %q", len(pack), out)
	if !strings.Contains(out, "delta builds an object of") {
		t.Errorf("the bomb was not refused for its delta result size: %q", out)
	}
	if f.ref(t, "refs/tags/bomb") == bomb {
		size := git(t, f.bare, "", "cat-file", "-s", bomb)
		t.Errorf("BOMB: a %d-byte pack was accepted and stored an object of %s bytes (ratio grows 1 MiB per 2 bytes)", len(pack), size)
	}
}

type flipAccess struct {
	calls atomic.Int32
	first store.RepoAccess
	later store.RepoAccess
}

func (a *flipAccess) GetRepoAccess(context.Context, string, string) (store.RepoAccess, error) {
	if a.calls.Add(1) == 1 {
		return a.first, nil
	}
	return a.later, nil
}

type hookReader struct {
	r    io.Reader
	once func()
}

func (h *hookReader) Read(p []byte) (int, error) {
	if h.once != nil {
		h.once()
		h.once = nil
	}
	return h.r.Read(p)
}

// Access is read once, before the client sends anything: a collaborator removed
// (or a ref protected) while the session is open still pushes.
func TestAccessRecheckedUnderTheLockBeforeTheUpdate(t *testing.T) {
	f := srNew(t)
	acc := &flipAccess{
		first: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}},
		later: store.RepoAccess{Owner: "alice", Repo: "r", ProtectedRefs: []string{"refs/heads/*"}},
	}
	p := f.pusher(acc)
	git(t, f.work, "", "push", "-q", f.bare, "main:refs/heads/victim")
	revoked := false
	in := &hookReader{r: strings.NewReader(request("report-status", cmdLine(f.base, ZeroID, "refs/heads/victim"))), once: func() { revoked = true }}
	var out bytes.Buffer
	if err := p.Serve(t.Context(), aliceR, "bob", in, &out); err != nil {
		t.Fatal(err)
	}
	if revoked && f.ref(t, "refs/heads/victim") == "" {
		t.Errorf("STALE: bob was revoked and refs/heads/* protected before his first byte; the delete still applied (access read %d time)", acc.calls.Load())
	}
}

// A push whose quarantine is older than StaleAfter is destroyed by any other push.
func TestSweepKeepsALiveQuarantine(t *testing.T) {
	f := srNew(t)
	next := f.commit(t, "two")
	pack := gitRaw(t, f.work, next+"\n^"+f.base+"\n", "pack-objects", "--revs", "--stdout", "--thin", "-q")
	g := &GitObjects{Dir: f.bare, StaleAfter: 50 * time.Millisecond}
	in1, err := g.Receive(t.Context(), bytes.NewReader(pack), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	in2, err := g.Receive(t.Context(), bytes.NewReader(pack), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer in2.Abort()
	if err := in1.Commit(); err != nil {
		t.Errorf("LIVE QUARANTINE SWEPT: the first push, still in progress, lost its objects: %v", err)
	}
}
