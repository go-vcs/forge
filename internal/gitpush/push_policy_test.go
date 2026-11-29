// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/go-vcs/forge/internal/store"
)

// A tree with a ".git" entry, built with hash-object --literally (which does
// not check it), is committed and packed.
func (f *srFix) evilPack(t *testing.T, tree string) (commit string, pack []byte) {
	t.Helper()
	commit = git(t, f.work, "", "commit-tree", "-m", "evil", tree)
	pack = gitRaw(t, f.work, commit+"\n", "pack-objects", "--revs", "--stdout", "-q")
	return commit, pack
}

func rawTree(t *testing.T, f *srFix, name, blob string) string {
	t.Helper()
	id, err := hex.DecodeString(blob)
	if err != nil {
		t.Fatal(err)
	}
	body := "100644 " + name + "\x00" + string(id)
	return git(t, f.work, body, "hash-object", "-t", "tree", "-w", "--literally", "--stdin")
}

// fsck of the received objects (git's receive.fsckObjects): a tree entry named
// ".git" and a hostile ".gitmodules" are refused, and the refs stay as they were.
func TestPushRefusesObjectsFsckRejects(t *testing.T) {
	f := srNew(t)
	p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})

	hook := git(t, f.work, "x\n", "hash-object", "-w", "--stdin")
	mods := git(t, f.work, "[submodule \"x\"]\n\tpath = x\n\turl = -upload-pack=evil\n", "hash-object", "-w", "--stdin")
	for _, tc := range []struct{ name, entry, blob string }{
		{"dot-git entry", ".git", hook},
		{"hostile gitmodules", ".gitmodules", mods},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commit, pack := f.evilPack(t, rawTree(t, f, tc.entry, tc.blob))
			out := f.push(t, p, "bob", pack, cmdLine(ZeroID, commit, "refs/heads/evil"))
			if !strings.Contains(out, "pack rejected") || f.ref(t, "refs/heads/evil") != "" {
				t.Fatalf("an object fsck rejects was stored: %q", out)
			}
			if strings.Contains(out, f.root) {
				t.Errorf("the client was shown a server path: %q", out)
			}
			// The control: without fsck the same pack is stored, so fsck is what refused it.
			p.Objects = func(dir string) Objects { return &GitObjects{Dir: dir, SkipFsck: true} }
			out = f.push(t, p, "bob", pack, cmdLine(ZeroID, commit, "refs/heads/evil"))
			if f.ref(t, "refs/heads/evil") != commit {
				t.Fatalf("control: the pack is not accepted without fsck: %q", out)
			}
			git(t, f.bare, "", "update-ref", "-d", "refs/heads/evil")
			p.Objects = func(dir string) Objects { return &GitObjects{Dir: dir} }
		})
	}
}

// refs/heads/ and refs/tags/ only: nothing else a client names may move.
func TestPushRefusesOtherRefNamespaces(t *testing.T) {
	f := srNew(t)
	p := f.pusher(fakeAccess{acc: store.RepoAccess{Owner: "alice", Repo: "r", Collaborators: []string{"bob"}}})
	for _, ref := range []string{"refs/notes/commits", "refs/replace/" + f.base, "refs/pull/1/head", "refs/stash"} {
		out := f.push(t, p, "bob", nil, cmdLine(ZeroID, f.base, ref))
		if f.ref(t, ref) != "" || !strings.Contains(out, "not accepted") && !strings.Contains(out, "invalid ref") {
			t.Errorf("%s: %q", ref, out)
		}
	}
	// the policy can enable one
	p.Limits = Limits{Namespaces: []string{"refs/heads/", "refs/notes/"}}
	out := f.push(t, p, "bob", gitRaw(t, f.work, "", "pack-objects", "--stdout", "-q"), cmdLine(ZeroID, f.base, "refs/notes/commits"))
	if f.ref(t, "refs/notes/commits") != f.base {
		t.Errorf("an enabled namespace was refused: %q", out)
	}
}

func decide(acc store.RepoAccess, head string, existing []Ref, cmds ...Command) []string {
	d := &decision{req: &Request{Commands: cmds}, why: make([]string, len(cmds))}
	refPolicy(acc, head, existing, d, DefaultNamespaces)
	return d.why
}

// Names are compared on their folded form: case, and Unicode normalisation and
// compatibility case folds (the Kelvin sign), so no file system decides.
func TestRefPolicyFoldsNames(t *testing.T) {
	main := Ref{Name: "refs/heads/main", ID: idA}
	acc := store.RepoAccess{ProtectedRefs: []string{"refs/heads/main", "refs/release/*"}}
	nfc, nfd := "refs/heads/café", "refs/heads/café"
	cases := []struct {
		name     string
		existing []Ref
		cmds     []Command
		want     []string // "" allowed, else a substring of the reason
	}{
		{"case variant of an existing ref", []Ref{main}, []Command{cmd("refs/heads/MAIN", idA, idB)}, []string{"collides with an existing"}},
		{"case variant delete", []Ref{main}, []Command{cmd("refs/heads/Main", idA, ZeroID)}, []string{"collides with an existing"}},
		{"exact protected delete", []Ref{main}, []Command{cmd("refs/heads/main", idA, ZeroID)}, []string{"protected ref"}},
		{"case variant create of a protected name", nil, []Command{cmd("refs/heads/MAIN", ZeroID, idB)}, nil}, // creating is allowed: nothing is overwritten
		{"two case variants in one push", nil, []Command{cmd("refs/heads/x", ZeroID, idA), cmd("refs/heads/X", ZeroID, idB)}, []string{"collides with another", "collides with another"}},
		{"unrelated", []Ref{main}, []Command{cmd("refs/heads/dev", ZeroID, idB)}, nil},
		{"NFD onto an existing NFC", []Ref{{Name: nfc, ID: idA}}, []Command{cmd(nfd, idA, idB)}, []string{"collides with an existing"}},
		{"NFC create is not ASCII", nil, []Command{cmd(nfc, ZeroID, idB)}, []string{"must be ASCII"}},
		{"Kelvin sign onto k", []Ref{{Name: "refs/heads/k", ID: idA}}, []Command{cmd("refs/heads/K", idA, idB)}, []string{"collides with an existing"}},
		{"delete the exact name of two that fold together", []Ref{{Name: "refs/heads/Foo", ID: idA}, {Name: "refs/heads/foo", ID: idA}}, []Command{cmd("refs/heads/Foo", idA, ZeroID)}, nil},
		{"update one of two that fold together", []Ref{{Name: "refs/heads/Foo", ID: idA}, {Name: "refs/heads/foo", ID: idA}}, []Command{cmd("refs/heads/Foo", idA, idB)}, []string{"collides with an existing"}},
		{"pattern folded", nil, []Command{cmd("refs/RELEASE/1", idA, ZeroID)}, []string{"namespace not accepted"}},
	}
	for _, c := range cases {
		got := decide(acc, "refs/heads/main", c.existing, c.cmds...)
		for i, g := range got {
			want := ""
			if i < len(c.want) {
				want = c.want[i]
			}
			if (want == "") != (g == "") || !strings.Contains(g, want) {
				t.Errorf("%s: command %d: %q, want %q", c.name, i, g, want)
			}
		}
	}
	if !acc.Protects("refs/heads/MAIN") || !acc.Protects("refs/RELEASE/v1") || acc.Protects("refs/heads/other") {
		t.Error("Protects does not compare folded names")
	}
	if (store.RepoAccess{Owner: "alice", OwnerDisabled: true}).MayPush("alice") {
		t.Error("a disabled owner may push")
	}
}

// What a pack inflates to is bounded before it is built.
func TestScanPackBounds(t *testing.T) {
	lim := PackLimits{MaxObjectBytes: 1 << 10, MaxInflatedBytes: 3 << 10}
	obj := func(typ byte, content []byte) []byte {
		return append(packHdr(typ, uint64(len(content))), deflate(content)...)
	}
	body := func(count int, objs ...[]byte) *bufio.Reader {
		b := bytes.Join(objs, nil)
		return bufio.NewReader(bytes.NewReader(append(b, make([]byte, 20)...)))
	}
	big := make([]byte, 600)
	cases := []struct {
		name  string
		n     uint32
		input *bufio.Reader
		want  string
	}{
		{"fine", 2, body(2, obj(3, []byte("a")), obj(3, big)), ""},
		{"an object over its bound", 1, body(1, obj(3, make([]byte, 2<<10))), "announces"},
		{"the sum over its bound", 6, body(6, obj(3, big), obj(3, big), obj(3, big), obj(3, big), obj(3, big), obj(3, big)), "inflates to more than"},
		{"announces less than it inflates to", 1, body(1, append(packHdr(3, 10), deflate(big)...)), "not the size"},
		{"announces more than it inflates to", 1, body(1, append(packHdr(3, 900), deflate(big)...)), "not the size"},
		{"bad type", 1, body(1, append(packHdr(0, 1), deflate([]byte("a"))...)), "object type"},
		{"truncated", 2, bufio.NewReader(bytes.NewReader(obj(3, []byte("a")))), "truncated"},
		{"not zlib", 1, bufio.NewReader(bytes.NewReader(append(packHdr(3, 4), 1, 2, 3, 4, 5, 6))), "zlib"},
		{"delta over its bound", 1, body(1, deltaObject(2<<10)), "delta builds"},
	}
	for _, c := range cases {
		err := scanPack(c.input, c.n, lim)
		if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// deltaObject is a ref-delta whose result is resultSize bytes.
func deltaObject(resultSize int) []byte {
	d := append(uvarint(1), uvarint(uint64(resultSize))...)
	d = append(d, 0x90, 0x01) // copy 1 byte of the base
	o := append(packHdr(7, uint64(len(d))), make([]byte, 20)...)
	return append(o, deflate(d)...)
}

// scanPack reads on a stream that never ends (a client waiting for the report):
// it must stop after the trailer.
func TestScanPackStopsAtTheTrailer(t *testing.T) {
	content := []byte("hello")
	pack := append(append(packHdr(3, uint64(len(content))), deflate(content)...), make([]byte, 20)...)
	r := &blockAfter{data: pack}
	if err := scanPack(bufio.NewReader(r), 1, PackLimits{MaxObjectBytes: 1 << 20, MaxInflatedBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
}

// blockAfter fails the test's goroutine by panicking if read past its data.
type blockAfter struct {
	data []byte
	pos  int
}

func (b *blockAfter) Read(p []byte) (int, error) {
	if b.pos >= len(b.data) {
		panic("scanPack read past the trailer of the pack")
	}
	n := copy(p, b.data[b.pos:])
	b.pos += n
	return n, nil
}

func FuzzScanPack(f *testing.F) {
	f.Add([]byte("\x01\x30\x78\x9c\x03\x00\x00\x00\x00\x01aaaaaaaaaaaaaaaaaaaa"))
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) == 0 {
			return
		}
		lim := PackLimits{MaxObjectBytes: 1 << 16, MaxInflatedBytes: 1 << 18}
		scanPack(bufio.NewReader(bytes.NewReader(in[1:])), uint32(in[0]), lim) // must not panic or run away
	})
}
