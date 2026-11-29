// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

func request(caps string, cmds ...string) string {
	var b strings.Builder
	for i, c := range cmds {
		if i == 0 && caps != "" {
			c += "\x00" + caps
		}
		b.WriteString(pkt(c))
	}
	b.WriteString("0000")
	return b.String()
}

var testLimits = RequestLimits{MaxCommands: 4, MaxRefNameBytes: 64, MaxBytes: 4096}

func cmdLine(old, new, ref string) string { return old + " " + new + " " + ref }

func TestParseRequestAccepts(t *testing.T) {
	in := request("report-status atomic side-band-64k quiet ofs-delta agent=git/2.50", cmdLine(ZeroID, idA, "refs/heads/x"), cmdLine(idA, ZeroID, "refs/tags/t")) + "PACKdata"
	r := strings.NewReader(in)
	req, err := StdWire{}.ParseRequest(r, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Commands) != 2 || req.Commands[0] != (Command{Old: ZeroID, New: idA, Ref: "refs/heads/x"}) || !req.Commands[1].Delete() {
		t.Fatalf("commands = %+v", req.Commands)
	}
	c := req.Caps
	if !c.ReportStatus || !c.Atomic || !c.SideBand64k || !c.Quiet || !c.OfsDelta || c.Agent != "git/2.50" {
		t.Errorf("caps = %+v", c)
	}
	if !req.WantsPack {
		t.Error("a push with a creation wants a pack")
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "PACKdata" {
		t.Errorf("the parser consumed the pack: %q left", rest)
	}
	del, err := StdWire{}.ParseRequest(strings.NewReader(request("report-status", cmdLine(idA, ZeroID, "refs/heads/x"))), testLimits)
	if err != nil || del.WantsPack {
		t.Errorf("a delete-only push wants no pack: %+v, %v", del, err)
	}
}

func TestParseRequestRefuses(t *testing.T) {
	long := strings.Repeat("a", 100)
	cases := map[string]string{
		"short id":            request("", cmdLine("abc", idA, "refs/heads/x")),
		"upper-case id":       request("", cmdLine(strings.ToUpper(idA), idB, "refs/heads/x")),
		"non-hex id":          request("", cmdLine(strings.Repeat("g", 40), idB, "refs/heads/x")),
		"missing ref":         request("", ZeroID+" "+idA),
		"ref outside refs/":   request("", cmdLine(ZeroID, idA, "HEAD")),
		"ref with ..":         request("", cmdLine(ZeroID, idA, "refs/heads/a..b")),
		"ref with space":      request("", cmdLine(ZeroID, idA, "refs/heads/a b")),
		"ref with control":    request("", cmdLine(ZeroID, idA, "refs/heads/a\x01b")),
		"ref ending in .lock": request("", cmdLine(ZeroID, idA, "refs/heads/a.lock")),
		"ref too long":        request("", cmdLine(ZeroID, idA, "refs/heads/"+long)),
		"too many commands":   request("", cmdLine(ZeroID, idA, "refs/heads/1"), cmdLine(ZeroID, idA, "refs/heads/2"), cmdLine(ZeroID, idA, "refs/heads/3"), cmdLine(ZeroID, idA, "refs/heads/4"), cmdLine(ZeroID, idA, "refs/heads/5")),
		"duplicate ref":       request("", cmdLine(ZeroID, idA, "refs/heads/x"), cmdLine(ZeroID, idB, "refs/heads/x")),
		"both ids zero":       request("", cmdLine(ZeroID, ZeroID, "refs/heads/x")),
		"bad length prefix":   "zzzz",
		"length below 4":      "0003",
		"truncated packet":    "0030" + idA,
		"push-options":        request("push-options", cmdLine(ZeroID, idA, "refs/heads/x")),
		"push-cert":           pkt("push-cert\x00report-status\n") + "0000",
		"shallow line":        pkt("shallow "+idA) + "0000",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := StdWire{}.ParseRequest(strings.NewReader(in), testLimits)
			var pe *ProtocolError
			if !errors.As(err, &pe) {
				t.Fatalf("err = %v, want a *ProtocolError", err)
			}
		})
	}
}

func TestParseRequestEOFIsNothingToPush(t *testing.T) {
	for _, in := range []string{"", "0000"} {
		if _, err := (StdWire{}).ParseRequest(strings.NewReader(in), testLimits); !errors.Is(err, io.EOF) {
			t.Errorf("%q: err = %v, want io.EOF", in, err)
		}
	}
}

func TestParseRequestBoundsTheBytesRead(t *testing.T) {
	big := pkt(cmdLine(ZeroID, idA, "refs/heads/x") + "\x00" + strings.Repeat("a", 3000))
	_, err := StdWire{}.ParseRequest(strings.NewReader(big+big+"0000"), RequestLimits{MaxCommands: 4, MaxRefNameBytes: 64, MaxBytes: 4096})
	var pe *ProtocolError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, want a refusal over the byte limit", err)
	}
}

func TestWriteReport(t *testing.T) {
	rep := &Report{Results: []RefResult{{Ref: "refs/heads/a"}, {Ref: "refs/heads/b", Err: "protected ref\nsecond line"}}}
	var b bytes.Buffer
	if err := (StdWire{}).WriteReport(&b, Caps{ReportStatus: true}, rep); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{"unpack ok\n", "ok refs/heads/a\n", "ng refs/heads/b protected ref second line\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("report %q lacks %q", got, want)
		}
	}
	if !strings.HasSuffix(got, "0000") {
		t.Errorf("report %q does not end with a flush", got)
	}
	b.Reset()
	if err := (StdWire{}).WriteReport(&b, Caps{ReportStatus: true}, &Report{UnpackErr: "bad pack", Results: rep.Results[:1]}); err != nil || !strings.Contains(b.String(), "unpack bad pack\n") {
		t.Errorf("unpack error report: %q, %v", b.String(), err)
	}
	b.Reset()
	if err := (StdWire{}).WriteReport(&b, Caps{}, rep); err != nil || b.Len() != 0 {
		t.Errorf("a client that did not ask for report-status got %q, %v", b.String(), err)
	}
}

func TestWriteReportSideBand(t *testing.T) {
	var b bytes.Buffer
	if err := (StdWire{}).WriteReport(&b, Caps{ReportStatus: true, SideBand64k: true}, &Report{Results: []RefResult{{Ref: "refs/heads/a"}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "\x01") || !strings.HasSuffix(b.String(), "0000") {
		t.Errorf("side-band report = %q", b.String())
	}
}

func TestAdvertise(t *testing.T) {
	var b bytes.Buffer
	if err := (StdWire{}).Advertise(&b, []Ref{{Name: "refs/heads/main", ID: idA}}, "forge/0"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{idA + " refs/heads/main\x00", "report-status", "atomic", "side-band-64k", "agent=forge/0"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("advertisement %q lacks %q", b.String(), want)
		}
	}
	b.Reset()
	if err := (StdWire{}).Advertise(&b, nil, ""); err != nil || !strings.Contains(b.String(), "capabilities^{}") {
		t.Errorf("empty repository advertisement = %q, %v", b.String(), err)
	}
}

func TestCheckRefName(t *testing.T) {
	good := []string{"refs/heads/main", "refs/tags/v1.0", "refs/heads/a/b", "refs/heads/ü"}
	bad := []string{"", "main", "refs/", "refs/heads/", "refs/heads//x", "refs/heads/.x", "refs/heads/x.", "refs/heads/x.lock", "refs/heads/a..b",
		"refs/heads/a@{b", "refs/heads/a~b", "refs/heads/a^b", "refs/heads/a:b", "refs/heads/a?b", "refs/heads/a*b", "refs/heads/a[b", "refs/heads/a\\b",
		"refs/heads/a b", "refs/heads/a\x7fb"}
	for _, n := range good {
		if err := CheckRefName(n); err != nil {
			t.Errorf("%q refused: %v", n, err)
		}
	}
	for _, n := range bad {
		if err := CheckRefName(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(request("report-status atomic", cmdLine(ZeroID, idA, "refs/heads/x"))))
	f.Add([]byte(request("", cmdLine(idA, ZeroID, "refs/tags/t"), cmdLine(idA, idB, "refs/heads/y")) + "PACK"))
	f.Add([]byte("0000"))
	f.Add([]byte("0004"))
	f.Add([]byte("ffff"))
	f.Add([]byte(pkt("push-cert\x00report-status\n") + "0000"))
	f.Add([]byte(request("report-status\x00x", cmdLine(ZeroID, idA, "refs/heads/\x00"))))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)
		req, err := StdWire{}.ParseRequest(r, testLimits)
		if err != nil {
			return
		}
		if n := len(req.Commands); n == 0 || n > testLimits.MaxCommands {
			t.Fatalf("%d commands accepted", n)
		}
		seen := map[string]bool{}
		for _, c := range req.Commands {
			if !validID(c.Old) || !validID(c.New) || c.Old == ZeroID && c.New == ZeroID {
				t.Fatalf("bad ids in %+v", c)
			}
			if CheckRefName(c.Ref) != nil || len(c.Ref) > testLimits.MaxRefNameBytes || seen[c.Ref] {
				t.Fatalf("bad or repeated ref in %+v", c)
			}
			seen[c.Ref] = true
		}
		if read := len(in) - r.Len(); int64(read) > testLimits.MaxBytes {
			t.Fatalf("read %d bytes, the limit is %d", read, testLimits.MaxBytes)
		}
	})
}
