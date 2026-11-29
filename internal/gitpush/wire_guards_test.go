// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// protoMsg parses in and returns the ProtocolError message, failing the test
// when the error is absent or of another kind.
func protoMsg(t *testing.T, in string, lim RequestLimits) string {
	t.Helper()
	_, err := StdWire{}.ParseRequest(strings.NewReader(in), lim)
	var pe *ProtocolError
	if !errors.As(err, &pe) {
		t.Fatalf("want a ProtocolError, got %v", err)
	}
	return pe.Msg
}

func wantMsg(t *testing.T, name, in, sub string) {
	t.Helper()
	if got := protoMsg(t, in, testLimits); !strings.Contains(got, sub) {
		t.Errorf("%s: message %q does not contain %q", name, got, sub)
	}
}

func TestWritePktBoundary(t *testing.T) {
	var b bytes.Buffer
	if err := writePkt(&b, strings.Repeat("a", maxPkt-4)); err != nil {
		t.Fatalf("the longest pkt-line must be written: %v", err)
	}
	if err := writePkt(&b, strings.Repeat("a", maxPkt-3)); err == nil {
		t.Fatal("one byte over the longest pkt-line must be refused")
	}
}

func TestAdvertiseGuards(t *testing.T) {
	refs := []Ref{{Name: "refs/heads/m", ID: idA}}
	for _, agent := range []string{"a b", "a\x7fb", "a\x1fb", " "} {
		if err := (StdWire{}).Advertise(&bytes.Buffer{}, refs, agent); err == nil {
			t.Errorf("agent %q must be refused", agent)
		}
	}
	for _, agent := range []string{"!", "~", "git/2.50"} {
		if err := (StdWire{}).Advertise(&bytes.Buffer{}, refs, agent); err != nil {
			t.Errorf("agent %q must be accepted: %v", agent, err)
		}
	}
	for _, r := range []Ref{{Name: "refs/a", ID: "zz"}, {Name: "refs/a\nb", ID: idA}, {Name: "refs/a\x00b", ID: idA}} {
		if err := (StdWire{}).Advertise(&bytes.Buffer{}, []Ref{r}, ""); err == nil {
			t.Errorf("ref %+v must be refused", r)
		}
	}
	if err := (StdWire{}).Advertise(failWriter{}, refs, ""); err == nil {
		t.Error("a write failure must be returned")
	}
}

func TestReadPktGuards(t *testing.T) {
	var total int64
	_, _, err := readPkt(strings.NewReader("00"), &total, 100)
	var pe *ProtocolError
	if !errors.As(err, &pe) {
		t.Errorf("a half header is a ProtocolError, got %v", err)
	}
	total = 0
	if _, _, err = readPkt(strings.NewReader("0008ab"), &total, 100); !errors.As(err, &pe) {
		t.Errorf("a short body is a ProtocolError, got %v", err)
	}
	total = 0
	if _, _, err = readPkt(strings.NewReader("0008abcd"), &total, 8); err != nil {
		t.Errorf("a packet that exactly fills the bound is accepted: %v", err)
	}
	total = 0
	if _, _, err = readPkt(strings.NewReader("0008abcd"), &total, 7); !errors.As(err, &pe) {
		t.Errorf("a packet one byte over the bound is refused, got %v", err)
	}
}

func TestValidID(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 3)[:40]
	if !validID(good) {
		t.Error("a 40-digit lower-case hex id is valid")
	}
	for _, s := range []string{good[:39], good + "a", strings.ToUpper(good), "g" + good[1:], "/" + good[1:], ":" + good[1:], "`" + good[1:]} {
		if validID(s) {
			t.Errorf("%q must not be a valid id", s)
		}
	}
}

func TestParseRequestMessages(t *testing.T) {
	ok := cmdLine(ZeroID, idA, "refs/heads/x")
	wantMsg(t, "shallow", request("", "shallow "+idA), "shallow")
	wantMsg(t, "push-cert", request("", "push-cert\x00report-status"), "signed")
	wantMsg(t, "no caps", request("", ok), "capability list")
	wantMsg(t, "duplicate ref", request("report-status", ok, ok), "duplicate command")
	wantMsg(t, "NUL later", request("report-status", ok, cmdLine(ZeroID, idB, "refs/heads/y")+"\x00x"), "NUL")
	wantMsg(t, "short", request("", cmdLine(ZeroID, idA, "")), "no capability")
	wantMsg(t, "short cmd", request("report-status", cmdLine(ZeroID, idA, "")), "malformed command")
	wantMsg(t, "bad sep 40", request("report-status", ZeroID+"x"+idA+" refs/heads/x"), "malformed command")
	wantMsg(t, "bad sep 81", request("report-status", ZeroID+" "+idA+"x"+"refs/heads/x"), "malformed command")
	wantMsg(t, "bad old", request("report-status", cmdLine(strings.ToUpper(idA), idB, "refs/heads/x")), "malformed object id")
	wantMsg(t, "bad new", request("report-status", cmdLine(idA, strings.ToUpper(idB), "refs/heads/x")), "malformed object id")
	wantMsg(t, "zero zero", request("report-status", cmdLine(ZeroID, ZeroID, "refs/heads/x")), "creates and deletes")
	wantMsg(t, "bad ref", request("report-status", cmdLine(ZeroID, idA, "refs/heads/a..b")), "invalid ref name")
}

func TestParseRequestRefNameBound(t *testing.T) {
	exact := "refs/heads/" + strings.Repeat("a", 64-len("refs/heads/"))
	if _, err := (StdWire{}).ParseRequest(strings.NewReader(request("report-status", cmdLine(ZeroID, idA, exact))), testLimits); err != nil {
		t.Errorf("a ref of exactly the bound is accepted: %v", err)
	}
	wantMsg(t, "long ref", request("report-status", cmdLine(ZeroID, idA, exact+"a")), "longer than")
}

func TestParseRequestCommandBound(t *testing.T) {
	cmds := func(n int) string {
		var c []string
		for i := 0; i < n; i++ {
			c = append(c, cmdLine(ZeroID, idA, "refs/heads/b"+strings.Repeat("x", i)))
		}
		return request("report-status", c...)
	}
	if _, err := (StdWire{}).ParseRequest(strings.NewReader(cmds(4)), testLimits); err != nil {
		t.Errorf("exactly MaxCommands commands are accepted: %v", err)
	}
	wantMsg(t, "too many", cmds(5), "more than")
}

func TestParseRequestLimitsMustBePositive(t *testing.T) {
	in := request("report-status", cmdLine(ZeroID, idA, "refs/heads/x"))
	for _, lim := range []RequestLimits{
		{MaxCommands: 0, MaxRefNameBytes: 64, MaxBytes: 4096},
		{MaxCommands: 4, MaxRefNameBytes: 0, MaxBytes: 4096},
		{MaxCommands: 4, MaxRefNameBytes: 64, MaxBytes: 0},
	} {
		_, err := StdWire{}.ParseRequest(strings.NewReader(in), lim)
		var pe *ProtocolError
		if err == nil || errors.As(err, &pe) {
			t.Errorf("limits %+v: want a configuration error, got %v", lim, err)
		}
	}
}

func TestParseCapsGuards(t *testing.T) {
	ok := cmdLine(ZeroID, idA, "refs/heads/x")
	cases := map[string]string{
		"atomic atomic":        "duplicate capability",
		"object-format=sha256": "unsupported object-format",
		"agent=":               "empty agent",
		"agent=a\x01b":         "non-printable",
		"agent=a\x7fb":         "non-printable",
		"atomic=1":             "takes no value",
		"report-status=x":      "takes no value",
		"delete-refs=1":        "takes no value",
		"bogus":                "unsupported capability",
	}
	for caps, sub := range cases {
		wantMsg(t, caps, request(caps, ok), sub)
	}
}

func TestClipAndOneLine(t *testing.T) {
	if got := clip("a\x01b\x7fc"); got != "a?b?c" {
		t.Errorf("clip = %q", got)
	}
	if got := oneLine("a\x01b\nc\x7f"); got != "a b c " {
		t.Errorf("oneLine = %q", got)
	}
}

func TestWriteReportGuards(t *testing.T) {
	caps := Caps{ReportStatus: true}
	for _, ref := range []string{"refs/a b", "refs/a\nb", "refs/a\x00b"} {
		rep := &Report{Results: []RefResult{{Ref: ref}}}
		if err := (StdWire{}).WriteReport(&bytes.Buffer{}, caps, rep); err == nil {
			t.Errorf("ref %q cannot be reported", ref)
		}
	}
	rep := &Report{Results: []RefResult{{Ref: "refs/heads/a"}}}
	var plain bytes.Buffer
	if err := (StdWire{}).WriteReport(&plain, caps, rep); err != nil {
		t.Fatal(err)
	}
	want := pkt("unpack ok\n") + pkt("ok refs/heads/a\n") + "0000"
	if plain.String() != want {
		t.Errorf("plain report = %q, want %q", plain.String(), want)
	}
	var banded bytes.Buffer
	if err := (StdWire{}).WriteReport(&banded, Caps{ReportStatus: true, SideBand64k: true}, rep); err != nil {
		t.Fatal(err)
	}
	if wantB := pkt("\x01"+want) + "0000"; banded.String() != wantB {
		t.Errorf("side-band report = %q, want %q", banded.String(), wantB)
	}
	if err := (StdWire{}).WriteReport(failWriter{}, caps, rep); err == nil {
		t.Error("a plain write failure must be returned")
	}
	if err := (StdWire{}).WriteReport(failWriter{}, Caps{ReportStatus: true, SideBand64k: true}, rep); err == nil {
		t.Error("a side-band write failure must be returned")
	}
}

func TestMessageGuards(t *testing.T) {
	var b bytes.Buffer
	if err := (StdWire{}).Message(&b, Caps{}, "hi"); err != nil || b.Len() != 0 {
		t.Errorf("without side-band nothing is written: %q, %v", b.String(), err)
	}
	if err := (StdWire{}).Message(&b, Caps{SideBand64k: true, Quiet: true}, "hi"); err != nil || b.Len() != 0 {
		t.Errorf("quiet writes nothing: %q, %v", b.String(), err)
	}
	if err := (StdWire{}).Message(&b, Caps{SideBand64k: true}, "a\x00b"); err != nil {
		t.Fatal(err)
	}
	if want := pkt("\x02a b\n"); b.String() != want {
		t.Errorf("message = %q, want %q", b.String(), want)
	}
}

// failFirst fails its first write and accepts the rest, so only the error of
// that first write can tell a caller that checks it from one that does not.
type failFirst struct{ n int }

func (f *failFirst) Write(p []byte) (int, error) {
	f.n++
	if f.n == 1 {
		return 0, errors.New("first write failed")
	}
	return len(p), nil
}

func TestFirstWriteFailureIsReturned(t *testing.T) {
	refs := []Ref{{Name: "refs/heads/m", ID: idA}}
	if err := (StdWire{}).Advertise(&failFirst{}, refs, ""); err == nil {
		t.Error("Advertise must return the failure of a ref line")
	}
	rep := &Report{Results: []RefResult{{Ref: "refs/heads/a"}}}
	if err := (StdWire{}).WriteReport(&failFirst{}, Caps{ReportStatus: true, SideBand64k: true}, rep); err == nil {
		t.Error("WriteReport must return the failure of a side-band packet")
	}
}
