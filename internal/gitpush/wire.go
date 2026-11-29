// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// StdWire implements Wire from gitprotocol-pack(5): "Reference Discovery"
// (receive-pack), "Reference Update Request and Packfile Transfer" and "Report
// Status", with the capabilities of gitprotocol-capabilities(5) it supports:
// report-status, delete-refs, side-band-64k, quiet, atomic, ofs-delta,
// object-format=sha1 and agent. Anything else is refused.
type StdWire struct{}

const advertisedCaps = "report-status delete-refs side-band-64k quiet atomic ofs-delta object-format=sha1"

const maxPkt = 65520 // gitprotocol-common: the longest pkt-line, with its length

func protoErr(format string, a ...any) error {
	return &ProtocolError{Msg: fmt.Sprintf(format, a...)}
}

func writePkt(w io.Writer, data string) error {
	if len(data)+4 > maxPkt {
		return errors.New("gitpush: pkt-line too long")
	}
	_, err := io.WriteString(w, fmt.Sprintf("%04x%s", len(data)+4, data))
	return err
}

const flushPkt = "0000"

// Advertise implements Wire.
func (StdWire) Advertise(w io.Writer, refs []Ref, agent string) error {
	caps := advertisedCaps
	if agent != "" {
		for i := 0; i < len(agent); i++ {
			if agent[i] <= ' ' || agent[i] >= 127 {
				return fmt.Errorf("gitpush: invalid agent %q", agent)
			}
		}
		caps += " agent=" + agent
	}
	if len(refs) == 0 {
		refs = []Ref{{Name: "capabilities^{}", ID: ZeroID}}
	}
	for i, r := range refs {
		if !validID(r.ID) || strings.ContainsAny(r.Name, "\x00\n") {
			return fmt.Errorf("gitpush: invalid advertised ref %q", r.Name)
		}
		line := r.ID + " " + r.Name
		if i == 0 {
			line += "\x00" + caps
		}
		if err := writePkt(w, line+"\n"); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, flushPkt)
	return err
}

// readPkt reads one pkt-line. flush is true for "0000". total accumulates the
// bytes read and is checked against max.
func readPkt(r io.Reader, total *int64, max int64) (data []byte, flush bool, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			return nil, false, protoErr("request truncated")
		}
		return nil, false, err // io.EOF before any byte: a clean end
	}
	n, perr := strconv.ParseUint(string(hdr[:]), 16, 16)
	for _, c := range hdr {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') { // ParseUint also takes "+", "-", "_" and capitals
			perr = errors.New("not hex")
		}
	}
	if perr != nil {
		return nil, false, protoErr("malformed pkt-line length")
	}
	*total += 4
	switch {
	case n == 0:
		return nil, true, nil
	case n < 4 || n > maxPkt:
		return nil, false, protoErr("pkt-line length %d is not allowed here", n)
	}
	if *total+int64(n-4) > max {
		return nil, false, protoErr("request exceeds %d bytes", max)
	}
	buf := make([]byte, n-4)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, false, protoErr("request truncated")
	}
	*total += int64(n - 4)
	return buf, false, nil
}

func validID(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ParseRequest implements Wire.
func (StdWire) ParseRequest(r io.Reader, lim RequestLimits) (*Request, error) {
	if lim.MaxCommands <= 0 || lim.MaxRefNameBytes <= 0 || lim.MaxBytes <= 0 {
		return nil, errors.New("gitpush: request limits must be positive")
	}
	var total int64
	req := &Request{}
	seen := map[string]bool{}
	for first := true; ; first = false {
		data, flush, err := readPkt(r, &total, lim.MaxBytes)
		if err != nil {
			if err == io.EOF && !first {
				err = protoErr("request truncated")
			}
			return nil, err
		}
		if flush {
			if first {
				return nil, io.EOF // git sends a lone flush when there is nothing to push
			}
			break
		}
		line := strings.TrimSuffix(string(data), "\n")
		if first {
			if strings.HasPrefix(line, "shallow ") {
				return nil, protoErr("shallow pushes are not supported")
			}
			if strings.HasPrefix(line, "push-cert") {
				return nil, protoErr("signed pushes are not supported")
			}
			cmd, caps, ok := strings.Cut(line, "\x00")
			if !ok {
				return nil, protoErr("the first command carries no capability list")
			}
			if err := parseCaps(caps, &req.Caps); err != nil {
				return nil, err
			}
			line = cmd
		} else if strings.Contains(line, "\x00") {
			return nil, protoErr("NUL byte in a command after the first")
		}
		if len(req.Commands) >= lim.MaxCommands {
			return nil, protoErr("more than %d commands in one push", lim.MaxCommands)
		}
		c, err := parseCommand(line, lim)
		if err != nil {
			return nil, err
		}
		if seen[c.Ref] {
			return nil, protoErr("duplicate command for %s", clip(c.Ref))
		}
		seen[c.Ref] = true
		req.Commands = append(req.Commands, c)
		if !c.Delete() {
			req.WantsPack = true
		}
	}
	return req, nil
}

func parseCaps(s string, c *Caps) error {
	seen := map[string]bool{}
	for _, tok := range strings.Split(s, " ") {
		if tok == "" {
			continue // git tolerates a leading space
		}
		key, value, hasValue := strings.Cut(tok, "=")
		if seen[key] {
			return protoErr("duplicate capability %s", clip(key))
		}
		seen[key] = true
		switch key {
		case "report-status":
			c.ReportStatus = true
		case "atomic":
			c.Atomic = true
		case "side-band-64k":
			c.SideBand64k = true
		case "quiet":
			c.Quiet = true
		case "ofs-delta":
			c.OfsDelta = true
		case "delete-refs":
		case "object-format":
			if value != "sha1" {
				return protoErr("unsupported object-format %s (only sha1)", clip(value))
			}
		case "agent":
			if value == "" {
				return protoErr("empty agent")
			}
			for i := 0; i < len(value); i++ {
				if value[i] <= ' ' || value[i] >= 127 {
					return protoErr("agent holds a non-printable byte")
				}
			}
			c.Agent = value
		default:
			return protoErr("unsupported capability %s", clip(key))
		}
		if hasValue && key != "agent" && key != "object-format" {
			return protoErr("capability %s takes no value", clip(key))
		}
	}
	return nil
}

func parseCommand(s string, lim RequestLimits) (Command, error) {
	if len(s) < 83 || s[40] != ' ' || s[81] != ' ' {
		return Command{}, protoErr("malformed command")
	}
	c := Command{Old: s[:40], New: s[41:81], Ref: s[82:]}
	if !validID(c.Old) || !validID(c.New) {
		return Command{}, protoErr("malformed object id in a command")
	}
	if c.Old == ZeroID && c.New == ZeroID {
		return Command{}, protoErr("command creates and deletes %s", clip(c.Ref))
	}
	if len(c.Ref) > lim.MaxRefNameBytes {
		return Command{}, protoErr("ref name longer than %d bytes", lim.MaxRefNameBytes)
	}
	if err := CheckRefName(c.Ref); err != nil {
		return Command{}, protoErr("invalid ref name %s: %v", clip(c.Ref), err)
	}
	return c, nil
}

// CheckRefName applies git-check-ref-format(1) to a full ref name that lives
// under refs/.
func CheckRefName(name string) error {
	if !strings.HasPrefix(name, "refs/") || name == "refs/" {
		return errors.New("must start with refs/")
	}
	if strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".") {
		return errors.New("ends with / or .")
	}
	if strings.Contains(name, "..") || strings.Contains(name, "@{") || strings.Contains(name, "//") {
		return errors.New("contains .. or @{ or //")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < ' ' || c == 127 {
			return errors.New("control byte")
		}
		if strings.IndexByte(" ~^:?*[\\", c) >= 0 {
			return fmt.Errorf("forbidden byte %q", c)
		}
	}
	for _, comp := range strings.Split(name, "/") {
		if comp == "" || comp[0] == '.' || strings.HasSuffix(comp, ".lock") {
			return errors.New("bad component")
		}
	}
	return nil
}

// clip shortens s and replaces control bytes, so a hostile name is never echoed
// raw to the client or a log.
func clip(s string) string {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 {
			return '?'
		}
		return r
	}, s)
}

// oneLine makes s safe as a report message: one line, no control bytes, bounded.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 {
			return ' '
		}
		return r
	}, s)
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

// WriteReport implements Wire.
func (StdWire) WriteReport(w io.Writer, caps Caps, rep *Report) error {
	if !caps.ReportStatus {
		return nil
	}
	var body strings.Builder
	line := func(s string) error { return writePkt(&body, s+"\n") }
	if rep.UnpackErr == "" {
		line("unpack ok")
	} else {
		line("unpack " + oneLine(rep.UnpackErr))
	}
	for _, c := range rep.Results {
		if strings.ContainsAny(c.Ref, " \n\x00") {
			return fmt.Errorf("gitpush: ref %q cannot be reported", c.Ref)
		}
		if c.Err != "" {
			line("ng " + c.Ref + " " + oneLine(c.Err))
		} else {
			line("ok " + c.Ref)
		}
	}
	body.WriteString(flushPkt)
	if !caps.SideBand64k {
		_, err := io.WriteString(w, body.String())
		return err
	}
	// Wrapped in side-band channel 1, in pieces that fit a pkt-line, then a flush.
	b := body.String()
	for len(b) > 0 {
		n := min(len(b), maxPkt-5)
		if err := writePkt(w, "\x01"+b[:n]); err != nil {
			return err
		}
		b = b[n:]
	}
	_, err := io.WriteString(w, flushPkt)
	return err
}

// Message implements Wire.
func (StdWire) Message(w io.Writer, caps Caps, msg string) error {
	if !caps.SideBand64k || caps.Quiet {
		return nil
	}
	msg = strings.Map(func(r rune) rune {
		if r == 0 {
			return ' '
		}
		return r
	}, msg)
	if len(msg) > 4096 {
		msg = msg[:4096]
	}
	return writePkt(w, "\x02"+msg+"\n")
}
