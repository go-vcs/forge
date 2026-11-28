// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitpush

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

var errDisk = errors.New("injected disk failure")

// flakyFile is the pack file with scripted faults: the failure of the disk is
// ours, never reported to the client as a bad pack.
type flakyFile struct {
	packFile
	writes      int
	failWriteAt int // the n-th Write fails (1-based); 0: none
	failTrunc   bool
	failSeek    bool
	onSeek      func()
}

func (f *flakyFile) Write(p []byte) (int, error) {
	f.writes++
	if f.writes == f.failWriteAt {
		return 0, errDisk
	}
	return f.packFile.Write(p)
}

func (f *flakyFile) Truncate(n int64) error {
	if f.failTrunc {
		return errDisk
	}
	return f.packFile.Truncate(n)
}

func (f *flakyFile) Seek(off int64, whence int) (int64, error) {
	if f.onSeek != nil {
		f.onSeek()
	}
	if f.failSeek {
		return 0, errDisk
	}
	return f.packFile.Seek(off, whence)
}

func TestReceiveDiskFaultsAreNotTheClients(t *testing.T) {
	f := newFixture(t)
	good := f.pack(t, f.commit(t, "two"), f.base)
	lim := PackLimits{MaxBytes: 1 << 20, MaxObjects: 100}
	cases := []struct {
		name  string
		file  func(packFile) *flakyFile
		fails bool // creating the file itself fails
	}{
		{"create", nil, true},
		{"write of the header", func(p packFile) *flakyFile { return &flakyFile{packFile: p, failWriteAt: 1} }, false},
		{"write of the body", func(p packFile) *flakyFile { return &flakyFile{packFile: p, failWriteAt: 2} }, false},
		{"truncate", func(p packFile) *flakyFile { return &flakyFile{packFile: p, failTrunc: true} }, false},
		{"seek", func(p packFile) *flakyFile { return &flakyFile{packFile: p, failSeek: true} }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			orig := createPackFile
			t.Cleanup(func() { createPackFile = orig })
			createPackFile = func(name string) (packFile, error) {
				if c.fails {
					return nil, errDisk
				}
				p, err := orig(name)
				if err != nil {
					return nil, err
				}
				return c.file(p), nil
			}
			in, err := (&GitObjects{Dir: f.bare}).Receive(t.Context(), bytes.NewReader(good), lim)
			if err == nil {
				in.Abort()
				t.Fatal("a disk fault was accepted")
			}
			var rf *Refused
			if asRefused(err, &rf) {
				t.Errorf("a disk fault was blamed on the client: %v", err)
			}
			if !errors.Is(err, errDisk) {
				t.Errorf("the fault is lost: %v", err)
			}
		})
	}
}

// A push whose context ends while git runs reports the context, not a bad pack.
func TestReceiveContextEndsDuringGit(t *testing.T) {
	f := newFixture(t)
	good := f.pack(t, f.commit(t, "two"), f.base)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	orig := createPackFile
	t.Cleanup(func() { createPackFile = orig })
	createPackFile = func(name string) (packFile, error) {
		p, err := orig(name)
		if err != nil {
			return nil, err
		}
		return &flakyFile{packFile: p, onSeek: cancel}, nil
	}
	in, err := (&GitObjects{Dir: f.bare}).Receive(ctx, bytes.NewReader(good), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	if err == nil {
		in.Abort()
		t.Fatal("accepted")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want the context's error", err)
	}
}

// A reader whose context has ended is not read at all.
func TestCtxReaderStopsBeforeReading(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	src := strings.NewReader("data")
	n, err := (&ctxReader{ctx: ctx, r: src}).Read(make([]byte, 4))
	if n != 0 || !errors.Is(err, context.Canceled) || src.Len() != 4 {
		t.Errorf("n=%d err=%v left=%d", n, err, src.Len())
	}
}

type spySource struct{ called chan struct{} }

func (s spySource) Read([]byte) (int, error) {
	select {
	case s.called <- struct{}{}:
	default:
	}
	return 0, io.EOF
}

// With its context over, the source is not even asked.
func TestCtxReaderDoesNotAskTheSource(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	src := spySource{called: make(chan struct{}, 1)}
	(&ctxReader{ctx: ctx, r: src}).Read(make([]byte, 4))
	select {
	case <-src.called:
		t.Error("the source was read after the context ended")
	case <-time.After(200 * time.Millisecond):
	}
}

type captureLog struct {
	slog.Handler
	msgs []string
}

func (c *captureLog) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureLog) Handle(_ context.Context, r slog.Record) error {
	c.msgs = append(c.msgs, r.Message)
	return nil
}
func (c *captureLog) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captureLog) WithGroup(string) slog.Handler      { return c }

// What git says about a rejected pack goes to the configured log, and the
// client gets only the generic message.
func TestReceiveRejectionIsLoggedNotShown(t *testing.T) {
	f := newFixture(t)
	body := append(packHdr(1, 7), deflate([]byte("garbage"))...) // a commit git will not accept
	hdr := append([]byte("PACK"), 0, 0, 0, 2, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(hdr[8:], 1)
	pack := append(hdr, body...)
	sum := sha1.Sum(pack)
	pack = append(pack, sum[:]...)

	log := &captureLog{}
	_, err := (&GitObjects{Dir: f.bare, Log: slog.New(log)}).Receive(t.Context(), bytes.NewReader(pack), PackLimits{MaxBytes: 1 << 20, MaxObjects: 100})
	var rf *Refused
	if !asRefused(err, &rf) || rf.Msg != "pack rejected: invalid or unsafe objects" {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "garbage") || len(log.msgs) != 1 || log.msgs[0] != "pack rejected" {
		t.Errorf("log %q, error %v", log.msgs, err)
	}
}
