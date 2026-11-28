// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package gitssh

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func waitClosed(t *testing.T, c *ssh.Client, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the connection is still open", what)
	}
}

// A connection never outlives MaxLifetime, however active it is.
func TestConnectionLifetimeIsBounded(t *testing.T) {
	r := newRig(t, func(s *Server) { s.MaxLifetime = 300 * time.Millisecond })
	k := r.user(t, "alice")
	c := r.connect(t, k)
	start := time.Now()
	waitClosed(t, c, "lifetime")
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Errorf("closed after %v, before its lifetime", d)
	}
}

// DisableUser ends the live connections of the account, and only its own.
func TestDisableUserEndsLiveConnections(t *testing.T) {
	r := newRig(t, nil)
	r.st.OnUserDisabled(r.srv.Disconnect)
	alice, bob := r.user(t, "alice"), r.user(t, "bob")
	ca, cb := r.connect(t, alice), r.connect(t, bob)
	if err := r.st.DisableUser(t.Context(), "alice"); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, ca, "alice")
	if _, _, err := cb.SendRequest("keepalive@test", true, nil); err != nil && err.Error() == "EOF" {
		t.Errorf("bob's connection was closed with alice's: %v", err)
	}
}
