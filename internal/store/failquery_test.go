// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package store_test

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-vcs/forge/internal/store"
)

// failQueries wraps the real driver: once fail is set, statements still run but
// every query that returns rows fails.
var failQueries atomic.Bool

type queryFailDriver struct{ driver.Driver }

func (d queryFailDriver) Open(name string) (driver.Conn, error) {
	c, err := d.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	return queryFailConn{c}, nil
}

type queryFailConn struct{ driver.Conn }

func (c queryFailConn) Prepare(q string) (driver.Stmt, error) {
	s, err := c.Conn.Prepare(q)
	if err != nil {
		return nil, err
	}
	return queryFailStmt{s, q}, nil
}

type queryFailStmt struct {
	driver.Stmt
	query string
}

func (s queryFailStmt) Query(args []driver.Value) (driver.Rows, error) {
	if failQueries.Load() && strings.Contains(s.query, failOnly.Load().(string)) {
		return nil, errors.New("injected query failure")
	}
	return s.Stmt.Query(args)
}

func (s queryFailStmt) Exec(args []driver.Value) (driver.Result, error) {
	if failQueries.Load() && strings.Contains(s.query, failOnly.Load().(string)) && strings.HasPrefix(strings.TrimSpace(s.query), "INSERT") {
		return nil, errors.New("injected query failure")
	}
	return s.Stmt.Exec(args)
}

// failOnly restricts the injected failure to statements containing this text
// ("" fails every query).
var failOnly atomic.Value

func init() { failOnly.Store("") }

// failing makes the queries containing text fail until the returned restore.
func failing(text string) (restore func()) {
	failOnly.Store(text)
	failQueries.Store(true)
	return func() { failQueries.Store(false); failOnly.Store("") }
}

func TestAccessReportsFailedQueries(t *testing.T) {
	defer store.UseDriver("sqlite-failquery")()
	s, err := store.Open(t.Context(), ":memory:", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	for _, l := range []string{"alice", "bob"} {
		if _, err := s.CreateUser(ctx, l, l); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, text string
		run        func() error
	}{
		{"collaborators list", "FROM collaborators c", func() error { _, err := s.GetRepoAccess(ctx, "alice", "r"); return err }},
		{"protected list", "FROM protected_refs", func() error { _, err := s.GetRepoAccess(ctx, "alice", "r"); return err }},
		{"collaborator grant", "INTO collaborators", func() error { return s.SetCollaborator(ctx, "alice", "r", "bob", true) }},
		{"protection grant", "INTO protected_refs", func() error { return s.SetRefProtection(ctx, "alice", "r", "refs/heads/main", true) }},
	} {
		restore := failing(c.text)
		err := c.run()
		restore()
		wantErr(t, c.name, err, "injected query failure")
	}
}

func init() {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		panic(err)
	}
	sql.Register("sqlite-failquery", queryFailDriver{db.Driver()})
	db.Close()
}

func TestRevokeReportsAFailedLookup(t *testing.T) {
	defer store.UseDriver("sqlite-failquery")()
	s, err := store.Open(t.Context(), ":memory:", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	failQueries.Store(true)
	defer failQueries.Store(false)
	// No such credential: the update matches nothing, then the lookup that tells
	// "unknown" from "last" fails, and that failure is what the caller gets.
	err = s.RevokeCredential(t.Context(), []byte{9})
	wantErr(t, "RevokeCredential", err, "injected query failure")
}
