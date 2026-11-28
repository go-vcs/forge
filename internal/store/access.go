// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var repoNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)

// ValidRepoName refuses a repository name that is not made of the lowercase
// letters, digits, ".", "_" and "-" names are made of (at most 100 bytes, no
// "..", no ".git" suffix).
func ValidRepoName(s string) error {
	if !repoNameRE.MatchString(s) || strings.Contains(s, "..") || strings.HasSuffix(s, ".git") {
		return fmt.Errorf("%w: repository name", ErrInvalid)
	}
	return nil
}

// ValidRefPattern accepts a full ref name under refs/, or such a prefix
// followed by "/*" (the only place a "*" may appear).
func ValidRefPattern(p string) error {
	base := strings.TrimSuffix(p, "/*")
	bad := func() error { return fmt.Errorf("%w: ref pattern %q", ErrInvalid, p) }
	if len(p) > 255 || !strings.HasPrefix(base, "refs/") || len(base) < len("refs/x") {
		return bad()
	}
	if strings.HasSuffix(base, "/") || strings.HasSuffix(base, ".") ||
		strings.Contains(base, "..") || strings.Contains(base, "@{") || strings.Contains(base, "//") {
		return bad()
	}
	for i := 0; i < len(base); i++ {
		c := base[i]
		if c <= ' ' || c >= 127 || strings.IndexByte("~^:?*[\\", c) >= 0 {
			return bad()
		}
	}
	for _, comp := range strings.Split(base, "/") {
		if comp == "" || comp[0] == '.' || strings.HasSuffix(comp, ".lock") {
			return bad()
		}
	}
	return nil
}

// RefMatches reports whether a ref name falls under a pattern.
func RefMatches(pattern, ref string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok && strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(ref, prefix)
	}
	return pattern == ref
}

// RepoAccess is what the forge knows about a repository besides its files.
type RepoAccess struct {
	Owner, Repo   string
	Collaborators []string // logins, sorted
	ProtectedRefs []string // patterns, sorted
	// OwnerDisabled is set when the owner's account is disabled: the repository
	// is then frozen, nobody pushes to it.
	OwnerDisabled bool
}

// Protects reports whether ref is covered by one of the protected patterns,
// compared on FoldRef forms: "refs/heads/MAIN" is the protected "refs/heads/main"
// wherever the file system folds the two into one file.
func (a RepoAccess) Protects(ref string) bool {
	f := FoldRef(ref)
	for _, p := range a.ProtectedRefs {
		if RefMatches(p, ref) || RefMatches(FoldRef(p), f) {
			return true
		}
	}
	return false
}

// MayPush reports whether login is the owner or a collaborator of a repository
// whose owner is enabled.
func (a RepoAccess) MayPush(login string) bool {
	if login == "" || a.OwnerDisabled {
		return false
	}
	if login == a.Owner {
		return true
	}
	for _, c := range a.Collaborators {
		if c == login {
			return true
		}
	}
	return false
}

func (s *Store) enabledUserID(ctx context.Context, login string) (int64, error) {
	if err := ValidLogin(login); err != nil {
		return 0, err
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE login = ? AND disabled_at IS NULL`, login).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

// GetRepoAccess reads the collaborators (enabled users only) and the protected
// refs of owner/repo. A repository with no row yields empty lists.
func (s *Store) GetRepoAccess(ctx context.Context, owner, repo string) (RepoAccess, error) {
	if err := ValidLogin(owner); err != nil {
		return RepoAccess{}, err
	}
	if err := ValidRepoName(repo); err != nil {
		return RepoAccess{}, err
	}
	a := RepoAccess{Owner: owner, Repo: repo}
	var err error
	if _, err = s.enabledUserID(ctx, owner); errors.Is(err, ErrNotFound) {
		a.OwnerDisabled = true // unknown or disabled: no push either way
	} else if err != nil {
		return RepoAccess{}, err
	}
	a.Collaborators, err = s.column(ctx, `SELECT u.login FROM collaborators c JOIN users u ON u.id = c.user_id
		WHERE c.owner = ? AND c.repo = ? AND u.disabled_at IS NULL ORDER BY u.login LIMIT ?`, owner, repo, MaxList)
	if err != nil {
		return RepoAccess{}, err
	}
	a.ProtectedRefs, err = s.column(ctx, `SELECT pattern FROM protected_refs WHERE owner = ? AND repo = ? ORDER BY pattern LIMIT ?`, owner, repo, MaxList)
	if err != nil {
		return RepoAccess{}, err
	}
	return a, nil
}

// column runs a query that selects one text column and returns its values. The
// scan, iteration and close failures are joined rather than branched on, so
// there is one failure path, the one a test can reach.
func (s *Store) column(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var out []string
	var failed error
	for rows.Next() {
		var v string
		failed = errors.Join(failed, rows.Scan(&v))
		out = append(out, v)
	}
	return out, errors.Join(failed, rows.Err(), rows.Close())
}

// count runs a query that selects one integer.
func (s *Store) count(ctx context.Context, query string, args ...any) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}

// MaxRepoAccessRows bounds the collaborators and the protected patterns of one
// repository, so the lists the push path reads stay small.
const MaxRepoAccessRows = 100

// SetCollaborator grants or revokes push on owner/repo to login (both must be
// enabled users; the owner cannot be listed as its own collaborator).
func (s *Store) SetCollaborator(ctx context.Context, owner, repo, login string, member bool) error {
	if err := ValidRepoName(repo); err != nil {
		return err
	}
	if _, err := s.enabledUserID(ctx, owner); err != nil {
		return err
	}
	uid, err := s.enabledUserID(ctx, login)
	if err != nil {
		return err
	}
	if login == owner {
		return fmt.Errorf("%w: the owner always may push", ErrInvalid)
	}
	if !member {
		_, err := s.db.ExecContext(ctx, `DELETE FROM collaborators WHERE owner = ? AND repo = ? AND user_id = ?`, owner, repo, uid)
		return err
	}
	// One statement, so the count and the insert cannot be interleaved with
	// another grant: the bound holds under concurrency.
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO collaborators(owner, repo, user_id)
		SELECT ?, ?, ? WHERE (SELECT count(*) FROM collaborators WHERE owner = ? AND repo = ?) < ?`,
		owner, repo, uid, owner, repo, MaxRepoAccessRows)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		have, err := s.count(ctx, `SELECT count(*) FROM collaborators WHERE owner = ? AND repo = ? AND user_id = ?`, owner, repo, uid)
		if err != nil {
			return err
		}
		if have == 0 {
			return fmt.Errorf("%w: at most %d collaborators", ErrInvalid, MaxRepoAccessRows)
		}
	}
	return nil
}

// SetRefProtection protects or unprotects a ref pattern of owner/repo.
func (s *Store) SetRefProtection(ctx context.Context, owner, repo, pattern string, protect bool) error {
	if err := ValidRepoName(repo); err != nil {
		return err
	}
	if err := ValidRefPattern(pattern); err != nil {
		return err
	}
	if _, err := s.enabledUserID(ctx, owner); err != nil {
		return err
	}
	if !protect {
		_, err := s.db.ExecContext(ctx, `DELETE FROM protected_refs WHERE owner = ? AND repo = ? AND pattern = ?`, owner, repo, pattern)
		return err
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO protected_refs(owner, repo, pattern)
		SELECT ?, ?, ? WHERE (SELECT count(*) FROM protected_refs WHERE owner = ? AND repo = ?) < ?`,
		owner, repo, pattern, owner, repo, MaxRepoAccessRows)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		have, err := s.count(ctx, `SELECT count(*) FROM protected_refs WHERE owner = ? AND repo = ? AND pattern = ?`, owner, repo, pattern)
		if err != nil {
			return err
		}
		if have == 0 {
			return fmt.Errorf("%w: at most %d protected patterns", ErrInvalid, MaxRepoAccessRows)
		}
	}
	return nil
}
