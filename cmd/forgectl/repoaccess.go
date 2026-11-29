// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	adminv1 "github.com/go-vcs/forge/api/admin/v1"
	"github.com/go-vcs/forge/internal/adminclient"
)

// repoCmd groups the per-repository access settings the push path reads:
// who may push besides the owner, and which refs are protected.
func repoCmd(o *options) *cobra.Command {
	c := &cobra.Command{Use: "repo", Short: "who may push to a repository, and which refs are protected"}
	c.AddCommand(&cobra.Command{
		Use: "access <owner>/<name>", Short: "show the collaborators and the protected refs", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			owner, repo, err := splitRepo(args[0])
			if err != nil {
				return err
			}
			return o.session(cmd, func(ctx context.Context, cl *adminclient.Client, tok []byte) error {
				r, err := cl.Admin.GetRepoAccess(ctx, &adminv1.GetRepoAccessRequest{SessionToken: tok, Owner: owner, Repository: repo})
				if err != nil {
					return err
				}
				for _, l := range r.GetAccess().GetCollaborators() {
					fmt.Fprintf(cmd.OutOrStdout(), "collaborator %s\n", l)
				}
				for _, p := range r.GetAccess().GetProtectedRefs() {
					fmt.Fprintf(cmd.OutOrStdout(), "protected %s\n", p)
				}
				return nil
			})
		},
	})
	for _, v := range []struct {
		use, short string
		member     bool
	}{
		{"add-collaborator <owner>/<name> <login>", "let a user push to the repository", true},
		{"remove-collaborator <owner>/<name> <login>", "stop a user from pushing to the repository", false},
	} {
		c.AddCommand(&cobra.Command{
			Use: v.use, Short: v.short, Args: cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				owner, repo, err := splitRepo(args[0])
				if err != nil {
					return err
				}
				return o.signed(cmd, func(ctx context.Context, cl *adminclient.Client) error {
					if err := cl.SetCollaborator(ctx, owner, repo, args[1], v.member); err != nil {
						return err
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s: collaborator %s member=%t\n", args[0], args[1], v.member)
					return nil
				})
			},
		})
	}
	for _, v := range []struct {
		use, short string
		protect    bool
	}{
		{"protect <owner>/<name> <ref-or-prefix/*>", "forbid deleting and rewriting a ref (fast-forward only)", true},
		{"unprotect <owner>/<name> <ref-or-prefix/*>", "lift the protection of a ref pattern", false},
	} {
		c.AddCommand(&cobra.Command{
			Use: v.use, Short: v.short, Args: cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				owner, repo, err := splitRepo(args[0])
				if err != nil {
					return err
				}
				return o.signed(cmd, func(ctx context.Context, cl *adminclient.Client) error {
					if err := cl.SetRefProtection(ctx, owner, repo, args[1], v.protect); err != nil {
						return err
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s: %s protected=%t\n", args[0], args[1], v.protect)
					return nil
				})
			},
		})
	}
	return c
}

func splitRepo(s string) (owner, repo string, err error) {
	owner, repo, ok := strings.Cut(s, "/")
	if !ok || owner == "" || repo == "" {
		return "", "", fmt.Errorf("%q: want <owner>/<name>", s)
	}
	return owner, repo, nil
}
