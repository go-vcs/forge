// Copyright (c) the go-vcs authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package adminsrv

import (
	"context"

	adminv1 "github.com/go-vcs/forge/api/admin/v1"
)

// GetRepoAccess implements AdminService.
func (a *Admin) GetRepoAccess(ctx context.Context, r *adminv1.GetRepoAccessRequest) (*adminv1.GetRepoAccessResponse, error) {
	if err := a.readOnly(ctx, r.GetSessionToken()); err != nil {
		return nil, err
	}
	acc, err := a.Store.GetRepoAccess(ctx, r.GetOwner(), r.GetRepository())
	if err != nil {
		return nil, mapErr(err)
	}
	return &adminv1.GetRepoAccessResponse{Access: &adminv1.RepoAccess{
		Owner: acc.Owner, Repository: acc.Repo, Collaborators: acc.Collaborators, ProtectedRefs: acc.ProtectedRefs,
	}}, nil
}

// SetCollaborator implements AdminService.
func (a *Admin) SetCollaborator(ctx context.Context, r *adminv1.SetCollaboratorRequest) (_ *adminv1.SetCollaboratorResponse, err error) {
	raw, x, err := a.authorize(ctx, r.GetEnvelope())
	if err != nil {
		return nil, err
	}
	defer func() { a.finish(ctx, x, err) }()
	var p adminv1.SetCollaboratorParams
	if err := parse(raw, &p); err != nil {
		return nil, err
	}
	if err := a.Store.SetCollaborator(ctx, p.Owner, p.Repository, p.Login, p.Member); err != nil {
		return nil, mapErr(err)
	}
	return &adminv1.SetCollaboratorResponse{}, nil
}

// SetRefProtection implements AdminService.
func (a *Admin) SetRefProtection(ctx context.Context, r *adminv1.SetRefProtectionRequest) (_ *adminv1.SetRefProtectionResponse, err error) {
	raw, x, err := a.authorize(ctx, r.GetEnvelope())
	if err != nil {
		return nil, err
	}
	defer func() { a.finish(ctx, x, err) }()
	var p adminv1.SetRefProtectionParams
	if err := parse(raw, &p); err != nil {
		return nil, err
	}
	if err := a.Store.SetRefProtection(ctx, p.Owner, p.Repository, p.Pattern, p.Protected); err != nil {
		return nil, mapErr(err)
	}
	return &adminv1.SetRefProtectionResponse{}, nil
}
