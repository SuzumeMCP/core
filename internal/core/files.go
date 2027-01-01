package core

import (
	"context"
	"io"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/oauth"
)

// PR-13 file use cases. The API and Console entries reach the files domain
// only through these wrappers, keeping the entry packages free of direct
// domain imports.

func (a *App) requireFiles() *errors.Error {
	if a.files == nil {
		return notWired("files service")
	}
	return nil
}

// APIIdentity is the verified identity of an API Profile bearer credential.
type APIIdentity struct {
	PrincipalID string
	TokenID     string
	Audience    string
	Scope       string
	Static      bool
}

// AuthenticateAPI verifies an API Profile credential: an OAuth access token
// with aud=api or a principal token (static_bearer) with aud=api. Disabled
// principals are refused with SV_AUT203.
func (a *App) AuthenticateAPI(ctx context.Context, bearer, dpopProof, method, requestURL string) (APIIdentity, *errors.Error) {
	if a.oauth == nil {
		return APIIdentity{}, notWired("oauth service")
	}
	if strings.TrimSpace(bearer) == "" {
		return APIIdentity{}, errors.New("SV_OAU201").WithDetail("access token is missing")
	}
	ac, e := a.oauth.VerifyAPIToken(ctx, bearer, oauth.DPoPInput{Proof: dpopProof, Method: method, URL: requestURL})
	if e != nil {
		return APIIdentity{}, e
	}
	if a.st != nil && ac.PrincipalID != "" {
		p, err := a.st.GetPrincipal(ctx, ac.PrincipalID)
		if err != nil {
			return APIIdentity{}, errors.New("SV_OAU202").WithDetail("token principal does not exist")
		}
		if p.Status == "disabled" {
			return APIIdentity{}, errors.New("SV_AUT203").WithDetail("principal is disabled")
		}
	}
	return APIIdentity{
		PrincipalID: ac.PrincipalID, TokenID: ac.TokenID, Audience: ac.Audience,
		Scope: ac.Scope, Static: ac.Static,
	}, nil
}

// UploadCreateParams is the entry-neutral multipart upload declaration body.
type UploadCreateParams struct {
	DeclaredSize int64  `json:"declared_size"`
	SHA256       string `json:"sha256,omitempty"`
}

// CreateUpload opens a multipart upload session for the API principal.
func (a *App) CreateUpload(ctx context.Context, principalID string, in UploadCreateParams) (files.UploadView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.UploadView{}, e
	}
	return a.files.CreateUpload(ctx, files.UploadCreateInput{
		PrincipalID: principalID, DeclaredSize: in.DeclaredSize, SHA256: in.SHA256,
	})
}

func (a *App) ownedUpload(ctx context.Context, principalID, uploadID string) *errors.Error {
	u, e := a.files.GetUpload(ctx, uploadID)
	if e != nil {
		return e
	}
	if principalID != "" && u.PrincipalID != principalID {
		// Do not reveal the existence of another principal's upload.
		return errors.New("AP_UPL301").WithDetail("upload session does not exist")
	}
	return nil
}

// UploadPartParams is the entry-neutral part upload input.
type UploadPartParams struct {
	UploadID      string
	PartNo        int
	Offset        *int64
	ContentLength int64
	Body          io.Reader
}

// PutUploadPart stores one part of a multipart upload owned by principalID.
func (a *App) PutUploadPart(ctx context.Context, principalID string, in UploadPartParams) (files.UploadView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.UploadView{}, e
	}
	if e := a.ownedUpload(ctx, principalID, in.UploadID); e != nil {
		return files.UploadView{}, e
	}
	return a.files.PutUploadPart(ctx, files.UploadPartInput{
		UploadID: in.UploadID, PartNo: in.PartNo, Offset: in.Offset,
		ContentLength: in.ContentLength, Body: in.Body,
	})
}

// CompleteUpload assembles a multipart upload owned by principalID into the
// CAS.
func (a *App) CompleteUpload(ctx context.Context, principalID, uploadID string) (files.UploadCompleteResult, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.UploadCompleteResult{}, e
	}
	if e := a.ownedUpload(ctx, principalID, uploadID); e != nil {
		return files.UploadCompleteResult{}, e
	}
	return a.files.CompleteUpload(ctx, uploadID)
}

// AbortUploadOwned aborts a multipart upload owned by principalID.
func (a *App) AbortUploadOwned(ctx context.Context, principalID, uploadID string) (files.UploadView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.UploadView{}, e
	}
	if e := a.ownedUpload(ctx, principalID, uploadID); e != nil {
		return files.UploadView{}, e
	}
	return a.files.AbortUpload(ctx, uploadID)
}

// ---------------------------------------------------------------- Console

// FileStats returns the storage/quota summary (GET /console/v0/files/stats).
func (a *App) FileStats(ctx context.Context) (files.Stats, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.Stats{}, e
	}
	return a.files.Stats(ctx)
}

// ListFiles lists latest active files (GET /console/v0/files).
func (a *App) ListFiles(ctx context.Context, folder string, includeDeleted bool, limit int) ([]files.File, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	return a.files.ListFiles(ctx, files.ListFilter{Folder: folder, IncludeDeleted: includeDeleted, Limit: limit})
}

// GetFile returns one file generation (GET /console/v0/files/{id}).
func (a *App) GetFile(ctx context.Context, id string) (files.File, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.File{}, e
	}
	return a.files.GetFile(ctx, id)
}

// FileVersions lists the generations of a file (GET .../versions).
func (a *App) FileVersions(ctx context.Context, id string) ([]files.VersionView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	return a.files.Versions(ctx, id)
}

// RestoreFile restores an older generation as a new latest version
// (POST .../restore).
func (a *App) RestoreFile(ctx context.Context, actor Actor, id string) (files.File, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.File{}, e
	}
	f, e := a.files.Restore(ctx, id, actor.PrincipalID)
	if e != nil {
		return files.File{}, e
	}
	a.recordAudit(ctx, actor, audit.ActionFileRestored, "file", id, audit.OutcomeSuccess, map[string]any{
		"logical_id": f.LogicalID, "version": f.Version, "path": f.Path,
	})
	return f, nil
}

// DeleteFile logically deletes a file (DELETE /console/v0/files/{id}, reauth
// files.force_delete enforced by the Console entry).
func (a *App) DeleteFile(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireFiles(); e != nil {
		return e
	}
	if e := a.files.DeleteFile(ctx, id); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionFileDeleted, "file", id, audit.OutcomeSuccess, map[string]any{})
	return nil
}

// ListShares lists share links with tokens masked (GET /console/v0/shares).
func (a *App) ListShares(ctx context.Context) ([]files.ShareView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	return a.files.ListShares(ctx)
}

// RevokeShare revokes a share link (DELETE /console/v0/shares/{id}).
func (a *App) RevokeShare(ctx context.Context, actor Actor, id string) (files.ShareView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.ShareView{}, e
	}
	v, e := a.files.RevokeShare(ctx, id)
	if e != nil {
		return files.ShareView{}, e
	}
	a.recordAudit(ctx, actor, audit.ActionShareRevoked, "share", id, audit.OutcomeSuccess, map[string]any{})
	return v, nil
}

// ListUploads lists upload sessions (GET /console/v0/uploads).
func (a *App) ListUploads(ctx context.Context, status string) ([]files.UploadView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	return a.files.ListUploads(ctx, status)
}

// AbortUpload cancels an upload session from the Console
// (DELETE /console/v0/uploads/{id}).
func (a *App) AbortUpload(ctx context.Context, actor Actor, id string) (files.UploadView, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.UploadView{}, e
	}
	v, e := a.files.AbortUpload(ctx, id)
	if e != nil {
		return files.UploadView{}, e
	}
	a.recordAudit(ctx, actor, audit.ActionUploadAborted, "upload", id, audit.OutcomeSuccess, map[string]any{})
	return v, nil
}
