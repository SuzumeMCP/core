package core

import (
	"context"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
)

// PR-15 share delivery use cases (/f/{token}). The share entry resolves the
// token and counts hits through these wrappers so the audit trail of a
// refused delivery (the real SV_SHR301..304 reason) goes through the shared
// append-only audit recorder.
//
// Secrets: the plaintext share token is never written to the audit log; only
// the internal share id (when the token matched a row) and the fixed catalog
// reason code are recorded.

// ShareEnabled reports whether /f/{token} delivery is switched on.
func (a *App) ShareEnabled(ctx context.Context) bool {
	if a.files == nil {
		return false
	}
	return a.files.ShareEnabled(ctx)
}

// ValidateShare resolves a share token without counting (HEAD / 304 / 416
// flows and the preflight before counting a GET).
func (a *App) ValidateShare(ctx context.Context, token string) (files.ShareHitResult, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.ShareHitResult{}, e
	}
	return a.files.ValidateShare(ctx, token)
}

// CountShareHit atomically applies the two-layer count to a GET delivery.
func (a *App) CountShareHit(ctx context.Context, in files.ShareHitInput) (files.ShareHitResult, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return files.ShareHitResult{}, e
	}
	return a.files.CountShareHit(ctx, in)
}

// RecordShareAccessDenied records the real refusal reason (SV_SHR301..304) in
// the audit log while the external response stays the unified 404.
func (a *App) RecordShareAccessDenied(ctx context.Context, reasonCode, shareID string) {
	a.recordAudit(ctx, Actor{Type: audit.ActorSystem, ID: "share_delivery"}, audit.ActionShareAccessDenied, "share", shareID, audit.OutcomeDenied, map[string]any{
		"reason_code": reasonCode,
	})
}
