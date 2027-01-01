package core

import (
	"context"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/errors"
)

// PR-15 read-only WebDAV (/dav/) use cases: Basic app-password
// authentication with the two-axis failure limits, and the audit record of
// 403 SV_DAV201 refusals.

// DAVIdentity is the verified identity of a /dav/ Basic app-password request.
type DAVIdentity struct {
	PrincipalID   string
	PrincipalName string
	TokenID       string
	Scope         string
}

// DAVAuthOutcome is the result of AuthenticateDAV. RetryAfter carries the
// seconds for the Retry-After header when Err is 429 SV_SYS501.
type DAVAuthOutcome struct {
	Identity   DAVIdentity
	Err        *errors.Error
	RetryAfter int
}

// AuthenticateDAV verifies a Basic app-password attempt (username, password)
// from clientIP. Only scope-limited DAV app passwords (audience dav, scope
// dav.read) are accepted; OAuth Bearer tokens and Console sessions never are.
func (a *App) AuthenticateDAV(ctx context.Context, username, credential, clientIP string) DAVAuthOutcome {
	if a.oauth == nil {
		return DAVAuthOutcome{Err: notWired("oauth service")}
	}
	ac, ra, e := a.oauth.AuthenticateDAVBasic(ctx, username, credential, clientIP)
	if e != nil {
		return DAVAuthOutcome{Err: e, RetryAfter: ra}
	}
	name := ""
	if a.st != nil && ac.PrincipalID != "" {
		if p, err := a.st.GetPrincipal(ctx, ac.PrincipalID); err == nil {
			name = p.Name
		}
	}
	return DAVAuthOutcome{Identity: DAVIdentity{
		PrincipalID: ac.PrincipalID, PrincipalName: name, TokenID: ac.TokenID, Scope: ac.Scope,
	}}
}

// RecordDAVAccessDenied records a 403 SV_DAV201 refusal. The detail carries
// only the fixed reason code: the real path, the deny_paths rule and any
// internal node_id are deliberately absent from both the response and the
// audit detail.
func (a *App) RecordDAVAccessDenied(ctx context.Context, principalID string) {
	a.recordAudit(ctx, Actor{Type: audit.ActorSystem, ID: "dav"}, audit.ActionDAVAccessDenied, "dav_path", "", audit.OutcomeDenied, map[string]any{
		"reason_code": "SV_DAV201",
		"principal":   principalID,
	})
}
