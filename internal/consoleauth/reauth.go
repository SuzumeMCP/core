package consoleauth

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/SuzumeMCP/server/internal/crypto"
	svcerrors "github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

type sessionCtxKey struct{}

// WithSession attaches an authenticated session to ctx (used by the entry
// authentication middleware before RequireReauth runs).
func WithSession(ctx context.Context, sess *SessionInfo) context.Context {
	return context.WithValue(ctx, sessionCtxKey{}, sess)
}

// SessionFromContext returns the session attached by the entry middleware.
func SessionFromContext(ctx context.Context) (*SessionInfo, bool) {
	sess, ok := ctx.Value(sessionCtxKey{}).(*SessionInfo)
	return sess, ok && sess != nil
}

type auditMetaCtxKey struct{}

// AuditMeta carries optional request metadata (request id and pseudonymised
// client IP hash) attached by the Console entry so service-level audit rows
// carry the same request_id / ip_hash as the request-scoped audit rows.
type AuditMeta struct {
	RequestID string
	IPHash    string
}

// WithAuditMeta attaches request metadata to ctx for service-level audits.
func WithAuditMeta(ctx context.Context, requestID, ipHash string) context.Context {
	return context.WithValue(ctx, auditMetaCtxKey{}, AuditMeta{RequestID: requestID, IPHash: ipHash})
}

func auditMetaFromContext(ctx context.Context) AuditMeta {
	m, _ := ctx.Value(auditMetaCtxKey{}).(AuditMeta)
	return m
}

// MFAProof is the fresh MFA verification supplied to POST /auth/reauth.
type MFAProof struct {
	Method      string          `json:"method"`
	Code        string          `json:"code,omitempty"`
	ChallengeID string          `json:"challenge_id,omitempty"`
	Credential  json.RawMessage `json:"credential,omitempty"`
}

// ReauthRequest is the POST /console/v0/auth/reauth body.
type ReauthRequest struct {
	ActionScope string    `json:"action_scope"`
	TargetID    string    `json:"target_id,omitempty"`
	ChallengeID string    `json:"challenge_id,omitempty"`
	MFAProof    *MFAProof `json:"mfa_proof"`
}

// ReauthResult is the POST /console/v0/auth/reauth response.
type ReauthResult struct {
	ReauthToken string `json:"reauth_token"`
	ActionScope string `json:"action_scope"`
	TargetID    string `json:"target_id,omitempty"`
	Mode        string `json:"mode"`
	ExpiresAt   int64  `json:"expires_at"`
	TTLSec      int64  `json:"ttl_sec"`
}

// IssueReauth verifies a fresh MFA proof (TOTP or WebAuthn — never a device-key
// proof) for the session principal and issues a short-lived reauth token
// (CSPRNG 256 bit, stored as a SHA-256 hash). Single-use scopes require
// target_id and are bound to it; reusable scopes allow repeated use of the same
// scope inside the 300 second TTL. A Cookie session binds the token to its
// session_id; a per-request device-key authentication binds it to
// (principal_id, key_id). The response must be sent with Cache-Control:
// no-store.
func (s *Service) IssueReauth(ctx context.Context, sess *SessionInfo, req ReauthRequest, r *http.Request) (*ReauthResult, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	mode, ok := ReauthScopeMode(req.ActionScope)
	if !ok {
		return nil, fault("SV_REQ102", "unknown action_scope")
	}
	if mode == ReauthModeSingleUse && req.TargetID == "" {
		return nil, fault("SV_REQ102", "target_id is required for single-use reauth scopes")
	}
	if len(req.TargetID) > 256 || len(req.ActionScope) > 64 {
		return nil, fault("SV_REQ102", "target_id or action_scope is too long")
	}
	if req.MFAProof == nil {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	p, perr := s.st.GetPrincipal(ctx, sess.PrincipalID)
	if perr != nil || !p.IsConsoleAdmin || p.Status != "active" || p.Kind != "owner" {
		return nil, fault("CO_AUT205", "console principal is not active")
	}
	bucket := lockoutBucket(authKindReauth, p.ID, s.ipHash(r))
	if f := s.checkLockout(ctx, authKindReauth, bucket); f != nil {
		return nil, f
	}

	switch req.MFAProof.Method {
	case "totp":
		if !s.verifyTOTPForPrincipal(ctx, p.ID, req.MFAProof.Code) {
			s.recordFailure(ctx, authKindReauth, bucket)
			return nil, fault("CO_AUT204", "MFA verification failed")
		}
	case "webauthn":
		challengeID := req.MFAProof.ChallengeID
		if challengeID == "" {
			challengeID = req.ChallengeID
		}
		if !s.verifyWebAuthnForReauth(ctx, p, challengeID, req.MFAProof.Credential, r) {
			s.recordFailure(ctx, authKindReauth, bucket)
			return nil, fault("CO_AUT204", "MFA verification failed")
		}
	default:
		return nil, fault("SV_REQ102", "mfa_proof.method must be totp or webauthn")
	}
	s.clearFailures(ctx, authKindReauth, bucket)

	raw, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, internalFault("reauth token generation failed")
	}
	id, err := s.ids.New(platform.PrefixReauthToken)
	if err != nil {
		return nil, internalFault("reauth token id generation failed")
	}
	now := s.nowUnix()
	expires := now + s.reauthTTLSec
	row := store.ReauthToken{
		ID: id, TokenHash: sha256Hex(raw), AdminPrincipalID: sess.PrincipalID,
		ActionScope: req.ActionScope, Mode: mode,
		TargetID: req.TargetID, CreatedAt: now, ExpiresAt: expires,
	}
	switch {
	case sess.ID != "":
		// Cookie session: bound to session_id (key_id NULL).
		row.SessionID = sess.ID
	case sess.KeyID != "":
		// Per-request device-key authentication: bound to (principal_id, key_id)
		// (session_id NULL).
		row.KeyID = sess.KeyID
	default:
		return nil, fault("CO_AUT205", "console session required")
	}
	if cerr := s.st.CreateReauthToken(ctx, row); cerr != nil {
		return nil, internalFault("reauth token persistence failed")
	}
	return &ReauthResult{
		ReauthToken: raw, ActionScope: req.ActionScope, TargetID: req.TargetID,
		Mode: mode, ExpiresAt: expires, TTLSec: s.reauthTTLSec,
	}, nil
}

// verifyTOTPForPrincipal checks code against the active TOTP credentials of
// principalID and records the matched step (replay rejection).
func (s *Service) verifyTOTPForPrincipal(ctx context.Context, principalID, code string) bool {
	creds, err := s.st.ListTotpCredentials(ctx, principalID)
	if err != nil {
		return false
	}
	now := s.clock.Now()
	for _, c := range creds {
		if c.Status != "active" {
			continue
		}
		secret, oerr := crypto.Open(s.kek, totpAAD(c.ID), c.SecretEnc)
		if oerr != nil {
			continue
		}
		step, matched := matchTOTPStep(secret, code, now.Unix())
		clear(secret)
		if !matched {
			continue
		}
		if c.UsedTotpStep != nil && step <= *c.UsedTotpStep {
			continue
		}
		used, merr := s.st.MarkTotpStepUsed(ctx, c.ID, step, now.Unix())
		if merr == nil && used {
			return true
		}
	}
	return false
}

// verifyWebAuthnForReauth validates a fresh WebAuthn assertion bound to a
// single-use webauthn_login challenge of the principal.
func (s *Service) verifyWebAuthnForReauth(ctx context.Context, p store.Principal, challengeID string, credentialJSON []byte, r *http.Request) bool {
	if challengeID == "" || len(credentialJSON) == 0 {
		return false
	}
	now := s.nowUnix()
	ch, cerr := s.st.ConsumeConsoleChallenge(ctx, challengeID, now)
	if cerr != nil || ch.Purpose != PurposeWebAuthnLogin || ch.AdminPrincipalID != p.ID {
		return false
	}
	var payload webauthnChallengePayload
	if err := json.Unmarshal([]byte(ch.PayloadJSON), &payload); err != nil || payload.PrincipalID != p.ID {
		return false
	}
	creds, lerr := s.activeWebAuthnCredentials(ctx, p.ID)
	if lerr != nil {
		return false
	}
	user := &waUser{id: []byte(p.ID), name: p.Name, displayName: p.DisplayName, creds: creds}
	w, werr := s.newWebAuthn(r)
	if werr != nil {
		return false
	}
	parsed, perr := protocol.ParseCredentialRequestResponseBytes(credentialJSON)
	if perr != nil {
		return false
	}
	cred, verr := w.ValidateLogin(user, payload.SessionData, parsed)
	if verr != nil || cred == nil {
		return false
	}
	stored, serr := s.st.GetWebAuthnCredentialByCredentialID(ctx, parsed.RawID)
	if serr != nil || stored.AdminPrincipalID != p.ID || stored.Status != "active" {
		return false
	}
	if uerr := s.st.UpdateWebAuthnCredentialUse(ctx, stored.ID, int64(cred.Authenticator.SignCount), cred.Flags.BackupState, now); uerr != nil {
		return false
	}
	return true
}

// CheckReauth validates the X-Suzume-Reauth token for (scope, targetID).
// Single-use scopes atomically consume the token and require an exact
// target_id match; reusable scopes allow repeated use of the same scope inside
// the TTL and refuse a different scope. The token must belong to the same
// principal and to the same authentication binding that issued it: a Cookie
// session token is bound to session_id (a device-key request or another
// session cannot use it), and a device-key token is bound to
// (principal_id, key_id) (a Cookie session or another device key cannot use
// it). Every failure is 403 CO_AUT202.
func (s *Service) CheckReauth(ctx context.Context, sess *SessionInfo, token, scope, targetID string) *Fault {
	deny := fault("CO_AUT202", "reauthentication required for this action")
	if sess == nil || token == "" {
		return deny
	}
	if _, ok := ReauthScopeMode(scope); !ok {
		return deny
	}
	rt, err := s.st.GetReauthTokenByHash(ctx, sha256Hex(token))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return deny
		}
		return internalFault("reauth token lookup failed")
	}
	if rt.AdminPrincipalID != sess.PrincipalID {
		return deny
	}
	switch {
	case rt.SessionID != "":
		// Cookie-session token: only the very session that issued it.
		if rt.KeyID != "" || sess.ID == "" || rt.SessionID != sess.ID {
			return deny
		}
	case rt.KeyID != "":
		// Device-key token: only the same principal's same device key.
		if sess.ID != "" || sess.KeyID == "" || rt.KeyID != sess.KeyID {
			return deny
		}
	default:
		return deny
	}
	if rt.ActionScope != scope {
		return deny
	}
	now := s.nowUnix()
	if now >= rt.ExpiresAt {
		return deny
	}
	switch rt.Mode {
	case ReauthModeSingleUse:
		if rt.ConsumedAt != nil || targetID == "" || rt.TargetID != targetID {
			return deny
		}
		ok, cerr := s.st.ConsumeReauthTokenSingleUse(ctx, rt.ID, targetID, now)
		if cerr != nil || !ok {
			return deny
		}
		return nil
	case ReauthModeScopeReusable:
		// Same action_scope may be reused any number of times within the TTL.
		return nil
	default:
		return deny
	}
}

// RequireReauth returns an HTTP middleware that requires a valid
// X-Suzume-Reauth token for (scope, targetID) on top of the session attached
// to the request context by the entry authentication middleware. Failures are
// 403 CO_AUT202 (401 CO_AUT205 when no session was attached).
func (s *Service) RequireReauth(scope, targetID string) func(http.Handler) http.Handler {
	return s.RequireReauthFunc(scope, func(*http.Request) string { return targetID })
}

// RequireReauthFunc is RequireReauth with a per-request target id (for routes
// whose target_id comes from the path or body such as request_id/client_id).
func (s *Service) RequireReauthFunc(scope string, targetID func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sess, ok := SessionFromContext(r.Context())
			if !ok || sess == nil {
				svcerrors.WriteHTTP(w, fault("CO_AUT205", "console session required").Err)
				return
			}
			tid := ""
			if targetID != nil {
				tid = targetID(r)
			}
			if f := s.CheckReauth(r.Context(), sess, r.Header.Get(ReauthHeaderName), scope, tid); f != nil {
				svcerrors.WriteHTTP(w, f.Err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
