package oauth

import (
	"context"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/ratelimit"
	"github.com/SuzumeMCP/server/internal/store"
)

// Code lookup lockout policy (plan §PR-08 / docs/suzumemcp-spec-oauth-and-files.md §1):
// 5 failed lookups per sliding 15 minute window lock the (admin_principal_id, IP)
// bucket; every further 5 failures double the lockout from 60 seconds up to 15
// minutes; the lock releases by itself when the clock passes locked_until and a
// successful lookup clears the row.
const (
	codeLookupKind          = "code_lookup"
	codeLookupThreshold     = int64(5)
	codeLookupWindowSec     = int64(15 * 60)
	codeLookupPerCodeMax    = int64(10) // same-code failures before invalidation
	codeLookupLockedMessage = "too many failed approval code lookups; try again later"
)

// CodeLookupResult is the POST /console/v0/oauth/code/lookup response. Every
// field required by the specification is always present.
type CodeLookupResult struct {
	RequestID          string          `json:"request_id"`
	ClientID           string          `json:"client_id"`
	ClientName         string          `json:"client_name"`
	RedirectURI        string          `json:"redirect_uri"`
	RedirectHost       string          `json:"redirect_host"`
	Resource           string          `json:"resource"`
	RegistrationMethod string          `json:"registration_method"`
	Scope              string          `json:"scope"`
	Scopes             []string        `json:"scopes"`
	CreatedAt          int64           `json:"created_at"`
	ExpiresAt          int64           `json:"expires_at"`
	RemainingSec       int64           `json:"remaining_sec"`
	PhishingWarning    PhishingWarning `json:"phishing_warning"`
}

// DecideResult is returned by the Console decide endpoint after a successful
// approve or deny.
type DecideResult struct {
	RequestID                string          `json:"request_id"`
	Decision                 string          `json:"decision"`
	ClientID                 string          `json:"client_id"`
	RedirectURI              string          `json:"redirect_uri"`
	DecidedAt                int64           `json:"decided_at"`
	AcknowledgedRedirectHost bool            `json:"acknowledged_redirect_host"`
	PhishingWarning          PhishingWarning `json:"phishing_warning"`
}

func codeLookupBucket(principalID, ipHash string) string {
	return codeLookupKind + "|" + principalID + "|" + ipHash
}

// checkCodeLookupLock returns the Retry-After seconds and 429 CO_AUT501 while
// the bucket is locked. An expired lock releases automatically.
func (s *Service) checkCodeLookupLock(ctx context.Context, bucket string) (int, *errors.Error) {
	a, ok, err := s.st.GetAuthFailure(ctx, bucket, codeLookupKind)
	if err != nil {
		return 0, internalErr("lockout lookup failed")
	}
	now := s.nowUnix()
	if ok && a.HasLock && a.LockedUntil > now {
		retry := ratelimit.RetryAfterSeconds(time.Duration(a.LockedUntil-now) * time.Second)
		if retry < 1 {
			retry = 1
		}
		return retry, oauthErr("CO_AUT501", codeLookupLockedMessage)
	}
	return 0, nil
}

// recordCodeLookupFailure counts one failed lookup in the sliding 15 minute
// window and applies the graded backoff on every 5th failure. The backoff step
// persists across window resets until a successful lookup clears the row.
func (s *Service) recordCodeLookupFailure(ctx context.Context, bucket string) {
	now := s.nowUnix()
	_, err := s.st.RecordAuthFailure(ctx, bucket, codeLookupKind, now, func(prev store.AuthFailure, exists bool, now int64) store.AuthFailure {
		next := prev
		if !exists {
			next = store.AuthFailure{WindowStartedAt: now}
		}
		// Sliding window: when no lock is active and the window is older than
		// 15 minutes, the failure count starts over (the backoff step stays).
		activeLock := next.HasLock && next.LockedUntil > now
		if !activeLock && (next.WindowStartedAt == 0 || now-next.WindowStartedAt >= codeLookupWindowSec) {
			next.FailureCount = 0
			next.WindowStartedAt = now
			next.HasLock = false
			next.LockedUntil = 0
		}
		if next.HasLock && next.LockedUntil <= now {
			// The previous lock elapsed: release it and keep counting.
			next.HasLock = false
			next.LockedUntil = 0
		}
		next.FailureCount++
		if next.FailureCount%codeLookupThreshold == 0 {
			// Clamp the step before narrowing to int so the conversion can
			// never overflow (ratelimit itself caps at MaxBackoffStep).
			step64 := next.BackoffStep
			if step64 < 0 {
				step64 = 0
			}
			if step64 > 16 {
				step64 = 16
			}
			delay := ratelimit.BackoffDelay(int(step64))
			next.HasLock = true
			next.LockedUntil = now + int64(delay/time.Second)
			next.BackoffStep = step64 + 1
		}
		return next
	})
	if err != nil {
		s.logger.Error("oauth: record code lookup failure failed")
	}
}

// clearCodeLookupFailures resets the lockout row after a successful lookup.
func (s *Service) clearCodeLookupFailures(ctx context.Context, bucket string) {
	if err := s.st.ClearAuthFailure(ctx, bucket, codeLookupKind); err != nil {
		s.logger.Error("oauth: clear code lookup failure failed")
	}
}

// countRequestLookupFailure attributes one failed lookup of an existing but
// no-longer-usable code to its authorization request; the 10th failure
// invalidates the request (oauth_authorize_requests.failure_count).
func (s *Service) countRequestLookupFailure(ctx context.Context, requestID string) {
	if _, err := s.st.RecordAuthorizeFailure(ctx, requestID, s.nowUnix()); err != nil && !store.IsKind(err, store.KindNotFound) {
		s.logger.Error("oauth: record approve request failure failed")
	}
}

// LookupCode implements POST /console/v0/oauth/code/lookup: an authenticated
// Console administrator submits the 8-digit approval code and receives the
// request details and the phishing warning. Codes are only ever compared via
// HMAC-SHA-256 and never logged.
//
// retryAfter is non-zero only when CO_AUT501 (429) is returned.
func (s *Service) LookupCode(ctx context.Context, principalID, code, ipHash string) (*CodeLookupResult, int, *errors.Error) {
	bucket := codeLookupBucket(principalID, ipHash)
	if retry, lerr := s.checkCodeLookupLock(ctx, bucket); lerr != nil {
		return nil, retry, lerr
	}
	code = strings.TrimSpace(code)
	if !code8Re.MatchString(code) {
		s.recordCodeLookupFailure(ctx, bucket)
		return nil, 0, oauthErr("SV_REQ102", "code must be exactly 8 digits")
	}
	req, err := s.st.GetAuthorizeRequestByCodeHMAC(ctx, s.codeHMAC(code))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			s.recordCodeLookupFailure(ctx, bucket)
			return nil, 0, oauthErr("SV_OAU301", "approval code does not exist")
		}
		return nil, 0, internalErr("approval code lookup failed")
	}
	now := s.nowUnix()
	switch req.Status {
	case AuthRequestApproved, AuthRequestDenied, AuthRequestConsumed:
		return nil, 0, oauthErr("SV_APR401", "approval request was already decided")
	case AuthRequestExpired, AuthRequestInvalidated:
		if req.Status == AuthRequestExpired {
			s.countRequestLookupFailure(ctx, req.RequestID)
		}
		return nil, 0, oauthErr("SV_OAU302", "approval code has expired")
	}
	if now >= req.ExpiresAt {
		_ = s.st.ExpireAuthorizeRequest(ctx, req.RequestID, now)
		s.countRequestLookupFailure(ctx, req.RequestID)
		return nil, 0, oauthErr("SV_OAU302", "approval code has expired")
	}

	s.clearCodeLookupFailures(ctx, bucket)
	warning, werr := s.phishingForRequest(ctx, req)
	if werr != nil {
		return nil, 0, werr
	}
	if merr := s.st.MarkAuthorizeRequestLookedUp(ctx, req.RequestID, warning.Level, now); merr != nil {
		return nil, 0, internalErr("approval code lookup could not be recorded")
	}
	return &CodeLookupResult{
		RequestID:          req.RequestID,
		ClientID:           req.ClientID,
		ClientName:         warning.clientName,
		RedirectURI:        req.RedirectURI,
		RedirectHost:       req.RedirectHost,
		Resource:           req.Resource,
		RegistrationMethod: warning.registrationMethod,
		Scope:              req.Scope,
		Scopes:             strings.Fields(req.Scope),
		CreatedAt:          req.CreatedAt,
		ExpiresAt:          req.ExpiresAt,
		RemainingSec:       req.ExpiresAt - now,
		PhishingWarning:    warning.PhishingWarning,
	}, 0, nil
}

// phishingInfo is the phishing evaluation plus the client metadata the lookup
// response needs.
type phishingInfo struct {
	PhishingWarning
	clientName         string
	registrationMethod string
}

// phishingForRequest evaluates the phishing warning for an authorization
// request using its client registration.
func (s *Service) phishingForRequest(ctx context.Context, req store.AuthorizeRequest) (phishingInfo, *errors.Error) {
	method := "dcr"
	name := ""
	trusted := false
	c, err := s.st.GetOAuthClient(ctx, req.ClientID)
	if err != nil {
		if !store.IsKind(err, store.KindNotFound) {
			return phishingInfo{}, internalErr("oauth client lookup failed")
		}
	} else {
		method = c.RegistrationMethod
		name = c.ClientName
		trusted = c.IsTrustedConsole
	}
	w := EvaluatePhishing(PhishingInput{
		RegistrationMethod: method,
		Resource:           req.Resource,
		Scope:              req.Scope,
		RedirectHost:       req.RedirectHost,
		ClientName:         name,
		IsTrustedConsole:   trusted,
	})
	return phishingInfo{PhishingWarning: w, clientName: name, registrationMethod: method}, nil
}

// ResolveDecisionTarget returns the authorization request referenced by
// request_id or by the 8-digit code (decide accepts either). It performs no
// state change and does not touch the lookup lockout counters.
func (s *Service) ResolveDecisionTarget(ctx context.Context, requestID, code string) (store.AuthorizeRequest, *errors.Error) {
	requestID = strings.TrimSpace(requestID)
	code = strings.TrimSpace(code)
	if requestID != "" {
		req, err := s.st.GetAuthorizeRequest(ctx, requestID)
		if err != nil {
			if store.IsKind(err, store.KindNotFound) {
				return store.AuthorizeRequest{}, oauthErr("SV_OAU301", "approval request does not exist")
			}
			return store.AuthorizeRequest{}, internalErr("approval request lookup failed")
		}
		return req, nil
	}
	if code == "" {
		return store.AuthorizeRequest{}, oauthErr("SV_REQ102", "request_id or code is required")
	}
	if !code8Re.MatchString(code) {
		return store.AuthorizeRequest{}, oauthErr("SV_REQ102", "code must be exactly 8 digits")
	}
	req, err := s.st.GetAuthorizeRequestByCodeHMAC(ctx, s.codeHMAC(code))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return store.AuthorizeRequest{}, oauthErr("SV_OAU301", "approval request does not exist")
		}
		return store.AuthorizeRequest{}, internalErr("approval request lookup failed")
	}
	return req, nil
}

// DecideCode approves or denies an authorization request after the caller has
// verified the single-use reauth token bound to target_id = request_id.
//
// Preconditions checked here: an already decided request is 409 SV_APR401, an
// expired or invalidated one is 410 SV_OAU302 and a missing request is 404
// SV_OAU301 (DecideAuthorization). When the phishing warning level is danger
// and the decision is approve, acknowledge_redirect_host must be true or the
// call fails with 400 SV_REQ102 before any state changes.
func (s *Service) DecideCode(ctx context.Context, requestID string, approve, acknowledge bool, reason, decidedBy string) (*DecideResult, *errors.Error) {
	req, rerr := s.ResolveDecisionTarget(ctx, requestID, "")
	if rerr != nil {
		return nil, rerr
	}
	// State preconditions come before the acknowledgement check: an already
	// decided request is 409 SV_APR401 and an expired / invalidated one is
	// 410 SV_OAU302 regardless of acknowledge_redirect_host.
	nowPre := s.nowUnix()
	switch req.Status {
	case AuthRequestApproved, AuthRequestDenied, AuthRequestConsumed:
		return nil, oauthErr("SV_APR401", "authorization request was already decided")
	case AuthRequestExpired, AuthRequestInvalidated:
		return nil, oauthErr("SV_OAU302", "authorization request has expired")
	}
	if nowPre >= req.ExpiresAt {
		_ = s.st.ExpireAuthorizeRequest(ctx, req.RequestID, nowPre)
		return nil, oauthErr("SV_OAU302", "authorization request has expired")
	}
	if req.Status != AuthRequestIssued && req.Status != AuthRequestLookedUp {
		return nil, oauthErr("SV_OAU302", "authorization request is no longer pending")
	}
	info, perr := s.phishingForRequest(ctx, req)
	if perr != nil {
		return nil, perr
	}
	if approve && info.Level == PhishingDanger && !acknowledge {
		return nil, oauthErr("SV_REQ102", "acknowledge_redirect_host is required for a danger phishing warning")
	}
	if derr := s.DecideAuthorization(ctx, Decision{
		RequestID: req.RequestID,
		Approve:   approve,
		DecidedBy: decidedBy,
		Reason:    reason,
	}); derr != nil {
		return nil, derr
	}
	now := s.nowUnix()
	if serr := s.st.SetAuthorizeRequestAck(ctx, req.RequestID, info.Level, acknowledge); serr != nil {
		return nil, internalErr("approval decision could not be recorded")
	}
	decision := "denied"
	if approve {
		decision = "approved"
	}
	return &DecideResult{
		RequestID:                req.RequestID,
		Decision:                 decision,
		ClientID:                 req.ClientID,
		RedirectURI:              req.RedirectURI,
		DecidedAt:                now,
		AcknowledgedRedirectHost: acknowledge,
		PhishingWarning:          info.PhishingWarning,
	}, nil
}
