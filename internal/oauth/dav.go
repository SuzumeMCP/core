package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/ratelimit"
	"github.com/SuzumeMCP/server/internal/store"
)

// Read-only WebDAV (/dav/) Basic authentication (PR-15).
//
// The only accepted credential is a scope-limited DAV app password: a
// static_bearer principal token with audience "dav" and scope "dav.read",
// issued through the Console app-password API. OAuth access tokens, static
// bearer tokens for other audiences and Console session cookies are never
// accepted here.
const (
	// AudienceDAV is the tokens.audience value of a DAV app password
	// (migration 0010_dav_app_passwords.sql).
	AudienceDAV = "dav"
	// ScopeDAVRead is the only scope granted to a DAV app password.
	ScopeDAVRead = "dav.read"

	// davBasicAuthKind is the auth_failures.kind of DAV Basic failures.
	davBasicAuthKind = "dav_basic"

	// davLockoutThreshold failures lock the bucket for BackoffDelay(0) = 60 s;
	// every further threshold doubles the delay up to 15 minutes.
	davLockoutThreshold = int64(5)
	davLockoutWindowSec = int64(24 * 60 * 60)

	// davFailRateWindowSec / davFailRateLimit cap failed Basic attempts per
	// client IP via rate_counters (20 failures per 60 s window).
	davFailRateWindowSec = int64(60)
	davFailRateLimit     = int64(20)
)

func davHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// davBuckets returns the two lockout buckets of one attempt: the (IP) axis and
// the (username, IP) axis. Both are stored in auth_failures kind dav_basic.
func davBuckets(username, clientIP string) (ipBucket, userBucket, ipHash string) {
	ipHash = davHash("ip:" + strings.TrimSpace(clientIP))
	userHash := davHash("user:" + strings.TrimSpace(username))
	return "dav_basic|ip|" + ipHash, "dav_basic|user|" + userHash + "|" + ipHash, ipHash
}

// checkDAVLock returns the remaining lock seconds when bucket is locked.
func (s *Service) checkDAVLock(ctx context.Context, bucket string) (int, *errors.Error) {
	a, ok, err := s.st.GetAuthFailure(ctx, bucket, davBasicAuthKind)
	if err != nil {
		return 0, internalErr("dav lockout lookup failed")
	}
	now := s.nowUnix()
	if ok && a.HasLock && a.LockedUntil > now {
		ra := int(a.LockedUntil - now)
		if ra < 1 {
			ra = 1
		}
		return ra, oauthErr("SV_SYS501", "too many failed WebDAV authentication attempts")
	}
	return 0, nil
}

// recordDAVFailure counts one failed attempt on both axes with the same
// graded backoff as the Console lockout (5 failures -> 60 s, doubling to 15 m).
func (s *Service) recordDAVFailure(ctx context.Context, buckets ...string) {
	now := s.nowUnix()
	for _, bucket := range buckets {
		_, err := s.st.RecordAuthFailure(ctx, bucket, davBasicAuthKind, now, func(prev store.AuthFailure, exists bool, now int64) store.AuthFailure {
			next := prev
			if !exists {
				next = store.AuthFailure{WindowStartedAt: now}
			}
			if next.WindowStartedAt == 0 || (now-next.WindowStartedAt > davLockoutWindowSec && !(next.HasLock && next.LockedUntil > now)) {
				next.FailureCount = 0
				next.WindowStartedAt = now
				next.BackoffStep = 0
				next.HasLock = false
				next.LockedUntil = 0
			}
			next.FailureCount++
			if next.FailureCount%davLockoutThreshold == 0 {
				step := int(next.FailureCount/davLockoutThreshold - 1)
				if step < 0 {
					step = 0
				}
				delay := ratelimit.BackoffDelay(step)
				next.HasLock = true
				next.LockedUntil = now + int64(delay.Seconds())
				next.BackoffStep = int64(step)
			}
			return next
		})
		if err != nil {
			// A failed counter write must not turn into a different auth answer;
			// the attempt was already refused.
			continue
		}
	}
}

// AuthenticateDAVBasic verifies one Basic-auth attempt against a DAV app
// password with the (IP) and (username, IP) failure limits.
//
// Return values:
//   - identity: the verified principal/token (nil on failure);
//   - retryAfter: seconds for the Retry-After header on 429 SV_SYS501;
//   - err: 401 SV_OAU201 for invalid credentials, 403 SV_AUT203 for a disabled
//     principal, 429 SV_SYS501 when a rate limit/lock is active, or 500.
func (s *Service) AuthenticateDAVBasic(ctx context.Context, username, credential, clientIP string) (*AccessContext, int, *errors.Error) {
	username = strings.TrimSpace(username)
	ipBucket, userBucket, ipHash := davBuckets(username, clientIP)
	if ra, e := s.checkDAVLock(ctx, ipBucket); e != nil {
		return nil, ra, e
	}
	if ra, e := s.checkDAVLock(ctx, userBucket); e != nil {
		return nil, ra, e
	}
	ac, verr := s.verifyDAVAppPassword(ctx, username, credential)
	if verr != nil {
		s.recordDAVFailure(ctx, ipBucket, userBucket)
		// Fixed-window failure counter per IP (rate_counters).
		now := s.nowUnix()
		window := (now / davFailRateWindowSec) * davFailRateWindowSec
		if count, cerr := s.st.RateCounterIncrement(ctx, "dav.basic.fail:"+ipHash, window); cerr == nil && count > davFailRateLimit {
			return nil, int(davFailRateWindowSec), oauthErr("SV_SYS501", "too many failed WebDAV authentication attempts")
		}
		return nil, 0, verr
	}
	// Successful authentication clears both failure buckets of this attempt.
	for _, b := range []string{ipBucket, userBucket} {
		_ = s.st.ClearAuthFailure(ctx, b, davBasicAuthKind)
	}
	return ac, 0, nil
}

// verifyDAVAppPassword performs the constant-time credential check of a DAV
// app password. Every mismatch (unknown password, wrong token type/audience,
// missing dav.read scope, revoked/expired, username mismatch) answers the same
// 401 SV_OAU201 so no detail about which check failed is revealed.
func (s *Service) verifyDAVAppPassword(ctx context.Context, username, credential string) (*AccessContext, *errors.Error) {
	invalid := func() (*AccessContext, *errors.Error) {
		return nil, oauthErr("SV_OAU201", "invalid WebDAV credentials")
	}
	if username == "" || credential == "" {
		return invalid()
	}
	// The credential is a 256-bit random opaque token (not a user-chosen
	// password): SHA-256 is the lookup hash shared with every other token in
	// tokens.token_hash and is compared in constant time below.
	sum := sha256.Sum256([]byte(credential)) // lgtm[go/weak-sensitive-data-hashing]
	hashHex := hex.EncodeToString(sum[:])
	now := s.nowUnix()
	tok, err := s.st.GetTokenByHash(ctx, hashHex)
	if err != nil {
		// Equalise timing with the found-token path (constant-time compare
		// against a fixed digest); nothing about the lookup is revealed.
		_ = subtle.ConstantTimeCompare([]byte(hashHex), []byte(strings.Repeat("0", 64)))
		return invalid()
	}
	if subtle.ConstantTimeCompare([]byte(tok.TokenHash), []byte(hashHex)) != 1 {
		return invalid()
	}
	if tok.TokenType != store.TokenTypeStaticBearer || tok.Audience != AudienceDAV {
		return invalid()
	}
	if !scopeHasToken(tok.Scope, ScopeDAVRead) {
		return invalid()
	}
	if tok.RevokedAt != 0 || tok.ExpiresAt <= now {
		return invalid()
	}
	p, perr := s.st.GetPrincipal(ctx, tok.PrincipalID)
	if perr != nil {
		return invalid()
	}
	if !constantTimeEqual(p.Name, username) && !constantTimeEqual(p.ID, username) {
		return invalid()
	}
	if p.Status != "active" {
		return nil, oauthErr("SV_AUT203", "principal is disabled")
	}
	return &AccessContext{
		TokenID: tok.ID, PrincipalID: tok.PrincipalID, Audience: tok.Audience,
		Scope: tok.Scope, ExpiresAt: tok.ExpiresAt, Static: true,
	}, nil
}

// scopeHasToken reports whether the space-separated scope contains want.
func scopeHasToken(scope, want string) bool {
	for _, tok := range strings.Fields(scope) {
		if tok == want {
			return true
		}
	}
	return false
}
