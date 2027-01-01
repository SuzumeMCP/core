package store

import "context"

// Read-only verification queries on the read pool. They exist so cross-package
// tests can assert on persisted state without embedding SQL (PR-E2).
const (
	sqlVerifyOAuthClientCount       = `SELECT COUNT(*) FROM oauth_clients WHERE client_id = ?`
	sqlVerifyAuthorizeRequestCount  = `SELECT COUNT(*) FROM oauth_authorize_requests WHERE request_id = ?`
	sqlVerifyAuthorizeRequestStatus = `SELECT COUNT(*) FROM oauth_authorize_requests WHERE request_id = ? AND status = ?`
	sqlVerifyAuthCodeCount          = `SELECT COUNT(*) FROM oauth_auth_codes WHERE code_hash = ?`
	sqlVerifyTokenCount             = `SELECT COUNT(*) FROM tokens WHERE id = ?`
	sqlVerifyTokenFamilyCount       = `SELECT COUNT(*) FROM token_families WHERE family_id = ?`
	sqlVerifyNonceCount             = `SELECT COUNT(*) FROM nonces WHERE nonce_hash = ?`
	sqlVerifyDPoPNonceCount         = `SELECT COUNT(*) FROM dpop_nonces WHERE nonce_hash = ?`
	sqlVerifyConsoleSessionCount    = `SELECT COUNT(*) FROM console_sessions WHERE id = ?`
	sqlVerifyReauthTokenCount       = `SELECT COUNT(*) FROM reauth_tokens WHERE id = ?`
	sqlVerifyConsoleChallengeCount  = `SELECT COUNT(*) FROM console_challenges WHERE id = ?`
	sqlVerifyAuthFailureBucketCount = `SELECT COUNT(*) FROM auth_failures WHERE bucket = ?`
	sqlVerifyRateCounterWindowCount = `SELECT COUNT(*) FROM rate_counters WHERE window_start = ?`
	sqlVerifyPairingCount           = `SELECT COUNT(*) FROM node_pairings WHERE pairing_id = ?`
	sqlVerifyPairingStatusCount     = `SELECT COUNT(*) FROM node_pairings WHERE pairing_id = ? AND status = ?`
	sqlVerifyAuthFailureByKind      = `SELECT bucket FROM auth_failures WHERE kind = ?`
	sqlVerifyRateCounterBucketsLike = `SELECT bucket FROM rate_counters WHERE bucket LIKE ?`
)

func (r *DomainRead) verifyExists(ctx context.Context, query string, args []any) (bool, error) {
	var n int64
	found, err := r.queryRow(ctx, query, args, &n)
	if err != nil {
		return false, err
	}
	return found && n > 0, nil
}

func (r *DomainRead) verifyStrings(ctx context.Context, query string, args []any) ([]string, error) {
	var out []string
	err := r.query(ctx, query, args, func(scan func(dest ...any) error) error {
		var v string
		if serr := scan(&v); serr != nil {
			return serr
		}
		out = append(out, v)
		return nil
	})
	return out, err
}

// OAuthClientExists reports whether oauth_clients has clientID.
func (r *DomainRead) OAuthClientExists(ctx context.Context, clientID string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyOAuthClientCount, []any{clientID})
}

// AuthorizeRequestStatusIs reports whether requestID exists with status.
func (r *DomainRead) AuthorizeRequestStatusIs(ctx context.Context, requestID, status string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyAuthorizeRequestStatus, []any{requestID, status})
}

// AuthorizeRequestExists reports whether requestID exists.
func (r *DomainRead) AuthorizeRequestExists(ctx context.Context, requestID string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyAuthorizeRequestCount, []any{requestID})
}

// AuthCodeExists reports whether oauth_auth_codes has codeHash.
func (r *DomainRead) AuthCodeExists(ctx context.Context, codeHash string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyAuthCodeCount, []any{codeHash})
}

// TokenExists reports whether tokens has id.
func (r *DomainRead) TokenExists(ctx context.Context, id string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyTokenCount, []any{id})
}

// TokenFamilyExists reports whether token_families has familyID.
func (r *DomainRead) TokenFamilyExists(ctx context.Context, familyID string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyTokenFamilyCount, []any{familyID})
}

// NonceExists reports whether nonces has nonceHash.
func (r *DomainRead) NonceExists(ctx context.Context, nonceHash string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyNonceCount, []any{nonceHash})
}

// DPoPNonceExists reports whether dpop_nonces has nonceHash.
func (r *DomainRead) DPoPNonceExists(ctx context.Context, nonceHash string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyDPoPNonceCount, []any{nonceHash})
}

// ConsoleSessionExists reports whether console_sessions has id.
func (r *DomainRead) ConsoleSessionExists(ctx context.Context, id string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyConsoleSessionCount, []any{id})
}

// ReauthTokenExists reports whether reauth_tokens has id.
func (r *DomainRead) ReauthTokenExists(ctx context.Context, id string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyReauthTokenCount, []any{id})
}

// ConsoleChallengeExists reports whether console_challenges has id.
func (r *DomainRead) ConsoleChallengeExists(ctx context.Context, id string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyConsoleChallengeCount, []any{id})
}

// AuthFailureExists reports whether auth_failures has bucket.
func (r *DomainRead) AuthFailureExists(ctx context.Context, bucket string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyAuthFailureBucketCount, []any{bucket})
}

// RateCounterWindowExists reports whether rate_counters has a row for
// windowStart.
func (r *DomainRead) RateCounterWindowExists(ctx context.Context, windowStart int64) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyRateCounterWindowCount, []any{windowStart})
}

// PairingStatusIs reports whether pairingID exists with status.
func (r *DomainRead) PairingStatusIs(ctx context.Context, pairingID, status string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyPairingStatusCount, []any{pairingID, status})
}

// PairingExists reports whether node_pairings has pairingID.
func (r *DomainRead) PairingExists(ctx context.Context, pairingID string) (bool, error) {
	return r.verifyExists(ctx, sqlVerifyPairingCount, []any{pairingID})
}

// AuthFailureBucketsByKind returns every auth_failures bucket of one kind.
func (r *DomainRead) AuthFailureBucketsByKind(ctx context.Context, kind string) ([]string, error) {
	return r.verifyStrings(ctx, sqlVerifyAuthFailureByKind, []any{kind})
}

// RateCounterBucketsByPrefix returns every rate_counters bucket starting with
// prefix.
func (r *DomainRead) RateCounterBucketsByPrefix(ctx context.Context, prefix string) ([]string, error) {
	return r.verifyStrings(ctx, sqlVerifyRateCounterBucketsLike, []any{prefix + "%"})
}
