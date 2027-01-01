package store

import "context"

// Periodic sweep retention windows (implementation plan §2.4 "TTL・掃除方針",
// H-02). Every duration is in seconds and is measured from the moment a row
// expired, was revoked, or finished.
const (
	// SweepAuthorizeRequestRetentionSec keeps expired oauth_authorize_requests
	// 24 h for audit before they are deleted.
	SweepAuthorizeRequestRetentionSec int64 = 86400
	// SweepAuthCodeGraceSec deletes oauth_auth_codes when expires_at + 600 < now.
	SweepAuthCodeGraceSec int64 = 600
	// SweepTokenRetentionSec keeps expired / revoked tokens and token families
	// 30 days before they are deleted.
	SweepTokenRetentionSec int64 = 30 * 86400
	// SweepConsoleAuthRetentionSec keeps expired console_sessions,
	// console_challenges and reauth_tokens 7 days before they are deleted.
	SweepConsoleAuthRetentionSec int64 = 7 * 86400
	// SweepLockoutRetentionSec deletes auth_failures / rate_counters rows 24 h
	// after their last update / window start.
	SweepLockoutRetentionSec int64 = 86400
	// SweepPairingRetentionSec keeps expired / completed node_pairings 24 h.
	SweepPairingRetentionSec int64 = 86400
	// SweepOAuthDCRUnusedTTLSec is oauth_dcr_unused_ttl_sec (default 2592000 =
	// 30 days): an approved DCR client that never completed a /token exchange
	// (last_used_at IS NULL) is deleted once approved_at + this window < now.
	SweepOAuthDCRUnusedTTLSec int64 = 30 * 86400
)

// SweepOAuthAuthorizeRequests applies the oauth_authorize_requests cleanup
// (§2.4): requests past expires_at move to status 'expired', and terminal
// requests (approved, denied, expired, invalidated, consumed) whose expiry is
// more than 24 h old are deleted. A request still referenced by an
// oauth_auth_codes row is kept until that code is swept.
func (s *Store) SweepOAuthAuthorizeRequests(ctx context.Context, now int64) (expired, deleted int64, err error) {
	cutoff := now - SweepAuthorizeRequestRetentionSec
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests SET status = 'expired'
			  WHERE status IN ('issued','looked_up') AND expires_at <= ?`, now)
		if eerr != nil {
			return convertError("expire oauth_authorize_requests", eerr)
		}
		expired, _ = res.RowsAffected()
		dres, derr := tx.q.ExecContext(ctx,
			`DELETE FROM oauth_authorize_requests
			  WHERE status IN ('approved','denied','expired','invalidated','consumed')
			    AND expires_at < ?
			    AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes c
			                     WHERE c.request_id = oauth_authorize_requests.request_id)`,
			cutoff)
		if derr != nil {
			return convertError("delete oauth_authorize_requests", derr)
		}
		deleted, _ = dres.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, 0, txErr
	}
	return expired, deleted, nil
}

// SweepOAuthUnusedClients deletes approved DCR clients that were never used
// (implementation plan §2.4 "oauth_clients（承認済み DCR 未使用）", Q8):
// registration_method='dcr' AND registration_status='approved' AND
// last_used_at IS NULL AND approved_at + SweepOAuthDCRUnusedTTLSec < now.
// last_used_at is set by a successful /token (TouchOAuthClient), so a client
// that ever completed a token exchange is out of scope. Pre-registered and
// CIMD clients are never deleted here. A client still referenced by an
// oauth_authorize_requests row is kept for a later pass so the foreign key
// never fails; those rows are swept on their own schedule.
func (s *Store) SweepOAuthUnusedClients(ctx context.Context, now int64) (deleted int64, err error) {
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		res, eerr := tx.q.ExecContext(ctx,
			`DELETE FROM oauth_clients
			  WHERE registration_method = 'dcr'
			    AND registration_status = 'approved'
			    AND last_used_at IS NULL
			    AND approved_at IS NOT NULL
			    AND approved_at + ? < ?
			    AND NOT EXISTS (SELECT 1 FROM oauth_authorize_requests r
			                     WHERE r.client_id = oauth_clients.client_id)`,
			SweepOAuthDCRUnusedTTLSec, now)
		if eerr != nil {
			return convertError("delete unused oauth_clients", eerr)
		}
		deleted, _ = res.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, txErr
	}
	return deleted, nil
}

// SweepOAuthAuthCodes deletes oauth_auth_codes rows whose expiry plus the
// 600 s grace window has passed (expires_at + 600 < now).
func (s *Store) SweepOAuthAuthCodes(ctx context.Context, now int64) (deleted int64, err error) {
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		res, eerr := tx.q.ExecContext(ctx,
			`DELETE FROM oauth_auth_codes WHERE expires_at + ? < ?`, SweepAuthCodeGraceSec, now)
		if eerr != nil {
			return convertError("delete oauth_auth_codes", eerr)
		}
		deleted, _ = res.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, txErr
	}
	return deleted, nil
}

// SweepOAuthTokens deletes tokens and token families kept more than 30 days
// after expiry or revocation (§2.4). A token referenced as another token's
// parent and a family still holding tokens are kept for a later pass so the
// foreign keys (tokens.parent_token_id, tokens.family_id) never fail.
func (s *Store) SweepOAuthTokens(ctx context.Context, now int64) (tokens, families int64, err error) {
	cutoff := now - SweepTokenRetentionSec
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		tres, terr := tx.q.ExecContext(ctx,
			`DELETE FROM tokens
			  WHERE ((revoked_at IS NOT NULL AND revoked_at < ?)
			         OR (revoked_at IS NULL AND expires_at < ?))
			    AND NOT EXISTS (SELECT 1 FROM tokens c WHERE c.parent_token_id = tokens.id)`,
			cutoff, cutoff)
		if terr != nil {
			return convertError("delete tokens", terr)
		}
		tokens, _ = tres.RowsAffected()
		fres, ferr := tx.q.ExecContext(ctx,
			`DELETE FROM token_families
			  WHERE ((revoked_at IS NOT NULL AND revoked_at < ?)
			         OR (revoked_at IS NULL AND absolute_expires_at < ?))
			    AND NOT EXISTS (SELECT 1 FROM tokens t WHERE t.family_id = token_families.family_id)`,
			cutoff, cutoff)
		if ferr != nil {
			return convertError("delete token_families", ferr)
		}
		families, _ = fres.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, 0, txErr
	}
	return tokens, families, nil
}

// SweepOAuthNonces deletes expired nonces and dpop_nonces (§2.4).
func (s *Store) SweepOAuthNonces(ctx context.Context, now int64) (nonces, dpop int64, err error) {
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		nres, nerr := tx.q.ExecContext(ctx, `DELETE FROM nonces WHERE expires_at <= ?`, now)
		if nerr != nil {
			return convertError("delete nonces", nerr)
		}
		nonces, _ = nres.RowsAffected()
		dres, derr := tx.q.ExecContext(ctx, `DELETE FROM dpop_nonces WHERE expires_at <= ?`, now)
		if derr != nil {
			return convertError("delete dpop_nonces", derr)
		}
		dpop, _ = dres.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, 0, txErr
	}
	return nonces, dpop, nil
}

// SweepConsoleSessions deletes reauth_tokens and console_sessions kept more
// than 7 days after expiry, consumption or revocation (§2.4). Reauth tokens
// referencing a session are swept first.
func (s *Store) SweepConsoleSessions(ctx context.Context, now int64) (sessions, reauth int64, err error) {
	cutoff := now - SweepConsoleAuthRetentionSec
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		rres, rerr := tx.q.ExecContext(ctx,
			`DELETE FROM reauth_tokens
			  WHERE expires_at < ? OR (consumed_at IS NOT NULL AND consumed_at < ?)`,
			cutoff, cutoff)
		if rerr != nil {
			return convertError("delete reauth_tokens", rerr)
		}
		reauth, _ = rres.RowsAffected()
		sres, serr := tx.q.ExecContext(ctx,
			`DELETE FROM console_sessions
			  WHERE ((revoked_at IS NOT NULL AND revoked_at < ?)
			         OR (revoked_at IS NULL AND (max_expires_at < ? OR idle_expires_at < ?)))
			    AND NOT EXISTS (SELECT 1 FROM reauth_tokens r WHERE r.session_id = console_sessions.id)`,
			cutoff, cutoff, cutoff)
		if serr != nil {
			return convertError("delete console_sessions", serr)
		}
		sessions, _ = sres.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, 0, txErr
	}
	return sessions, reauth, nil
}

// SweepConsoleChallenges deletes console_challenges kept more than 7 days
// after expiry or consumption (§2.4).
func (s *Store) SweepConsoleChallenges(ctx context.Context, now int64) (deleted int64, err error) {
	cutoff := now - SweepConsoleAuthRetentionSec
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		res, eerr := tx.q.ExecContext(ctx,
			`DELETE FROM console_challenges
			  WHERE expires_at < ? OR (consumed_at IS NOT NULL AND consumed_at < ?)`,
			cutoff, cutoff)
		if eerr != nil {
			return convertError("delete console_challenges", eerr)
		}
		deleted, _ = res.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, txErr
	}
	return deleted, nil
}

// SweepAuthFailuresAndRateCounters deletes auth_failures rows whose last
// update and rate_counters rows whose window start are older than 24 h (§2.4).
func (s *Store) SweepAuthFailuresAndRateCounters(ctx context.Context, now int64) (failures, counters int64, err error) {
	cutoff := now - SweepLockoutRetentionSec
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		fres, ferr := tx.q.ExecContext(ctx, `DELETE FROM auth_failures WHERE updated_at < ?`, cutoff)
		if ferr != nil {
			return convertError("delete auth_failures", ferr)
		}
		failures, _ = fres.RowsAffected()
		cres, cerr := tx.q.ExecContext(ctx, `DELETE FROM rate_counters WHERE window_start < ?`, cutoff)
		if cerr != nil {
			return convertError("delete rate_counters", cerr)
		}
		counters, _ = cres.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, 0, txErr
	}
	return failures, counters, nil
}

// SweepNodePairings marks committed/revealed pairings past their 600 s
// deadline expired and deletes terminal pairings (approved, denied, expired,
// discarded) kept more than 24 h after completion/expiry (§2.4).
func (s *Store) SweepNodePairings(ctx context.Context, now int64) (expired, deleted int64, err error) {
	cutoff := now - SweepPairingRetentionSec
	txErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		ures, uerr := tx.q.ExecContext(ctx,
			`UPDATE node_pairings SET status = ?, decided_at = ?
			  WHERE status IN ('committed','revealed') AND expires_at <= ?`,
			PairingExpired, now, now)
		if uerr != nil {
			return convertError("expire node_pairings", uerr)
		}
		expired, _ = ures.RowsAffected()
		dres, derr := tx.q.ExecContext(ctx,
			`DELETE FROM node_pairings
			  WHERE status IN ('approved','denied','expired','discarded')
			    AND COALESCE(decided_at, expires_at) < ?`,
			cutoff)
		if derr != nil {
			return convertError("delete node_pairings", derr)
		}
		deleted, _ = dres.RowsAffected()
		return nil
	})
	if txErr != nil {
		return 0, 0, txErr
	}
	return expired, deleted, nil
}
