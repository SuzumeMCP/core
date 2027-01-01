package store

import (
	"context"
	"testing"
)

// TestSweepRetentionTable drives every store-level periodic sweep with a fake
// "now" and checks, per table, that expired / over-retention rows are removed
// while unexpired / in-window rows stay (plan §2.4, H-02).
func TestSweepRetentionTable(t *testing.T) {
	const now int64 = 1800000000
	const day int64 = 86400

	cases := []struct {
		name  string
		seed  func(t *testing.T, st *Store)
		sweep func(t *testing.T, st *Store)
		check func(t *testing.T, st *Store)
	}{
		{
			name: "oauth_authorize_requests",
			seed: func(t *testing.T, st *Store) {
				seedOAuthSweepFixtures(t, st)
				// Expired more than 24 h ago: terminal rows are deleted; a pending
				// row is moved to 'expired' and deleted in the same pass.
				seedSweepRow(t, st, `INSERT INTO oauth_authorize_requests (request_id, code_hmac, client_id, redirect_uri,
					redirect_host, resource, scope, code_challenge, code_challenge_method, status, wait_cookie_hash,
					created_at, expires_at)
					VALUES ('oar_old_expired', 'hmac1', 'cli_sweep', 'https://a.example/cb', 'https://a.example',
					'mcp', '', 'cc', 'S256', 'issued', 'wc1', ?, ?)`, now-90100, now-90000)
				seedSweepRow(t, st, `INSERT INTO oauth_authorize_requests (request_id, code_hmac, client_id, redirect_uri,
					redirect_host, resource, scope, code_challenge, code_challenge_method, status, wait_cookie_hash,
					created_at, expires_at, decided_at)
					VALUES ('oar_old_denied', 'hmac2', 'cli_sweep', 'https://a.example/cb', 'https://a.example',
					'mcp', '', 'cc', 'S256', 'denied', 'wc2', ?, ?, ?)`, now-90100, now-90000, now-90100)
				seedSweepRow(t, st, `INSERT INTO oauth_authorize_requests (request_id, code_hmac, client_id, redirect_uri,
					redirect_host, resource, scope, code_challenge, code_challenge_method, status, wait_cookie_hash,
					created_at, expires_at)
					VALUES ('oar_recent_expired', 'hmac3', 'cli_sweep', 'https://a.example/cb', 'https://a.example',
					'mcp', '', 'cc', 'S256', 'issued', 'wc3', ?, ?)`, now-1200, now-600)
				seedSweepRow(t, st, `INSERT INTO oauth_authorize_requests (request_id, code_hmac, client_id, redirect_uri,
					redirect_host, resource, scope, code_challenge, code_challenge_method, status, wait_cookie_hash,
					created_at, expires_at)
					VALUES ('oar_fresh', 'hmac4', 'cli_sweep', 'https://a.example/cb', 'https://a.example',
					'mcp', '', 'cc', 'S256', 'issued', 'wc4', ?, ?)`, now, now+600)
			},
			sweep: func(t *testing.T, st *Store) {
				expired, deleted, err := st.SweepOAuthAuthorizeRequests(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepOAuthAuthorizeRequests: %v", err)
				}
				if expired != 2 || deleted != 2 {
					t.Fatalf("SweepOAuthAuthorizeRequests counts = expired %d deleted %d, want 2/2", expired, deleted)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_authorize_requests WHERE request_id IN ('oar_old_expired','oar_old_denied')`); n != 0 {
					t.Errorf("rows expired beyond 24 h were not deleted: %d remain", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_authorize_requests WHERE request_id = 'oar_recent_expired' AND status = 'expired'`); n != 1 {
					t.Errorf("recently expired request should stay marked expired, got %d", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_authorize_requests WHERE request_id = 'oar_fresh' AND status = 'issued'`); n != 1 {
					t.Errorf("unexpired request must stay issued, got %d", n)
				}
			},
		},
		{
			name: "oauth_auth_codes",
			seed: func(t *testing.T, st *Store) {
				seedOAuthSweepFixtures(t, st)
				seedSweepRow(t, st, `INSERT INTO oauth_authorize_requests (request_id, code_hmac, client_id, redirect_uri,
					redirect_host, resource, scope, code_challenge, code_challenge_method, status, wait_cookie_hash,
					created_at, expires_at)
					VALUES ('oar_code', 'hmac_code', 'cli_sweep', 'https://a.example/cb', 'https://a.example',
					'mcp', '', 'cc', 'S256', 'consumed', 'wc_code', ?, ?)`, now-1000, now-400)
				seedSweepRow(t, st, `INSERT INTO oauth_auth_codes (code_hash, request_id, client_id, principal_id, resource,
					scope, redirect_uri, code_challenge, created_at, expires_at)
					VALUES ('code_old', 'oar_code', 'cli_sweep', 'ai_sweep', 'mcp', '', 'https://a.example/cb', 'cc', ?, ?)`,
					now-1200, now-601)
				seedSweepRow(t, st, `INSERT INTO oauth_auth_codes (code_hash, request_id, client_id, principal_id, resource,
					scope, redirect_uri, code_challenge, created_at, expires_at)
					VALUES ('code_fresh', 'oar_code', 'cli_sweep', 'ai_sweep', 'mcp', '', 'https://a.example/cb', 'cc', ?, ?)`,
					now, now+60)
			},
			sweep: func(t *testing.T, st *Store) {
				deleted, err := st.SweepOAuthAuthCodes(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepOAuthAuthCodes: %v", err)
				}
				if deleted != 1 {
					t.Fatalf("deleted = %d, want 1", deleted)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_auth_codes WHERE code_hash = 'code_old'`); n != 0 {
					t.Errorf("expires_at + 600 < now code was not deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_auth_codes WHERE code_hash = 'code_fresh'`); n != 1 {
					t.Errorf("unexpired auth code was deleted")
				}
			},
		},
		{
			name: "oauth_clients_pending",
			seed: func(t *testing.T, st *Store) {
				seedSweepRow(t, st, `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, redirect_hosts,
					grant_types, response_types, scope, token_endpoint_auth_method, registration_method,
					registration_status, is_trusted_console, created_at, expires_at)
					VALUES ('cli_pending_old', 'p', '["https://p.example/cb"]', '["https://p.example"]',
					'["authorization_code"]', '["code"]', '', 'none', 'dcr', 'pending_approval', 0, ?, ?)`, now-90100, now-1)
				seedSweepRow(t, st, `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, redirect_hosts,
					grant_types, response_types, scope, token_endpoint_auth_method, registration_method,
					registration_status, is_trusted_console, created_at, expires_at)
					VALUES ('cli_pending_fresh', 'p', '["https://p.example/cb"]', '["https://p.example"]',
					'["authorization_code"]', '["code"]', '', 'none', 'dcr', 'pending_approval', 0, ?, ?)`, now, now+3600)
				seedSweepRow(t, st, `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, redirect_hosts,
					grant_types, response_types, scope, token_endpoint_auth_method, registration_method,
					registration_status, is_trusted_console, created_at, expires_at, approved_at)
					VALUES ('cli_approved_old', 'p', '["https://p.example/cb"]', '["https://p.example"]',
					'["authorization_code"]', '["code"]', '', 'none', 'pre_registered', 'approved', 0, ?, ?, ?)`,
					now-100*day, now-1, now-100*day)
			},
			sweep: func(t *testing.T, st *Store) {
				// The approved-DCR unused TTL (oauth_dcr_unused_ttl_sec) is PR-D6;
				// PR-C only removes expired pending registrations.
				deleted, err := st.DeleteExpiredPendingOAuthClients(context.Background(), now)
				if err != nil {
					t.Fatalf("DeleteExpiredPendingOAuthClients: %v", err)
				}
				if deleted != 1 {
					t.Fatalf("deleted = %d, want 1", deleted)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_clients WHERE client_id = 'cli_pending_old'`); n != 0 {
					t.Errorf("expired pending client was not deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_clients WHERE client_id IN ('cli_pending_fresh','cli_approved_old')`); n != 2 {
					t.Errorf("unexpired / approved clients must stay, got %d", n)
				}
			},
		},
		{
			name: "oauth_clients_unused_dcr",
			seed: func(t *testing.T, st *Store) {
				const ttl = SweepOAuthDCRUnusedTTLSec
				mk := func(id, method, status string, created int64, approved, lastUsed any) {
					t.Helper()
					seedSweepRow(t, st, `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, redirect_hosts,
						grant_types, response_types, scope, token_endpoint_auth_method, registration_method,
						registration_status, is_trusted_console, created_at, approved_at, last_used_at)
						VALUES (?, ?, '["https://u.example/cb"]', '["https://u.example"]',
						'["authorization_code"]', '["code"]', '', 'none', ?, ?, 0, ?, ?, ?)`,
						id, id, method, status, created, approved, lastUsed)
				}
				// Approved DCR, never used, approved past approved_at + 30 days -> deleted.
				mk("cli_unused_old", OAuthMethodDCR, OAuthStatusApproved, now-100*day, now-ttl-1, nil)
				// Exactly at the boundary (approved_at + ttl == now): kept.
				mk("cli_unused_exact", OAuthMethodDCR, OAuthStatusApproved, now-100*day, now-ttl, nil)
				// Approved DCR, never used, within the 30 day window: kept.
				mk("cli_unused_fresh", OAuthMethodDCR, OAuthStatusApproved, now-10*day, now-10*day, nil)
				// Used DCR: created / approved long ago but last_used_at was set by a
				// successful /token: kept.
				mk("cli_used_recent", OAuthMethodDCR, OAuthStatusApproved, now-100*day, now-100*day, now-day)
				// Used DCR whose last use is itself old: the unused TTL never applies
				// to a client that completed a token exchange, so it stays.
				mk("cli_used_stale", OAuthMethodDCR, OAuthStatusApproved, now-200*day, now-200*day, now-60*day)
				// Pre-registered client, never used, far past 30 days: never deleted.
				mk("cli_prereg_unused", OAuthMethodPreRegistered, OAuthStatusApproved, now-400*day, now-400*day, nil)
				// CIMD client, never used, far past 30 days: never deleted.
				mk("cli_cimd_unused", OAuthMethodCIMD, OAuthStatusApproved, now-400*day, now-400*day, nil)
				// Pending / denied DCR clients are not approved: kept by this sweep.
				mk("cli_dcr_pending", OAuthMethodDCR, OAuthStatusPendingApproval, now-90100, nil, nil)
				mk("cli_dcr_denied", OAuthMethodDCR, OAuthStatusDenied, now-100*day, nil, nil)
				// Approved DCR never used, but still referenced by an
				// oauth_authorize_requests row: kept this pass (FK safety).
				mk("cli_dcr_referenced", OAuthMethodDCR, OAuthStatusApproved, now-100*day, now-100*day, nil)
				seedSweepRow(t, st, `INSERT INTO oauth_authorize_requests (request_id, code_hmac, client_id, redirect_uri,
					redirect_host, resource, scope, code_challenge, code_challenge_method, status, wait_cookie_hash,
					created_at, expires_at)
					VALUES ('oar_dcr_ref', 'hmac_dcr_ref', 'cli_dcr_referenced', 'https://u.example/cb', 'https://u.example',
					'mcp', '', 'cc', 'S256', 'issued', 'wc_dcr_ref', ?, ?)`, now, now+600)
			},
			sweep: func(t *testing.T, st *Store) {
				deleted, err := st.SweepOAuthUnusedClients(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepOAuthUnusedClients: %v", err)
				}
				if deleted != 1 {
					t.Fatalf("deleted = %d, want 1 (only cli_unused_old)", deleted)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_clients WHERE client_id = 'cli_unused_old'`); n != 0 {
					t.Errorf("unused approved DCR client past 30 days was not deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_clients
					WHERE client_id IN ('cli_unused_exact','cli_unused_fresh','cli_used_recent','cli_used_stale',
					  'cli_prereg_unused','cli_cimd_unused','cli_dcr_pending','cli_dcr_denied','cli_dcr_referenced')`); n != 9 {
					t.Errorf("clients that must stay = %d, want 9", n)
				}
				// Once the referencing authorize request is gone, the next pass
				// deletes the client.
				seedSweepRow(t, st, `DELETE FROM oauth_authorize_requests WHERE request_id = 'oar_dcr_ref'`)
				deleted, err := st.SweepOAuthUnusedClients(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepOAuthUnusedClients (2nd): %v", err)
				}
				if deleted != 1 {
					t.Errorf("second pass deleted = %d, want 1 (cli_dcr_referenced)", deleted)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM oauth_clients WHERE client_id = 'cli_dcr_referenced'`); n != 0 {
					t.Errorf("referenced client was not deleted after the request was swept")
				}
			},
		},
		{
			name: "oauth_tokens",
			seed: func(t *testing.T, st *Store) {
				seedOAuthSweepFixtures(t, st)
				insertFamily := func(id string, abs, revoked int64) {
					seedSweepRow(t, st, `INSERT INTO token_families (family_id, principal_id, client_id, audience,
						created_at, absolute_expires_at, revoked_at)
						VALUES (?, 'ai_sweep', 'cli_sweep', 'mcp', ?, ?, ?)`, id, now-100*day, abs, nullIfZero(revoked))
				}
				insertToken := func(id, family, parent string, expires, revoked int64) {
					seedSweepRow(t, st, `INSERT INTO tokens (id, token_hash, token_type, family_id, parent_token_id,
						client_id, principal_id, audience, scope, issued_at, expires_at, revoked_at)
						VALUES (?, ?, 'access', ?, ?, 'cli_sweep', 'ai_sweep', 'mcp', '', ?, ?, ?)`,
						id, "hash_"+id, nullIfEmpty(family), nullIfEmpty(parent), now-100*day, expires, nullIfZero(revoked))
				}
				// Revoked more than 30 days ago: token and family go.
				insertFamily("tf_old", now-40*day, now-31*day)
				insertToken("tok_old", "tf_old", "", now-40*day, now-31*day)
				// Expired more than 30 days ago: token and family go.
				insertFamily("tf_expired_old", now-31*day, 0)
				insertToken("tok_expired_old", "tf_expired_old", "", now-31*day, 0)
				// Chain: parent token is referenced by a child token. Both are
				// eligible, but the parent is kept one pass (FK) and removed on
				// the next sweep.
				insertFamily("tf_chain", now-40*day, now-31*day)
				insertToken("tok_parent", "tf_chain", "", now-31*day, now-31*day)
				insertToken("tok_child", "tf_chain", "tok_parent", now-31*day, now-31*day)
				// In-window rows: a live token and one revoked 10 days ago whose
				// expiry is old (30 days are counted from revocation).
				insertFamily("tf_fresh", now+30*day, 0)
				insertToken("tok_fresh", "tf_fresh", "", now+3600, 0)
				insertToken("tok_revoked_recently", "tf_fresh", "", now-40*day, now-10*day)
			},
			sweep: func(t *testing.T, st *Store) {
				tokens, families, err := st.SweepOAuthTokens(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepOAuthTokens: %v", err)
				}
				if tokens != 3 || families != 2 {
					t.Fatalf("first pass tokens=%d families=%d, want 3/2", tokens, families)
				}
				tokens, families, err = st.SweepOAuthTokens(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepOAuthTokens (2nd): %v", err)
				}
				if tokens != 1 || families != 1 {
					t.Fatalf("second pass tokens=%d families=%d, want 1/1", tokens, families)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM tokens WHERE id IN ('tok_old','tok_expired_old','tok_child','tok_parent')`); n != 0 {
					t.Errorf("tokens past 30-day retention were not deleted: %d remain", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM token_families WHERE family_id IN ('tf_old','tf_expired_old','tf_chain')`); n != 0 {
					t.Errorf("token families past 30-day retention were not deleted: %d remain", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM tokens WHERE id IN ('tok_fresh','tok_revoked_recently')`); n != 2 {
					t.Errorf("in-window tokens must stay, got %d", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM token_families WHERE family_id = 'tf_fresh'`); n != 1 {
					t.Errorf("in-window token family must stay, got %d", n)
				}
			},
		},
		{
			name: "oauth_nonces",
			seed: func(t *testing.T, st *Store) {
				seedSweepRow(t, st, `INSERT INTO nonces (kind, key_id, nonce_hash, created_at, expires_at)
					VALUES ('http_sig_nonce', 'kid', 'nonce_old', ?, ?)`, now-500, now-1)
				seedSweepRow(t, st, `INSERT INTO nonces (kind, key_id, nonce_hash, created_at, expires_at)
					VALUES ('http_sig_nonce', 'kid', 'nonce_fresh', ?, ?)`, now, now+180)
				seedSweepRow(t, st, `INSERT INTO dpop_nonces (nonce_hash, created_at, expires_at)
					VALUES ('dpop_old', ?, ?)`, now-500, now-1)
				seedSweepRow(t, st, `INSERT INTO dpop_nonces (nonce_hash, created_at, expires_at)
					VALUES ('dpop_fresh', ?, ?)`, now, now+60)
			},
			sweep: func(t *testing.T, st *Store) {
				nonces, dpop, err := st.SweepOAuthNonces(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepOAuthNonces: %v", err)
				}
				if nonces != 1 || dpop != 1 {
					t.Fatalf("nonces=%d dpop=%d, want 1/1", nonces, dpop)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM nonces WHERE nonce_hash = 'nonce_old'`); n != 0 {
					t.Errorf("expired nonce was not deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM dpop_nonces WHERE nonce_hash = 'dpop_old'`); n != 0 {
					t.Errorf("expired dpop nonce was not deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM nonces WHERE nonce_hash = 'nonce_fresh'`); n != 1 {
					t.Errorf("unexpired nonce was deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM dpop_nonces WHERE nonce_hash = 'dpop_fresh'`); n != 1 {
					t.Errorf("unexpired dpop nonce was deleted")
				}
			},
		},
		{
			name: "console_sessions_reauth",
			seed: func(t *testing.T, st *Store) {
				seedSweepRow(t, st, `INSERT INTO principals (id, kind, name, status, created_at, updated_at)
					VALUES ('owner_sweep', 'owner', 'owner_sweep', 'active', ?, ?)`, now-100*day, now-100*day)
				insertSession := func(id string, idle, max int64, revoked any) {
					seedSweepRow(t, st, `INSERT INTO console_sessions (id, session_hash, admin_principal_id, auth_method,
						ua_hash, initial_ip_hash, created_at, last_seen_at, idle_expires_at, max_expires_at, revoked_at)
						VALUES (?, ?, 'owner_sweep', 'cookie_totp', 'ua', 'ip', ?, ?, ?, ?, ?)`,
						id, "sh_"+id, now-10*day, now-10*day, idle, max, revoked)
				}
				insertReauth := func(id, session string, expires int64) {
					seedSweepRow(t, st, `INSERT INTO reauth_tokens (id, token_hash, admin_principal_id, session_id,
						action_scope, mode, created_at, expires_at)
						VALUES (?, ?, 'owner_sweep', ?, 'oauth.decide', 'scope_reusable', ?, ?)`,
						id, "rh_"+id, session, now-10*day, expires)
				}
				// Expired 8 days ago -> deleted.
				insertSession("cs_old", now-8*day, now-8*day, nil)
				insertReauth("rt_old", "cs_old", now-8*day)
				// Revoked 8 days ago -> deleted.
				insertSession("cs_revoked_old", now-8*day, now-8*day, now-8*day)
				// Revoked 3 days ago -> kept even though idle/max expired.
				insertSession("cs_revoked_recent", now-8*day, now-8*day, now-3*day)
				// Active session -> kept, with one old reauth token deleted and one fresh kept.
				insertSession("cs_fresh", now+3600, now+86000, nil)
				insertReauth("rt_old_on_fresh", "cs_fresh", now-8*day)
				insertReauth("rt_fresh", "cs_fresh", now+300)
			},
			sweep: func(t *testing.T, st *Store) {
				sessions, reauth, err := st.SweepConsoleSessions(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepConsoleSessions: %v", err)
				}
				if sessions != 2 || reauth != 2 {
					t.Fatalf("sessions=%d reauth=%d, want 2/2", sessions, reauth)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM console_sessions WHERE id IN ('cs_old','cs_revoked_old')`); n != 0 {
					t.Errorf("sessions past 7-day retention were not deleted: %d remain", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM reauth_tokens WHERE id IN ('rt_old','rt_old_on_fresh')`); n != 0 {
					t.Errorf("reauth tokens past 7-day retention were not deleted: %d remain", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM console_sessions WHERE id IN ('cs_revoked_recent','cs_fresh')`); n != 2 {
					t.Errorf("in-window sessions must stay, got %d", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM reauth_tokens WHERE id = 'rt_fresh'`); n != 1 {
					t.Errorf("unexpired reauth token was deleted")
				}
			},
		},
		{
			name: "console_challenges",
			seed: func(t *testing.T, st *Store) {
				insertChallenge := func(id string, expires int64, consumed any) {
					seedSweepRow(t, st, `INSERT INTO console_challenges (id, challenge_hash, purpose, created_at,
						expires_at, consumed_at) VALUES (?, ?, 'webauthn_login', ?, ?, ?)`,
						id, "ch_"+id, now-10*day, expires, consumed)
				}
				insertChallenge("chl_old", now-8*day, nil)
				insertChallenge("chl_consumed_old", now+300, now-8*day)
				insertChallenge("chl_fresh", now+300, nil)
				insertChallenge("chl_consumed_recent", now-300, now-day)
			},
			sweep: func(t *testing.T, st *Store) {
				deleted, err := st.SweepConsoleChallenges(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepConsoleChallenges: %v", err)
				}
				if deleted != 2 {
					t.Fatalf("deleted = %d, want 2", deleted)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM console_challenges WHERE id IN ('chl_old','chl_consumed_old')`); n != 0 {
					t.Errorf("challenges past 7-day retention were not deleted: %d remain", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM console_challenges WHERE id IN ('chl_fresh','chl_consumed_recent')`); n != 2 {
					t.Errorf("in-window challenges must stay, got %d", n)
				}
			},
		},
		{
			name: "auth_failures_rate_counters",
			seed: func(t *testing.T, st *Store) {
				seedSweepRow(t, st, `INSERT INTO auth_failures (bucket, kind, failure_count, window_started_at,
					backoff_step, updated_at) VALUES ('b_old', 'console_login', 5, ?, 1, ?)`, now-90000, now-86401)
				seedSweepRow(t, st, `INSERT INTO auth_failures (bucket, kind, failure_count, window_started_at,
					backoff_step, updated_at) VALUES ('b_fresh', 'console_login', 1, ?, 0, ?)`, now-1000, now-1000)
				seedSweepRow(t, st, `INSERT INTO rate_counters (bucket, window_start, count) VALUES ('rc', ?, 3)`, now-86401)
				seedSweepRow(t, st, `INSERT INTO rate_counters (bucket, window_start, count) VALUES ('rc', ?, 1)`, now-60)
			},
			sweep: func(t *testing.T, st *Store) {
				failures, counters, err := st.SweepAuthFailuresAndRateCounters(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepAuthFailuresAndRateCounters: %v", err)
				}
				if failures != 1 || counters != 1 {
					t.Fatalf("failures=%d counters=%d, want 1/1", failures, counters)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM auth_failures WHERE bucket = 'b_old'`); n != 0 {
					t.Errorf("auth_failures older than 24 h was not deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM auth_failures WHERE bucket = 'b_fresh'`); n != 1 {
					t.Errorf("recent auth_failures was deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM rate_counters WHERE window_start = ?`, now-86401); n != 0 {
					t.Errorf("rate_counters older than 24 h was not deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM rate_counters WHERE window_start = ?`, now-60); n != 1 {
					t.Errorf("recent rate_counters was deleted")
				}
			},
		},
		{
			name: "node_pairings",
			seed: func(t *testing.T, st *Store) {
				insertPairing := func(id, status string, expires, decided int64) {
					seedSweepRow(t, st, `INSERT INTO node_pairings (pairing_id, node_commit, node_nonce, server_nonce,
						server_key_id, status, mismatches, created_at, expires_at, decided_at)
						VALUES (?, 'commit', 'nn', 'sn', 'kid', ?, 0, ?, ?, ?)`,
						id, status, now-100*day, expires, nullIfZero(decided))
				}
				insertPairing("pair_denied_old", "denied", now-90000, now-90000)
				insertPairing("pair_expired_old", "expired", now-90000, 0)
				insertPairing("pair_expired_recent", "expired", now-100, now-100)
				insertPairing("pair_due", "committed", now-1, 0)
				insertPairing("pair_fresh", "committed", now+600, 0)
			},
			sweep: func(t *testing.T, st *Store) {
				expired, deleted, err := st.SweepNodePairings(context.Background(), now)
				if err != nil {
					t.Fatalf("SweepNodePairings: %v", err)
				}
				if expired != 1 || deleted != 2 {
					t.Fatalf("expired=%d deleted=%d, want 1/2", expired, deleted)
				}
			},
			check: func(t *testing.T, st *Store) {
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM node_pairings WHERE pairing_id IN ('pair_denied_old','pair_expired_old')`); n != 0 {
					t.Errorf("terminal pairings past 24 h were not deleted: %d remain", n)
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM node_pairings WHERE pairing_id = 'pair_expired_recent'`); n != 1 {
					t.Errorf("recently expired pairing was deleted")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM node_pairings WHERE pairing_id = 'pair_due' AND status = 'expired'`); n != 1 {
					t.Errorf("due pairing was not moved to expired")
				}
				if n := sweepCount(t, st, `SELECT COUNT(*) FROM node_pairings WHERE pairing_id = 'pair_fresh' AND status = 'committed'`); n != 1 {
					t.Errorf("fresh pairing must stay committed")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := openMigratedStore(t)
			tc.seed(t, st)
			tc.sweep(t, st)
			tc.check(t, st)
		})
	}
}

// seedOAuthSweepFixtures inserts the principal, client and approved request
// that several OAuth sweep cases reference.
func seedOAuthSweepFixtures(t *testing.T, st *Store) {
	t.Helper()
	seedSweepRow(t, st, `INSERT INTO principals (id, kind, name, status, created_at, updated_at)
		VALUES ('ai_sweep', 'ai', 'ai_sweep', 'active', 1, 1)`)
	seedSweepRow(t, st, `INSERT INTO oauth_clients (client_id, client_name, redirect_uris, redirect_hosts,
		grant_types, response_types, scope, token_endpoint_auth_method, registration_method,
		registration_status, is_trusted_console, created_at, approved_at)
		VALUES ('cli_sweep', 'sweep', '["https://a.example/cb"]', '["https://a.example"]',
		'["authorization_code"]', '["code"]', '', 'none', 'pre_registered', 'approved', 0, 1, 1)`)
}

func seedSweepRow(t *testing.T, st *Store, query string, args ...any) {
	t.Helper()
	if err := st.WithImmediateTx(context.Background(), func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		_, err := tx.q.ExecContext(context.Background(), query, args...)
		return err
	}); err != nil {
		t.Fatalf("seed row: %v", err)
	}
}

func sweepCount(t *testing.T, st *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := st.read.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count query: %v", err)
	}
	return n
}
