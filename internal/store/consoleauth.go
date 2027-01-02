package store

import (
	"context"
	"database/sql"
	stderrors "errors"
)

// ErrLastCredential is returned by DisableCredential/DeleteCredential when the
// change would remove the last active Console credential of a principal or its
// last active MFA factor (lockout prevention, plan §2.3.3).
var ErrLastCredential = stderrors.New("store: last console credential or MFA factor is protected")

// WebAuthnCredential is one webauthn_credentials row.
type WebAuthnCredential struct {
	ID               string
	AdminPrincipalID string
	CredentialID     []byte
	PublicKey        []byte // COSE credential public key
	SignCount        int64
	AAGUID           string
	Transports       string // JSON array text
	Name             string
	BackupEligible   bool
	BackupState      bool
	Status           string
	CreatedAt        int64
	LastUsedAt       *int64
}

// TotpCredential is one totp_credentials row.
type TotpCredential struct {
	ID               string
	AdminPrincipalID string
	SecretEnc        []byte // AES-256-GCM(KEK)
	Algorithm        string
	Digits           int64
	Period           int64
	UsedTotpStep     *int64
	Status           string
	CreatedAt        int64
	LastUsedAt       *int64
}

// DeviceKey is one device_keys row (P-256 only).
type DeviceKey struct {
	ID               string
	AdminPrincipalID string
	KeyID            string // 'sha256:' + hex(SPKI)
	JKT              string // RFC 7638 JWK thumbprint
	Alg              string // 'ecdsa-p256-sha256' or 'ES256'
	PublicKey        []byte // SPKI DER (P-256)
	Label            string
	Status           string
	CreatedAt        int64
	LastUsedAt       *int64
	RevokedAt        *int64
}

// ConsoleSession is one console_sessions row.
type ConsoleSession struct {
	ID               string
	SessionHash      string
	AdminPrincipalID string
	AuthMethod       string
	CSRFTokenHash    string
	UAHash           string
	InitialIPHash    string
	CreatedAt        int64
	LastSeenAt       int64
	IdleExpiresAt    int64
	MaxExpiresAt     int64
	RevokedAt        *int64
	RevokeReason     string
}

// ConsoleChallenge is one console_challenges row.
type ConsoleChallenge struct {
	ID               string
	ChallengeHash    string
	AdminPrincipalID string
	Purpose          string
	PayloadJSON      string
	CreatedAt        int64
	ExpiresAt        int64
	ConsumedAt       *int64
}

// ReauthToken is one reauth_tokens row. A token is bound either to a Cookie
// session (SessionID set, KeyID empty) or to a per-request device-key
// authentication (KeyID set to device_keys.key_id, SessionID empty); the
// reauth_tokens CHECK constraint forbids both and neither.
type ReauthToken struct {
	ID               string
	TokenHash        string
	AdminPrincipalID string
	SessionID        string
	KeyID            string
	ActionScope      string
	Mode             string
	TargetID         string
	CreatedAt        int64
	ExpiresAt        int64
	ConsumedAt       *int64
}

// AuthFailure is one auth_failures row (staged backoff lockout state).
type AuthFailure struct {
	Bucket          string
	Kind            string
	FailureCount    int64
	WindowStartedAt int64
	LockedUntil     int64
	HasLock         bool
	BackoffStep     int64
	UpdatedAt       int64
}

// ---------------------------------------------------------------- WebAuthn

// CreateWebAuthnCredential inserts a webauthn_credentials row.
func (s *Store) CreateWebAuthnCredential(ctx context.Context, c WebAuthnCredential) error {
	if c.Status == "" {
		c.Status = "active"
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.q.ExecContext(ctx,
			`INSERT INTO webauthn_credentials
			   (id, admin_principal_id, credential_id, public_key, sign_count, aaguid, transports, name,
			    backup_eligible, backup_state, status, created_at, last_used_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.AdminPrincipalID, c.CredentialID, c.PublicKey, c.SignCount,
			nullIfEmpty(c.AAGUID), nullIfEmpty(c.Transports), nullIfEmpty(c.Name),
			boolToInt(c.BackupEligible), boolToInt(c.BackupState), c.Status, c.CreatedAt, nullIntPtr(c.LastUsedAt))
		if err != nil {
			return convertError("insert webauthn_credentials", err)
		}
		return nil
	})
}

func scanWebAuthnCredential(row rowScanner) (WebAuthnCredential, error) {
	var c WebAuthnCredential
	var aaguid, transports, name sql.NullString
	var be, bs int64
	var last sql.NullInt64
	err := row.Scan(&c.ID, &c.AdminPrincipalID, &c.CredentialID, &c.PublicKey, &c.SignCount,
		&aaguid, &transports, &name, &be, &bs, &c.Status, &c.CreatedAt, &last)
	if err != nil {
		return WebAuthnCredential{}, err
	}
	c.AAGUID = aaguid.String
	c.Transports = transports.String
	c.Name = name.String
	c.BackupEligible = be != 0
	c.BackupState = bs != 0
	c.LastUsedAt = int64Ptr(last)
	return c, nil
}

const webauthnColumns = `id, admin_principal_id, credential_id, public_key, sign_count, aaguid, transports, name,
	backup_eligible, backup_state, status, created_at, last_used_at`

// GetWebAuthnCredential returns the credential with id or KindNotFound.
func (s *Store) GetWebAuthnCredential(ctx context.Context, id string) (WebAuthnCredential, error) {
	c, err := scanWebAuthnCredential(s.read.QueryRowContext(ctx,
		`SELECT `+webauthnColumns+` FROM webauthn_credentials WHERE id = ?`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return WebAuthnCredential{}, storeErr(KindNotFound, "webauthn credential not found")
		}
		return WebAuthnCredential{}, convertError("select webauthn_credentials", err)
	}
	return c, nil
}

// GetWebAuthnCredentialByCredentialID returns the credential with the given
// raw credential id or KindNotFound.
func (s *Store) GetWebAuthnCredentialByCredentialID(ctx context.Context, credentialID []byte) (WebAuthnCredential, error) {
	c, err := scanWebAuthnCredential(s.read.QueryRowContext(ctx,
		`SELECT `+webauthnColumns+` FROM webauthn_credentials WHERE credential_id = ?`, credentialID))
	if err != nil {
		if err == sql.ErrNoRows {
			return WebAuthnCredential{}, storeErr(KindNotFound, "webauthn credential not found")
		}
		return WebAuthnCredential{}, convertError("select webauthn_credentials", err)
	}
	return c, nil
}

// ListWebAuthnCredentials returns every WebAuthn credential of a principal,
// ordered by created_at then id.
func (s *Store) ListWebAuthnCredentials(ctx context.Context, principalID string) ([]WebAuthnCredential, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+webauthnColumns+` FROM webauthn_credentials WHERE admin_principal_id = ? ORDER BY created_at, id`, principalID)
	if err != nil {
		return nil, convertError("select webauthn_credentials", err)
	}
	defer rows.Close()
	var out []WebAuthnCredential
	for rows.Next() {
		c, serr := scanWebAuthnCredential(rows)
		if serr != nil {
			return nil, convertError("scan webauthn_credentials", serr)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate webauthn_credentials", err)
	}
	return out, nil
}

// UpdateWebAuthnCredentialUse records a successful assertion: the new sign
// count, backup state and last_used_at.
func (s *Store) UpdateWebAuthnCredentialUse(ctx context.Context, id string, signCount int64, backupState bool, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.q.ExecContext(ctx,
			`UPDATE webauthn_credentials SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE id = ?`,
			signCount, boolToInt(backupState), at, id)
		if err != nil {
			return convertError("update webauthn_credentials", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- TOTP

// CreateTotpCredential inserts a totp_credentials row.
func (s *Store) CreateTotpCredential(ctx context.Context, c TotpCredential) error {
	if c.Algorithm == "" {
		c.Algorithm = "SHA1"
	}
	if c.Digits == 0 {
		c.Digits = 6
	}
	if c.Period == 0 {
		c.Period = 30
	}
	if c.Status == "" {
		c.Status = "active"
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.q.ExecContext(ctx,
			`INSERT INTO totp_credentials
			   (id, admin_principal_id, secret_enc, algorithm, digits, period, used_totp_step, status, created_at, last_used_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.AdminPrincipalID, c.SecretEnc, c.Algorithm, c.Digits, c.Period,
			nullIntPtr(c.UsedTotpStep), c.Status, c.CreatedAt, nullIntPtr(c.LastUsedAt))
		if err != nil {
			return convertError("insert totp_credentials", err)
		}
		return nil
	})
}

func scanTotpCredential(row rowScanner) (TotpCredential, error) {
	var c TotpCredential
	var used, last sql.NullInt64
	err := row.Scan(&c.ID, &c.AdminPrincipalID, &c.SecretEnc, &c.Algorithm, &c.Digits, &c.Period,
		&used, &c.Status, &c.CreatedAt, &last)
	if err != nil {
		return TotpCredential{}, err
	}
	c.UsedTotpStep = int64Ptr(used)
	c.LastUsedAt = int64Ptr(last)
	return c, nil
}

const totpColumns = `id, admin_principal_id, secret_enc, algorithm, digits, period, used_totp_step, status, created_at, last_used_at`

// GetTotpCredential returns the TOTP credential with id or KindNotFound.
func (s *Store) GetTotpCredential(ctx context.Context, id string) (TotpCredential, error) {
	c, err := scanTotpCredential(s.read.QueryRowContext(ctx,
		`SELECT `+totpColumns+` FROM totp_credentials WHERE id = ?`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return TotpCredential{}, storeErr(KindNotFound, "totp credential not found")
		}
		return TotpCredential{}, convertError("select totp_credentials", err)
	}
	return c, nil
}

// ListTotpCredentials returns every TOTP credential of a principal.
func (s *Store) ListTotpCredentials(ctx context.Context, principalID string) ([]TotpCredential, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+totpColumns+` FROM totp_credentials WHERE admin_principal_id = ? ORDER BY created_at, id`, principalID)
	if err != nil {
		return nil, convertError("select totp_credentials", err)
	}
	defer rows.Close()
	var out []TotpCredential
	for rows.Next() {
		c, serr := scanTotpCredential(rows)
		if serr != nil {
			return nil, convertError("scan totp_credentials", serr)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate totp_credentials", err)
	}
	return out, nil
}

// ActivateTotpCredential marks a pending TOTP credential active after its
// enrollment code was verified, recording the used step.
func (s *Store) ActivateTotpCredential(ctx context.Context, id string, usedStep, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		res, err := tx.q.ExecContext(ctx,
			`UPDATE totp_credentials SET status = 'active', used_totp_step = ?, last_used_at = ?
			  WHERE id = ? AND status = 'disabled'`, usedStep, at, id)
		if err != nil {
			return convertError("activate totp_credentials", err)
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return storeErr(KindNotFound, "pending totp credential not found")
		}
		return nil
	})
}

// MarkTotpStepUsed atomically records step as the used TOTP step. It returns
// false when the credential is not active or when step is not greater than the
// already used maximum (replay rejection, used_totp_step).
func (s *Store) MarkTotpStepUsed(ctx context.Context, id string, step, at int64) (bool, error) {
	var updated bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, err := tx.q.ExecContext(ctx,
			`UPDATE totp_credentials SET used_totp_step = ?, last_used_at = ?
			  WHERE id = ? AND status = 'active' AND (used_totp_step IS NULL OR used_totp_step < ?)`,
			step, at, id, step)
		if err != nil {
			return convertError("update totp_credentials step", err)
		}
		n, _ := res.RowsAffected()
		updated = n == 1
		return nil
	})
	return updated, err
}

// ---------------------------------------------------------------- Device keys

// CreateDeviceKey inserts a device_keys row.
func (s *Store) CreateDeviceKey(ctx context.Context, k DeviceKey) error {
	if k.Status == "" {
		k.Status = "active"
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.q.ExecContext(ctx,
			`INSERT INTO device_keys
			   (id, admin_principal_id, key_id, jkt, alg, public_key, label, status, created_at, last_used_at, revoked_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			k.ID, k.AdminPrincipalID, k.KeyID, k.JKT, k.Alg, k.PublicKey, nullIfEmpty(k.Label),
			k.Status, k.CreatedAt, nullIntPtr(k.LastUsedAt), nullIntPtr(k.RevokedAt))
		if err != nil {
			return convertError("insert device_keys", err)
		}
		return nil
	})
}

func scanDeviceKey(row rowScanner) (DeviceKey, error) {
	var k DeviceKey
	var label sql.NullString
	var last, revoked sql.NullInt64
	err := row.Scan(&k.ID, &k.AdminPrincipalID, &k.KeyID, &k.JKT, &k.Alg, &k.PublicKey,
		&label, &k.Status, &k.CreatedAt, &last, &revoked)
	if err != nil {
		return DeviceKey{}, err
	}
	k.Label = label.String
	k.LastUsedAt = int64Ptr(last)
	k.RevokedAt = int64Ptr(revoked)
	return k, nil
}

const deviceKeyColumns = `id, admin_principal_id, key_id, jkt, alg, public_key, label, status, created_at, last_used_at, revoked_at`

// GetDeviceKeyByKeyID returns the device key with key_id or KindNotFound.
func (s *Store) GetDeviceKeyByKeyID(ctx context.Context, keyID string) (DeviceKey, error) {
	k, err := scanDeviceKey(s.read.QueryRowContext(ctx,
		`SELECT `+deviceKeyColumns+` FROM device_keys WHERE key_id = ?`, keyID))
	if err != nil {
		if err == sql.ErrNoRows {
			return DeviceKey{}, storeErr(KindNotFound, "device key not found")
		}
		return DeviceKey{}, convertError("select device_keys", err)
	}
	return k, nil
}

// GetDeviceKeyByJKT returns the device key with the RFC 7638 thumbprint or KindNotFound.
func (s *Store) GetDeviceKeyByJKT(ctx context.Context, jkt string) (DeviceKey, error) {
	k, err := scanDeviceKey(s.read.QueryRowContext(ctx,
		`SELECT `+deviceKeyColumns+` FROM device_keys WHERE jkt = ?`, jkt))
	if err != nil {
		if err == sql.ErrNoRows {
			return DeviceKey{}, storeErr(KindNotFound, "device key not found")
		}
		return DeviceKey{}, convertError("select device_keys", err)
	}
	return k, nil
}

// GetDeviceKey returns the device key with id or KindNotFound.
func (s *Store) GetDeviceKey(ctx context.Context, id string) (DeviceKey, error) {
	k, err := scanDeviceKey(s.read.QueryRowContext(ctx,
		`SELECT `+deviceKeyColumns+` FROM device_keys WHERE id = ?`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return DeviceKey{}, storeErr(KindNotFound, "device key not found")
		}
		return DeviceKey{}, convertError("select device_keys", err)
	}
	return k, nil
}

// ListDeviceKeys returns every device key of a principal.
func (s *Store) ListDeviceKeys(ctx context.Context, principalID string) ([]DeviceKey, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+deviceKeyColumns+` FROM device_keys WHERE admin_principal_id = ? ORDER BY created_at, id`, principalID)
	if err != nil {
		return nil, convertError("select device_keys", err)
	}
	defer rows.Close()
	var out []DeviceKey
	for rows.Next() {
		k, serr := scanDeviceKey(rows)
		if serr != nil {
			return nil, convertError("scan device_keys", serr)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate device_keys", err)
	}
	return out, nil
}

// TouchDeviceKey updates last_used_at of a device key.
func (s *Store) TouchDeviceKey(ctx context.Context, id string, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx, `UPDATE device_keys SET last_used_at = ? WHERE id = ?`, at, id); err != nil {
			return convertError("update device_keys", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- Sessions

// CreateConsoleSession inserts a console_sessions row.
func (s *Store) CreateConsoleSession(ctx context.Context, c ConsoleSession) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.q.ExecContext(ctx,
			`INSERT INTO console_sessions
			   (id, session_hash, admin_principal_id, auth_method, csrf_token_hash, ua_hash, initial_ip_hash,
			    created_at, last_seen_at, idle_expires_at, max_expires_at, revoked_at, revoke_reason)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.SessionHash, c.AdminPrincipalID, c.AuthMethod, nullIfEmpty(c.CSRFTokenHash),
			c.UAHash, c.InitialIPHash, c.CreatedAt, c.LastSeenAt, c.IdleExpiresAt, c.MaxExpiresAt,
			nullIntPtr(c.RevokedAt), nullIfEmpty(c.RevokeReason))
		if err != nil {
			return convertError("insert console_sessions", err)
		}
		return nil
	})
}

func scanConsoleSession(row rowScanner) (ConsoleSession, error) {
	var c ConsoleSession
	var csrf, revokeReason sql.NullString
	var revoked sql.NullInt64
	err := row.Scan(&c.ID, &c.SessionHash, &c.AdminPrincipalID, &c.AuthMethod, &csrf, &c.UAHash,
		&c.InitialIPHash, &c.CreatedAt, &c.LastSeenAt, &c.IdleExpiresAt, &c.MaxExpiresAt, &revoked, &revokeReason)
	if err != nil {
		return ConsoleSession{}, err
	}
	c.CSRFTokenHash = csrf.String
	c.RevokedAt = int64Ptr(revoked)
	c.RevokeReason = revokeReason.String
	return c, nil
}

const consoleSessionColumns = `id, session_hash, admin_principal_id, auth_method, csrf_token_hash, ua_hash,
	initial_ip_hash, created_at, last_seen_at, idle_expires_at, max_expires_at, revoked_at, revoke_reason`

// GetConsoleSessionByHash returns the session with session_hash or KindNotFound.
func (s *Store) GetConsoleSessionByHash(ctx context.Context, sessionHash string) (ConsoleSession, error) {
	c, err := scanConsoleSession(s.read.QueryRowContext(ctx,
		`SELECT `+consoleSessionColumns+` FROM console_sessions WHERE session_hash = ?`, sessionHash))
	if err != nil {
		if err == sql.ErrNoRows {
			return ConsoleSession{}, storeErr(KindNotFound, "console session not found")
		}
		return ConsoleSession{}, convertError("select console_sessions", err)
	}
	return c, nil
}

// GetConsoleSession returns the session with id or KindNotFound.
func (s *Store) GetConsoleSession(ctx context.Context, id string) (ConsoleSession, error) {
	c, err := scanConsoleSession(s.read.QueryRowContext(ctx,
		`SELECT `+consoleSessionColumns+` FROM console_sessions WHERE id = ?`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return ConsoleSession{}, storeErr(KindNotFound, "console session not found")
		}
		return ConsoleSession{}, convertError("select console_sessions", err)
	}
	return c, nil
}

// TouchConsoleSession updates last_seen_at and idle_expires_at of a session.
func (s *Store) TouchConsoleSession(ctx context.Context, id string, lastSeen, idleExpiresAt int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE console_sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ? AND revoked_at IS NULL`,
			lastSeen, idleExpiresAt, id); err != nil {
			return convertError("update console_sessions", err)
		}
		return nil
	})
}

// RevokeConsoleSession revokes one session (idempotent for an already revoked row).
func (s *Store) RevokeConsoleSession(ctx context.Context, id, reason string, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE console_sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`,
			at, reason, id); err != nil {
			return convertError("revoke console_sessions", err)
		}
		return nil
	})
}

// RevokeConsoleSessionsByPrincipal revokes every active session of a principal.
func (s *Store) RevokeConsoleSessionsByPrincipal(ctx context.Context, principalID, reason string, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE console_sessions SET revoked_at = ?, revoke_reason = ? WHERE admin_principal_id = ? AND revoked_at IS NULL`,
			at, reason, principalID); err != nil {
			return convertError("revoke console_sessions", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- Challenges

// CreateConsoleChallenge inserts a console_challenges row.
func (s *Store) CreateConsoleChallenge(ctx context.Context, c ConsoleChallenge) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO console_challenges
			   (id, challenge_hash, admin_principal_id, purpose, payload_json, created_at, expires_at, consumed_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.ChallengeHash, nullIfEmpty(c.AdminPrincipalID), c.Purpose, nullIfEmpty(c.PayloadJSON),
			c.CreatedAt, c.ExpiresAt, nullIntPtr(c.ConsumedAt)); err != nil {
			return convertError("insert console_challenges", err)
		}
		return nil
	})
}

func scanConsoleChallenge(row rowScanner) (ConsoleChallenge, error) {
	var c ConsoleChallenge
	var principal, payload sql.NullString
	var consumed sql.NullInt64
	err := row.Scan(&c.ID, &c.ChallengeHash, &principal, &c.Purpose, &payload, &c.CreatedAt, &c.ExpiresAt, &consumed)
	if err != nil {
		return ConsoleChallenge{}, err
	}
	c.AdminPrincipalID = principal.String
	c.PayloadJSON = payload.String
	c.ConsumedAt = int64Ptr(consumed)
	return c, nil
}

// ConsumeConsoleChallenge atomically marks a challenge used and returns its
// row. A missing, expired or already consumed challenge yields KindNotFound so
// every ceremony is single-use and time-limited.
func (s *Store) ConsumeConsoleChallenge(ctx context.Context, id string, now int64) (ConsoleChallenge, error) {
	var out ConsoleChallenge
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE console_challenges SET consumed_at = ?
			  WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`, now, id, now)
		if eerr != nil {
			return convertError("consume console_challenges", eerr)
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return storeErr(KindNotFound, "challenge is unknown, expired or already consumed")
		}
		row := tx.q.QueryRowContext(ctx,
			`SELECT id, challenge_hash, admin_principal_id, purpose, payload_json, created_at, expires_at, consumed_at
			   FROM console_challenges WHERE id = ?`, id)
		c, serr := scanConsoleChallenge(row)
		if serr != nil {
			return convertError("select console_challenges", serr)
		}
		out = c
		return nil
	})
	if err != nil {
		return ConsoleChallenge{}, err
	}
	return out, nil
}

// DeleteExpiredConsoleChallenges removes challenges past their expiry.
func (s *Store) DeleteExpiredConsoleChallenges(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx, `DELETE FROM console_challenges WHERE expires_at <= ?`, now)
		if eerr != nil {
			return convertError("delete console_challenges", eerr)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// ---------------------------------------------------------------- Reauth

// CreateReauthToken inserts a reauth_tokens row.
func (s *Store) CreateReauthToken(ctx context.Context, t ReauthToken) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO reauth_tokens
			   (id, token_hash, admin_principal_id, session_id, key_id, action_scope, mode, target_id, created_at, expires_at, consumed_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			t.ID, t.TokenHash, t.AdminPrincipalID, nullIfEmpty(t.SessionID), nullIfEmpty(t.KeyID), t.ActionScope, t.Mode,
			nullIfEmpty(t.TargetID), t.CreatedAt, t.ExpiresAt, nullIntPtr(t.ConsumedAt)); err != nil {
			return convertError("insert reauth_tokens", err)
		}
		return nil
	})
}

func scanReauthToken(row rowScanner) (ReauthToken, error) {
	var t ReauthToken
	var sessionID, keyID, target sql.NullString
	var consumed sql.NullInt64
	err := row.Scan(&t.ID, &t.TokenHash, &t.AdminPrincipalID, &sessionID, &keyID, &t.ActionScope, &t.Mode,
		&target, &t.CreatedAt, &t.ExpiresAt, &consumed)
	if err != nil {
		return ReauthToken{}, err
	}
	t.SessionID = sessionID.String
	t.KeyID = keyID.String
	t.TargetID = target.String
	t.ConsumedAt = int64Ptr(consumed)
	return t, nil
}

// GetReauthTokenByHash returns the reauth token with token_hash or KindNotFound.
func (s *Store) GetReauthTokenByHash(ctx context.Context, tokenHash string) (ReauthToken, error) {
	t, err := scanReauthToken(s.read.QueryRowContext(ctx,
		`SELECT id, token_hash, admin_principal_id, session_id, key_id, action_scope, mode, target_id,
		        created_at, expires_at, consumed_at
		   FROM reauth_tokens WHERE token_hash = ?`, tokenHash))
	if err != nil {
		if err == sql.ErrNoRows {
			return ReauthToken{}, storeErr(KindNotFound, "reauth token not found")
		}
		return ReauthToken{}, convertError("select reauth_tokens", err)
	}
	return t, nil
}

// ConsumeReauthTokenSingleUse atomically consumes a single-use reauth token
// bound to targetID. It returns false when the token is already consumed,
// expired, not single-use or bound to another target.
func (s *Store) ConsumeReauthTokenSingleUse(ctx context.Context, id, targetID string, now int64) (bool, error) {
	var ok bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE reauth_tokens SET consumed_at = ?
			  WHERE id = ? AND mode = 'single_use' AND target_id = ? AND consumed_at IS NULL AND expires_at > ?`,
			now, id, targetID, now)
		if eerr != nil {
			return convertError("consume reauth_tokens", eerr)
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// ---------------------------------------------------------------- Credential guard

type credentialLocation struct {
	table  string
	status string
	isMFA  bool
}

// locateCredential finds credentialID across the three credential tables.
func locateCredential(ctx context.Context, q querier, principalID, credentialID string) (credentialLocation, error) {
	has := func(table string) (string, bool, error) {
		var status string
		err := q.QueryRowContext(ctx,
			`SELECT status FROM `+table+` WHERE id = ? AND admin_principal_id = ?`, credentialID, principalID).Scan(&status)
		if err == nil {
			return status, true, nil
		}
		if err == sql.ErrNoRows {
			return "", false, nil
		}
		return "", false, convertError("select credential", err)
	}
	if st, ok, err := has("webauthn_credentials"); err != nil {
		return credentialLocation{}, err
	} else if ok {
		return credentialLocation{table: "webauthn_credentials", status: st, isMFA: true}, nil
	}
	if st, ok, err := has("totp_credentials"); err != nil {
		return credentialLocation{}, err
	} else if ok {
		return credentialLocation{table: "totp_credentials", status: st, isMFA: true}, nil
	}
	if st, ok, err := has("device_keys"); err != nil {
		return credentialLocation{}, err
	} else if ok {
		return credentialLocation{table: "device_keys", status: st, isMFA: false}, nil
	}
	return credentialLocation{}, storeErr(KindNotFound, "console credential not found")
}

func countActiveCredentials(ctx context.Context, q querier, principalID string) (mfa, total int64, err error) {
	count := func(table string) (int64, error) {
		var n int64
		if e := q.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM `+table+` WHERE admin_principal_id = ? AND status = 'active'`, principalID).Scan(&n); e != nil {
			return 0, convertError("count credentials", e)
		}
		return n, nil
	}
	w, err := count("webauthn_credentials")
	if err != nil {
		return 0, 0, err
	}
	t, err := count("totp_credentials")
	if err != nil {
		return 0, 0, err
	}
	d, err := count("device_keys")
	if err != nil {
		return 0, 0, err
	}
	return w + t, w + t + d, nil
}

// checkLastCredential refuses a disable/delete of an active credential when
// it would leave the principal without any credential, or without any MFA
// factor (WebAuthn / TOTP). The check and the mutation run in one transaction.
func mutateCredentialStatus(ctx context.Context, tx *Tx, principalID, credentialID string, newStatus string, deleteRow bool) error {
	loc, err := locateCredential(ctx, tx.q, principalID, credentialID)
	if err != nil {
		return err
	}
	if err := checkLastCredentialTx(ctx, tx, principalID, loc); err != nil {
		return err
	}
	if deleteRow {
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM `+loc.table+` WHERE id = ?`, credentialID); err != nil {
			return convertError("delete credential", err)
		}
		return nil
	}
	if _, err := tx.q.ExecContext(ctx, `UPDATE `+loc.table+` SET status = ? WHERE id = ?`, newStatus, credentialID); err != nil {
		return convertError("update credential status", err)
	}
	return nil
}

func checkLastCredentialTx(ctx context.Context, tx *Tx, principalID string, loc credentialLocation) error {
	if loc.status != "active" {
		return nil // disabling/deleting an already inactive credential cannot lock an admin out
	}
	mfa, total, err := countActiveCredentials(ctx, tx.q, principalID)
	if err != nil {
		return err
	}
	if loc.isMFA {
		if mfa-1 <= 0 {
			return ErrLastCredential
		}
		return nil
	}
	if total-1 <= 0 {
		return ErrLastCredential
	}
	return nil
}

// DisableCredential sets status='disabled' on a credential of principalID.
// It returns ErrLastCredential when the credential is the last active Console
// credential or the last active MFA factor, and KindNotFound when no such
// credential belongs to the principal.
func (s *Store) DisableCredential(ctx context.Context, principalID, credentialID string) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		return mutateCredentialStatus(ctx, tx, principalID, credentialID, "disabled", false)
	})
}

// DeleteCredential deletes a credential row of principalID with the same
// last-credential protection as DisableCredential.
func (s *Store) DeleteCredential(ctx context.Context, principalID, credentialID string) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		return mutateCredentialStatus(ctx, tx, principalID, credentialID, "", true)
	})
}

// ---------------------------------------------------------------- Auth failures

// GetAuthFailure returns the lockout row for (bucket, kind), if any.
func (s *Store) GetAuthFailure(ctx context.Context, bucket, kind string) (AuthFailure, bool, error) {
	var a AuthFailure
	var locked sql.NullInt64
	err := s.read.QueryRowContext(ctx,
		`SELECT bucket, kind, failure_count, window_started_at, locked_until, backoff_step, updated_at
		   FROM auth_failures WHERE bucket = ? AND kind = ?`, bucket, kind).
		Scan(&a.Bucket, &a.Kind, &a.FailureCount, &a.WindowStartedAt, &locked, &a.BackoffStep, &a.UpdatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return AuthFailure{}, false, nil
		}
		return AuthFailure{}, false, convertError("select auth_failures", err)
	}
	if locked.Valid {
		a.LockedUntil = locked.Int64
		a.HasLock = true
	}
	return a, true, nil
}

// RecordAuthFailure increments the failure counter for (bucket, kind) inside a
// write transaction and lets compute derive the next lock state from the
// previous row and the current time.
func (s *Store) RecordAuthFailure(ctx context.Context, bucket, kind string, now int64, compute func(prev AuthFailure, exists bool, now int64) AuthFailure) (AuthFailure, error) {
	var out AuthFailure
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		prev := AuthFailure{Bucket: bucket, Kind: kind}
		exists := false
		var locked sql.NullInt64
		err := tx.q.QueryRowContext(ctx,
			`SELECT failure_count, window_started_at, locked_until, backoff_step, updated_at
			   FROM auth_failures WHERE bucket = ? AND kind = ?`, bucket, kind).
			Scan(&prev.FailureCount, &prev.WindowStartedAt, &locked, &prev.BackoffStep, &prev.UpdatedAt)
		if err == nil {
			exists = true
			if locked.Valid {
				prev.LockedUntil = locked.Int64
				prev.HasLock = true
			}
		} else if err != sql.ErrNoRows {
			return convertError("select auth_failures", err)
		}
		next := compute(prev, exists, now)
		next.Bucket = bucket
		next.Kind = kind
		next.UpdatedAt = now
		var lockVal any
		if next.HasLock {
			lockVal = next.LockedUntil
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO auth_failures (bucket, kind, failure_count, window_started_at, locked_until, backoff_step, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(bucket, kind) DO UPDATE SET
			   failure_count = excluded.failure_count,
			   window_started_at = excluded.window_started_at,
			   locked_until = excluded.locked_until,
			   backoff_step = excluded.backoff_step,
			   updated_at = excluded.updated_at`,
			next.Bucket, next.Kind, next.FailureCount, next.WindowStartedAt, lockVal, next.BackoffStep, next.UpdatedAt); err != nil {
			return convertError("upsert auth_failures", err)
		}
		out = next
		return nil
	})
	if err != nil {
		return AuthFailure{}, err
	}
	return out, nil
}

// ClearAuthFailure removes the lockout row for (bucket, kind) after a
// successful authentication.
func (s *Store) ClearAuthFailure(ctx context.Context, bucket, kind string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM auth_failures WHERE bucket = ? AND kind = ?`, bucket, kind); err != nil {
			return convertError("delete auth_failures", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- DPoP nonces

// ConsumeDPoPNonce atomically marks a server-issued DPoP nonce as used. It
// returns false when the nonce is unknown, expired or already used.
func (s *Store) ConsumeDPoPNonce(ctx context.Context, nonceHash string, now int64) (bool, error) {
	var ok bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE dpop_nonces SET used_at = ? WHERE nonce_hash = ? AND expires_at > ? AND used_at IS NULL`,
			now, nonceHash, now)
		if eerr != nil {
			return convertError("update dpop_nonces", eerr)
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// ---------------------------------------------------------------- helpers

func int64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	out := v.Int64
	return &out
}

func nullIntPtr(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}
