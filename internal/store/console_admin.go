package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// ---------------------------------------------------------------- principals

const principalColumns = `id, kind, name, display_name, status, is_console_admin,
  wake_policy, notify_json, wake_config_json, created_at, updated_at, disabled_at`

func scanPrincipal(row rowScanner) (Principal, error) {
	var p Principal
	var display, notifyJSON, wakeConfig sql.NullString
	var admin int64
	var disabled sql.NullInt64
	if err := row.Scan(&p.ID, &p.Kind, &p.Name, &display, &p.Status, &admin,
		&p.WakePolicy, &notifyJSON, &wakeConfig, &p.CreatedAt, &p.UpdatedAt, &disabled); err != nil {
		return Principal{}, err
	}
	p.DisplayName = display.String
	p.IsConsoleAdmin = admin != 0
	p.NotifyJSON = notifyJSON.String
	p.WakeConfigJSON = wakeConfig.String
	p.DisabledAt = disabled.Int64
	return p, nil
}

// ListPrincipals returns principals ordered by created_at then id. kind and
// status are optional filters ("" = no filter).
func (s *Store) ListPrincipals(ctx context.Context, kind, status string) ([]Principal, error) {
	q := `SELECT ` + principalColumns + ` FROM principals WHERE 1=1`
	var args []any
	if kind != "" {
		q += ` AND kind = ?`
		args = append(args, kind)
	}
	if status != "" {
		q += ` AND status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY created_at, id`
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select principals", err)
	}
	defer rows.Close()
	var out []Principal
	for rows.Next() {
		p, serr := scanPrincipal(rows)
		if serr != nil {
			return nil, convertError("scan principals", serr)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate principals", err)
	}
	return out, nil
}

// UpdatePrincipal replaces the mutable columns of an existing principal row.
func (s *Store) UpdatePrincipal(ctx context.Context, p Principal) error {
	if p.WakePolicy == "" {
		p.WakePolicy = "none"
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		res, err := tx.q.ExecContext(ctx,
			`UPDATE principals
			    SET name = ?, display_name = ?, status = ?, is_console_admin = ?,
			        wake_policy = ?, notify_json = ?, wake_config_json = ?,
			        updated_at = ?, disabled_at = ?
			  WHERE id = ?`,
			p.Name, nullIfEmpty(p.DisplayName), p.Status, boolToInt(p.IsConsoleAdmin),
			p.WakePolicy, nullIfEmpty(p.NotifyJSON), nullIfEmpty(p.WakeConfigJSON),
			p.UpdatedAt, nullIfZero(p.DisabledAt), p.ID)
		if err != nil {
			return convertError("update principals", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return storeErr(KindNotFound, "principal not found")
		}
		return nil
	})
}

// CountActiveConsoleAdminsExcluding counts active Console administrators other
// than excludeID.
func (s *Store) CountActiveConsoleAdminsExcluding(ctx context.Context, excludeID string) (int64, error) {
	var n int64
	if err := s.read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM principals WHERE is_console_admin = 1 AND status = 'active' AND id != ?`,
		excludeID).Scan(&n); err != nil {
		return 0, convertError("count principals", err)
	}
	return n, nil
}

// DeletePrincipalCascade removes a principal and every row that references it
// (credentials, sessions, reauth tokens, tokens, token families, grants). It
// returns KindNotFound when the principal does not exist.
func (s *Store) DeletePrincipalCascade(ctx context.Context, id string) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		var exists int
		if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM principals WHERE id = ?`, id).Scan(&exists); err != nil {
			return convertError("select principals", err)
		}
		if exists == 0 {
			return storeErr(KindNotFound, "principal not found")
		}
		stmts := []string{
			`DELETE FROM reauth_tokens WHERE admin_principal_id = ?`,
			`DELETE FROM console_sessions WHERE admin_principal_id = ?`,
			`DELETE FROM webauthn_credentials WHERE admin_principal_id = ?`,
			`DELETE FROM totp_credentials WHERE admin_principal_id = ?`,
			`DELETE FROM device_keys WHERE admin_principal_id = ?`,
			`DELETE FROM tokens WHERE principal_id = ?`,
			`DELETE FROM token_families WHERE principal_id = ?`,
			`DELETE FROM principal_grants WHERE principal_id = ?`,
			`DELETE FROM principals WHERE id = ?`,
		}
		for _, q := range stmts {
			if _, err := tx.q.ExecContext(ctx, q, id); err != nil {
				return convertError("delete principal cascade", err)
			}
		}
		return nil
	})
}

// ---------------------------------------------------------------- principal_grants

// PrincipalGrants is one principal_grants row.
type PrincipalGrants struct {
	PrincipalID string
	Version     int64
	ETag        string
	RulesJSON   string
	UpdatedAt   int64
	UpdatedBy   string
}

// GetPrincipalGrants returns the grants row of principalID, or KindNotFound.
func (s *Store) GetPrincipalGrants(ctx context.Context, principalID string) (PrincipalGrants, error) {
	var g PrincipalGrants
	var by sql.NullString
	err := s.read.QueryRowContext(ctx,
		`SELECT principal_id, version, etag, rules_json, updated_at, updated_by
		   FROM principal_grants WHERE principal_id = ?`, principalID).
		Scan(&g.PrincipalID, &g.Version, &g.ETag, &g.RulesJSON, &g.UpdatedAt, &by)
	if err != nil {
		if err == sql.ErrNoRows {
			return PrincipalGrants{}, storeErr(KindNotFound, "principal grants not found")
		}
		return PrincipalGrants{}, convertError("select principal_grants", err)
	}
	g.UpdatedBy = by.String
	return g, nil
}

// PutPrincipalGrants implements optimistic locking on the ETag: when
// expectedETag is non-empty the row is written only if its current etag
// matches (a missing row matches expectedETag == "\"1\""). It returns the
// stored row and changed=false when the precondition failed.
func (s *Store) PutPrincipalGrants(ctx context.Context, g PrincipalGrants, expectedETag string) (PrincipalGrants, bool, error) {
	var out PrincipalGrants
	var changed bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		cur, curErr := scanGrantsRow(tx.q.QueryRowContext(ctx,
			`SELECT principal_id, version, etag, rules_json, updated_at, updated_by
			   FROM principal_grants WHERE principal_id = ?`, g.PrincipalID))
		if curErr != nil && curErr != sql.ErrNoRows {
			return convertError("select principal_grants", curErr)
		}
		exists := curErr == nil
		currentETag := `"1"`
		nextVersion := int64(2)
		if exists {
			currentETag = cur.ETag
			nextVersion = cur.Version + 1
		}
		if expectedETag != currentETag {
			out = cur
			return nil
		}
		next := g
		next.Version = nextVersion
		next.ETag = `"` + itoa64(nextVersion) + `"`
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO principal_grants (principal_id, version, etag, rules_json, updated_at, updated_by)
			 VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT(principal_id) DO UPDATE SET
			   version = excluded.version, etag = excluded.etag,
			   rules_json = excluded.rules_json, updated_at = excluded.updated_at,
			   updated_by = excluded.updated_by`,
			next.PrincipalID, next.Version, next.ETag, next.RulesJSON, next.UpdatedAt, nullIfEmpty(next.UpdatedBy)); err != nil {
			return convertError("upsert principal_grants", err)
		}
		out = next
		changed = true
		return nil
	})
	return out, changed, err
}

func scanGrantsRow(row *sql.Row) (PrincipalGrants, error) {
	var g PrincipalGrants
	var by sql.NullString
	if err := row.Scan(&g.PrincipalID, &g.Version, &g.ETag, &g.RulesJSON, &g.UpdatedAt, &by); err != nil {
		return PrincipalGrants{}, err
	}
	g.UpdatedBy = by.String
	return g, nil
}

// ---------------------------------------------------------------- OAuth admin

// GetAuthorizeRequestByCodeHMAC returns the request whose 8-digit code HMAC is
// codeHMAC, or KindNotFound.
func (s *Store) GetAuthorizeRequestByCodeHMAC(ctx context.Context, codeHMAC string) (AuthorizeRequest, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT `+authorizeRequestColumns+` FROM oauth_authorize_requests WHERE code_hmac = ?`, codeHMAC)
	r, err := scanAuthorizeRequest(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return AuthorizeRequest{}, storeErr(KindNotFound, "oauth authorize request not found")
		}
		return AuthorizeRequest{}, convertError("select oauth_authorize_requests by code", err)
	}
	return r, nil
}

// MarkAuthorizeRequestLookedUp records a successful lookup: status issued →
// looked_up, looked_up_at and the computed phishing level.
func (s *Store) MarkAuthorizeRequestLookedUp(ctx context.Context, requestID, phishingLevel string, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests
			    SET status = CASE WHEN status = 'issued' THEN 'looked_up' ELSE status END,
			        looked_up_at = COALESCE(looked_up_at, ?), phishing_level = ?
			  WHERE request_id = ? AND status IN ('issued','looked_up')`,
			at, nullIfEmpty(phishingLevel), requestID); err != nil {
			return convertError("update oauth_authorize_requests lookup", err)
		}
		return nil
	})
}

// SetAuthorizeRequestAck stores the phishing level and the
// acknowledge_redirect_host confirmation of a decision.
func (s *Store) SetAuthorizeRequestAck(ctx context.Context, requestID, phishingLevel string, ack bool) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests SET phishing_level = ?, acknowledged_redirect_host = ? WHERE request_id = ?`,
			nullIfEmpty(phishingLevel), boolToInt(ack), requestID); err != nil {
			return convertError("update oauth_authorize_requests ack", err)
		}
		return nil
	})
}

// ListOAuthClients returns every oauth_clients row ordered by created_at, client_id.
func (s *Store) ListOAuthClients(ctx context.Context) ([]OAuthClient, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+oauthClientColumns+` FROM oauth_clients ORDER BY created_at, client_id`)
	if err != nil {
		return nil, convertError("select oauth_clients", err)
	}
	defer rows.Close()
	var out []OAuthClient
	for rows.Next() {
		c, serr := scanOAuthClient(rows)
		if serr != nil {
			return nil, convertError("scan oauth_clients", serr)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate oauth_clients", err)
	}
	return out, nil
}

// ListPendingDCRClients returns pending_approval DCR clients that have not
// expired at now.
func (s *Store) ListPendingDCRClients(ctx context.Context, now int64) ([]OAuthClient, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+oauthClientColumns+` FROM oauth_clients
		  WHERE registration_method = 'dcr' AND registration_status = 'pending_approval'
		    AND (expires_at IS NULL OR expires_at > ?)
		  ORDER BY created_at, client_id`, now)
	if err != nil {
		return nil, convertError("select pending oauth_clients", err)
	}
	defer rows.Close()
	var out []OAuthClient
	for rows.Next() {
		c, serr := scanOAuthClient(rows)
		if serr != nil {
			return nil, convertError("scan pending oauth_clients", serr)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate pending oauth_clients", err)
	}
	return out, nil
}

// ApproveOAuthClient moves a pending_approval client to approved once. It
// returns false when the client was not pending (already decided).
func (s *Store) ApproveOAuthClient(ctx context.Context, clientID, approvedBy string, at int64) (bool, error) {
	var ok bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE oauth_clients
			    SET registration_status = 'approved', approved_at = ?, approved_by = ?, expires_at = NULL
			  WHERE client_id = ? AND registration_status = 'pending_approval'`,
			at, nullIfEmpty(approvedBy), clientID)
		if eerr != nil {
			return convertError("approve oauth_clients", eerr)
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// DeleteOAuthClient removes a client row. It returns false when absent.
func (s *Store) DeleteOAuthClient(ctx context.Context, clientID string) (bool, error) {
	var ok bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx, `DELETE FROM oauth_clients WHERE client_id = ?`, clientID)
		if eerr != nil {
			return convertError("delete oauth_clients", eerr)
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// UpdateOAuthClientAdmin updates the mutable fields of a pre-registered client.
// It returns false when the client does not exist.
func (s *Store) UpdateOAuthClientAdmin(ctx context.Context, c OAuthClient) (bool, error) {
	uris, err := json.Marshal(nonNilStrings(c.RedirectURIs))
	if err != nil {
		return false, storeErr(KindInvalid, "oauth_clients.redirect_uris is not a valid string list")
	}
	hosts, err := json.Marshal(nonNilStrings(c.RedirectHosts))
	if err != nil {
		return false, storeErr(KindInvalid, "oauth_clients.redirect_hosts is not a valid string list")
	}
	grants, err := json.Marshal(nonNilStrings(c.GrantTypes))
	if err != nil {
		return false, storeErr(KindInvalid, "oauth_clients.grant_types is not a valid string list")
	}
	responses, err := json.Marshal(nonNilStrings(c.ResponseTypes))
	if err != nil {
		return false, storeErr(KindInvalid, "oauth_clients.response_types is not a valid string list")
	}
	var ok bool
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE oauth_clients
			    SET client_secret_hash = ?, client_name = ?, client_uri = ?,
			        redirect_uris = ?, redirect_hosts = ?, grant_types = ?, response_types = ?,
			        scope = ?, token_endpoint_auth_method = ?, is_trusted_console = ?, metadata_json = ?
			  WHERE client_id = ? AND registration_method = 'pre_registered'`,
			nullIfEmpty(c.ClientSecretHash), c.ClientName, nullIfEmpty(c.ClientURI),
			string(uris), string(hosts), string(grants), string(responses),
			c.Scope, c.TokenEndpointAuthMethod, boolToInt(c.IsTrustedConsole), nullIfEmpty(c.MetadataJSON),
			c.ClientID)
		if eerr != nil {
			return convertError("update oauth_clients", eerr)
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// ---------------------------------------------------------------- tokens & sessions

// ListTokens returns tokens ordered by issued_at DESC, id. principalID,
// audience and activeOnly are optional filters.
func (s *Store) ListTokens(ctx context.Context, principalID, audience string, activeOnly bool, now int64) ([]Token, error) {
	q := `SELECT ` + tokenColumns + ` FROM tokens WHERE 1=1`
	var args []any
	if principalID != "" {
		q += ` AND principal_id = ?`
		args = append(args, principalID)
	}
	if audience != "" {
		q += ` AND audience = ?`
		args = append(args, audience)
	}
	if activeOnly {
		q += ` AND revoked_at IS NULL AND expires_at > ?`
		args = append(args, now)
	}
	q += ` ORDER BY issued_at DESC, id DESC`
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select tokens", err)
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		t, serr := scanToken(rows)
		if serr != nil {
			return nil, convertError("scan tokens", serr)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate tokens", err)
	}
	return out, nil
}

// GetToken returns the token row with id or KindNotFound.
func (s *Store) GetToken(ctx context.Context, id string) (Token, error) {
	row := s.read.QueryRowContext(ctx, `SELECT `+tokenColumns+` FROM tokens WHERE id = ?`, id)
	t, err := scanToken(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return Token{}, storeErr(KindNotFound, "token not found")
		}
		return Token{}, convertError("select tokens", err)
	}
	return t, nil
}

// InsertToken inserts one tokens row.
func (s *Store) InsertToken(ctx context.Context, t Token) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		return tx.insertToken(ctx, t)
	})
}

// RevokeAllForPrincipal revokes every active token, token family and Console
// session of principalID and reports how many tokens and sessions changed.
func (s *Store) RevokeAllForPrincipal(ctx context.Context, principalID, reason string, at int64) (int64, int64, error) {
	var tokens, sessions int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE tokens SET revoked_at = ?, revoked_reason = ?
			  WHERE principal_id = ? AND revoked_at IS NULL`, at, nullIfEmpty(reason), principalID)
		if eerr != nil {
			return convertError("revoke tokens", eerr)
		}
		tokens, _ = res.RowsAffected()
		if _, eerr = tx.q.ExecContext(ctx,
			`UPDATE token_families SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = COALESCE(revoked_reason, ?)
			  WHERE principal_id = ? AND revoked_at IS NULL`, at, nullIfEmpty(reason), principalID); eerr != nil {
			return convertError("revoke token_families", eerr)
		}
		res, eerr = tx.q.ExecContext(ctx,
			`UPDATE console_sessions SET revoked_at = ?, revoke_reason = ?
			  WHERE admin_principal_id = ? AND revoked_at IS NULL`, at, nullIfEmpty(reason), principalID)
		if eerr != nil {
			return convertError("revoke console_sessions", eerr)
		}
		sessions, _ = res.RowsAffected()
		return nil
	})
	return tokens, sessions, err
}

// ListConsoleSessions returns Console sessions ordered by created_at DESC, id.
// principalID is an optional filter ("" = all sessions).
func (s *Store) ListConsoleSessions(ctx context.Context, principalID string) ([]ConsoleSession, error) {
	q := `SELECT ` + consoleSessionColumns + ` FROM console_sessions`
	var args []any
	if principalID != "" {
		q += ` WHERE admin_principal_id = ?`
		args = append(args, principalID)
	}
	q += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select console_sessions", err)
	}
	defer rows.Close()
	var out []ConsoleSession
	for rows.Next() {
		c, serr := scanConsoleSession(rows)
		if serr != nil {
			return nil, convertError("scan console_sessions", serr)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate console_sessions", err)
	}
	return out, nil
}

// RevokeConsoleSessionByID revokes one session and reports whether it existed
// and was still active (revoked=false when already revoked or absent, with
// found telling existence).
func (s *Store) RevokeConsoleSessionByID(ctx context.Context, id, reason string, at int64) (found bool, revoked bool, err error) {
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		var revokedAt sql.NullInt64
		rerr := tx.q.QueryRowContext(ctx, `SELECT revoked_at FROM console_sessions WHERE id = ?`, id).Scan(&revokedAt)
		if rerr != nil {
			if rerr == sql.ErrNoRows {
				return nil
			}
			return convertError("select console_sessions", rerr)
		}
		found = true
		if revokedAt.Valid {
			return nil
		}
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE console_sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`,
			at, nullIfEmpty(reason), id)
		if eerr != nil {
			return convertError("revoke console_sessions", eerr)
		}
		n, _ := res.RowsAffected()
		revoked = n == 1
		return nil
	})
	return found, revoked, err
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
