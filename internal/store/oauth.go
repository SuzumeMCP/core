package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// OAuth client registration methods (oauth_clients.registration_method).
const (
	OAuthMethodPreRegistered = "pre_registered"
	OAuthMethodDCR           = "dcr"
	OAuthMethodCIMD          = "cimd"
)

// OAuth client registration states (oauth_clients.registration_status).
const (
	OAuthStatusApproved        = "approved"
	OAuthStatusPendingApproval = "pending_approval"
	OAuthStatusDenied          = "denied"
)

// OAuth token types (tokens.token_type).
const (
	TokenTypeAccess       = "access"
	TokenTypeRefresh      = "refresh"
	TokenTypeStaticBearer = "static_bearer"
)

// OAuthClient is one oauth_clients row. JSON array columns are exposed as
// string slices; the repository marshals them to and from TEXT.
type OAuthClient struct {
	ClientID                string
	ClientSecretHash        string // "" = public client (SQL NULL)
	ClientName              string
	ClientURI               string
	RedirectURIs            []string
	RedirectHosts           []string
	GrantTypes              []string
	ResponseTypes           []string
	Scope                   string
	TokenEndpointAuthMethod string
	RegistrationMethod      string
	RegistrationStatus      string
	IsTrustedConsole        bool
	MetadataJSON            string
	CreatedAt               int64
	ExpiresAt               int64 // 0 = no expiry (SQL NULL)
	ApprovedAt              int64
	ApprovedBy              string
	DeniedAt                int64
	LastUsedAt              int64
}

func (s *Store) CreateOAuthClient(ctx context.Context, c OAuthClient) error {
	var err error
	if err = s.WithTx(ctx, func(tx *Tx) error {
		return tx.insertOAuthClient(ctx, c)
	}); err != nil {
		return err
	}
	return nil
}

func (tx *Tx) insertOAuthClient(ctx context.Context, c OAuthClient) error {
	if err := tx.active(); err != nil {
		return err
	}
	if strings.TrimSpace(c.ClientID) == "" {
		return storeErr(KindInvalid, "oauth_clients.client_id is required")
	}
	uris, err := marshalStringList(c.RedirectURIs)
	if err != nil {
		return storeErr(KindInvalid, "oauth_clients.redirect_uris is not a valid string list")
	}
	hosts, err := marshalStringList(c.RedirectHosts)
	if err != nil {
		return storeErr(KindInvalid, "oauth_clients.redirect_hosts is not a valid string list")
	}
	grants, err := marshalStringList(c.GrantTypes)
	if err != nil {
		return storeErr(KindInvalid, "oauth_clients.grant_types is not a valid string list")
	}
	responses, err := marshalStringList(c.ResponseTypes)
	if err != nil {
		return storeErr(KindInvalid, "oauth_clients.response_types is not a valid string list")
	}
	_, err = tx.q.ExecContext(ctx,
		`INSERT INTO oauth_clients (
		   client_id, client_secret_hash, client_name, client_uri,
		   redirect_uris, redirect_hosts, grant_types, response_types,
		   scope, token_endpoint_auth_method, registration_method, registration_status,
		   is_trusted_console, metadata_json, created_at, expires_at,
		   approved_at, approved_by, denied_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ClientID, nullIfEmpty(c.ClientSecretHash), c.ClientName, nullIfEmpty(c.ClientURI),
		uris, hosts, grants, responses,
		c.Scope, c.TokenEndpointAuthMethod, c.RegistrationMethod, c.RegistrationStatus,
		boolToInt(c.IsTrustedConsole), nullIfEmpty(c.MetadataJSON), c.CreatedAt, nullIfZero(c.ExpiresAt),
		nullIfZero(c.ApprovedAt), nullIfEmpty(c.ApprovedBy), nullIfZero(c.DeniedAt), nullIfZero(c.LastUsedAt))
	if err != nil {
		return convertError("insert oauth_clients", err)
	}
	return nil
}

const oauthClientColumns = `client_id, client_secret_hash, client_name, client_uri,
  redirect_uris, redirect_hosts, grant_types, response_types,
  scope, token_endpoint_auth_method, registration_method, registration_status,
  is_trusted_console, metadata_json, created_at, expires_at,
  approved_at, approved_by, denied_at, last_used_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanOAuthClient(row rowScanner) (OAuthClient, error) {
	var c OAuthClient
	var secretHash, clientURI, metadata, approvedBy sql.NullString
	var expiresAt, approvedAt, deniedAt, lastUsedAt sql.NullInt64
	var trusted int64
	var uris, hosts, grants, responses string
	if err := row.Scan(&c.ClientID, &secretHash, &c.ClientName, &clientURI,
		&uris, &hosts, &grants, &responses,
		&c.Scope, &c.TokenEndpointAuthMethod, &c.RegistrationMethod, &c.RegistrationStatus,
		&trusted, &metadata, &c.CreatedAt, &expiresAt,
		&approvedAt, &approvedBy, &deniedAt, &lastUsedAt); err != nil {
		return OAuthClient{}, err
	}
	c.ClientSecretHash = secretHash.String
	c.ClientURI = clientURI.String
	c.MetadataJSON = metadata.String
	c.ApprovedBy = approvedBy.String
	c.ExpiresAt = expiresAt.Int64
	c.ApprovedAt = approvedAt.Int64
	c.DeniedAt = deniedAt.Int64
	c.LastUsedAt = lastUsedAt.Int64
	c.IsTrustedConsole = trusted != 0
	c.RedirectURIs = unmarshalStringList(uris)
	c.RedirectHosts = unmarshalStringList(hosts)
	c.GrantTypes = unmarshalStringList(grants)
	c.ResponseTypes = unmarshalStringList(responses)
	return c, nil
}

// GetOAuthClient returns the client with clientID or a KindNotFound error.
func (s *Store) GetOAuthClient(ctx context.Context, clientID string) (OAuthClient, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT `+oauthClientColumns+` FROM oauth_clients WHERE client_id = ?`, clientID)
	c, err := scanOAuthClient(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return OAuthClient{}, storeErr(KindNotFound, "oauth client not found")
		}
		return OAuthClient{}, convertError("select oauth_clients", err)
	}
	return c, nil
}

// CountOAuthClients counts clients registered through method (e.g. "dcr").
func (s *Store) CountOAuthClients(ctx context.Context, method string) (int64, error) {
	var n int64
	if err := s.read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM oauth_clients WHERE registration_method = ?`, method).Scan(&n); err != nil {
		return 0, convertError("count oauth_clients", err)
	}
	return n, nil
}

// DeleteExpiredPendingOAuthClients removes pending_approval DCR clients whose
// expires_at has passed (the 24h auto-cleanup required by the spec).
func (s *Store) DeleteExpiredPendingOAuthClients(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`DELETE FROM oauth_clients
			  WHERE registration_status = 'pending_approval' AND expires_at IS NOT NULL AND expires_at <= ?`, now)
		if eerr != nil {
			return convertError("delete expired pending oauth_clients", eerr)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// TouchOAuthClient records last_used_at for a client (best effort update).
func (s *Store) TouchOAuthClient(ctx context.Context, clientID string, now int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ?`, now, clientID); err != nil {
			return convertError("update oauth_clients.last_used_at", err)
		}
		return nil
	})
}

// AuthorizeRequest is one oauth_authorize_requests row.
type AuthorizeRequest struct {
	RequestID                string
	CodeHMAC                 string
	ClientID                 string
	RedirectURI              string
	RedirectHost             string
	Resource                 string
	Scope                    string
	State                    string
	CodeChallenge            string
	CodeChallengeMethod      string
	Status                   string
	FailureCount             int64
	PhishingLevel            string
	AcknowledgedRedirectHost bool
	WaitCookieHash           string
	CreatedAt                int64
	ExpiresAt                int64
	LookedUpAt               int64
	DecidedAt                int64
	DecidedBy                string
	DecisionReason           string
	DeliveredAt              int64
	AuthCodeHash             string
}

// CreateAuthorizeRequest inserts a new authorization request row.
func (s *Store) CreateAuthorizeRequest(ctx context.Context, r AuthorizeRequest) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		_, err := tx.q.ExecContext(ctx,
			`INSERT INTO oauth_authorize_requests (
			   request_id, code_hmac, client_id, redirect_uri, redirect_host,
			   resource, scope, state, code_challenge, code_challenge_method,
			   status, failure_count, phishing_level, acknowledged_redirect_host,
			   wait_cookie_hash, created_at, expires_at, looked_up_at, decided_at,
			   decided_by, decision_reason, delivered_at, auth_code_hash)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.RequestID, r.CodeHMAC, r.ClientID, r.RedirectURI, r.RedirectHost,
			r.Resource, r.Scope, nullIfEmpty(r.State), r.CodeChallenge, r.CodeChallengeMethod,
			r.Status, r.FailureCount, nullIfEmpty(r.PhishingLevel), boolToInt(r.AcknowledgedRedirectHost),
			r.WaitCookieHash, r.CreatedAt, r.ExpiresAt, nullIfZero(r.LookedUpAt), nullIfZero(r.DecidedAt),
			nullIfEmpty(r.DecidedBy), nullIfEmpty(r.DecisionReason), nullIfZero(r.DeliveredAt), nullIfEmpty(r.AuthCodeHash))
		if err != nil {
			return convertError("insert oauth_authorize_requests", err)
		}
		return nil
	})
}

const authorizeRequestColumns = `request_id, code_hmac, client_id, redirect_uri, redirect_host,
  resource, scope, state, code_challenge, code_challenge_method,
  status, failure_count, phishing_level, acknowledged_redirect_host,
  wait_cookie_hash, created_at, expires_at, looked_up_at, decided_at,
  decided_by, decision_reason, delivered_at, auth_code_hash`

func scanAuthorizeRequest(row rowScanner) (AuthorizeRequest, error) {
	var r AuthorizeRequest
	var state, phishing, decidedBy, reason, authCodeHash sql.NullString
	var lookedUpAt, decidedAt, deliveredAt sql.NullInt64
	var ack int64
	if err := row.Scan(&r.RequestID, &r.CodeHMAC, &r.ClientID, &r.RedirectURI, &r.RedirectHost,
		&r.Resource, &r.Scope, &state, &r.CodeChallenge, &r.CodeChallengeMethod,
		&r.Status, &r.FailureCount, &phishing, &ack,
		&r.WaitCookieHash, &r.CreatedAt, &r.ExpiresAt, &lookedUpAt, &decidedAt,
		&decidedBy, &reason, &deliveredAt, &authCodeHash); err != nil {
		return AuthorizeRequest{}, err
	}
	r.State = state.String
	r.PhishingLevel = phishing.String
	r.AcknowledgedRedirectHost = ack != 0
	r.LookedUpAt = lookedUpAt.Int64
	r.DecidedAt = decidedAt.Int64
	r.DecidedBy = decidedBy.String
	r.DecisionReason = reason.String
	r.DeliveredAt = deliveredAt.Int64
	r.AuthCodeHash = authCodeHash.String
	return r, nil
}

// GetAuthorizeRequest returns the request with requestID or KindNotFound.
func (s *Store) GetAuthorizeRequest(ctx context.Context, requestID string) (AuthorizeRequest, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT `+authorizeRequestColumns+` FROM oauth_authorize_requests WHERE request_id = ?`, requestID)
	r, err := scanAuthorizeRequest(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return AuthorizeRequest{}, storeErr(KindNotFound, "oauth authorize request not found")
		}
		return AuthorizeRequest{}, convertError("select oauth_authorize_requests", err)
	}
	return r, nil
}

// DecideAuthorizeRequest records an approve/deny decision exactly once.
// It returns true when this call performed the transition; false when the
// request was already decided, expired or not in a decidable state.
func (s *Store) DecideAuthorizeRequest(ctx context.Context, requestID string, approve bool, decidedBy, reason string, at int64) (bool, error) {
	status := "denied"
	if approve {
		status = "approved"
	}
	var changed bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests
			    SET status = ?, decided_at = ?, decided_by = ?, decision_reason = ?
			  WHERE request_id = ? AND decided_at IS NULL AND delivered_at IS NULL
			    AND status IN ('issued','looked_up') AND expires_at > ?`,
			status, at, nullIfEmpty(decidedBy), nullIfEmpty(reason), requestID, at)
		if eerr != nil {
			return convertError("update oauth_authorize_requests decision", eerr)
		}
		n, _ := res.RowsAffected()
		changed = n == 1
		return nil
	})
	return changed, err
}

// ExpireAuthorizeRequest moves a pending request past its TTL to "expired".
func (s *Store) ExpireAuthorizeRequest(ctx context.Context, requestID string, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests SET status = 'expired'
			  WHERE request_id = ? AND status IN ('issued','looked_up') AND expires_at <= ?`, requestID, at)
		if err != nil {
			return convertError("expire oauth_authorize_requests", err)
		}
		return nil
	})
}

// AuthCode is one oauth_auth_codes row.
type AuthCode struct {
	CodeHash      string
	RequestID     string
	ClientID      string
	PrincipalID   string
	Resource      string
	Scope         string
	RedirectURI   string
	CodeChallenge string
	CreatedAt     int64
	ExpiresAt     int64
	ConsumedAt    int64
}

// DeliverAuthorizedRequest performs the one-time delivery of an approved
// authorization request: inside one transaction it inserts the authorization
// code row and marks the request "consumed" with delivered_at/auth_code_hash.
// It returns false when the request was not awaiting an approved delivery
// (already delivered, denied or pending).
func (s *Store) DeliverAuthorizedRequest(ctx context.Context, requestID string, at int64, code AuthCode) (bool, error) {
	var delivered bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		row := tx.q.QueryRowContext(ctx,
			`SELECT status, COALESCE(delivered_at, 0) FROM oauth_authorize_requests WHERE request_id = ?`, requestID)
		var status string
		var deliveredAt int64
		if err := row.Scan(&status, &deliveredAt); err != nil {
			if err == sql.ErrNoRows {
				return storeErr(KindNotFound, "oauth authorize request not found")
			}
			return convertError("select oauth_authorize_requests for delivery", err)
		}
		if deliveredAt != 0 || status != "approved" {
			return nil
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO oauth_auth_codes (
			   code_hash, request_id, client_id, principal_id, resource, scope,
			   redirect_uri, code_challenge, created_at, expires_at, consumed_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
			code.CodeHash, code.RequestID, code.ClientID, code.PrincipalID, code.Resource, code.Scope,
			code.RedirectURI, code.CodeChallenge, code.CreatedAt, code.ExpiresAt); err != nil {
			return convertError("insert oauth_auth_codes", err)
		}
		res, err := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests
			    SET status = 'consumed', delivered_at = ?, auth_code_hash = ?
			  WHERE request_id = ? AND delivered_at IS NULL AND status = 'approved'`,
			at, code.CodeHash, requestID)
		if err != nil {
			return convertError("mark oauth_authorize_requests delivered", err)
		}
		n, _ := res.RowsAffected()
		delivered = n == 1
		return nil
	})
	return delivered, err
}

// DeliverDeniedRequest records the one-time delivery of a denied request.
func (s *Store) DeliverDeniedRequest(ctx context.Context, requestID string, at int64) (bool, error) {
	var delivered bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests SET delivered_at = ?
			  WHERE request_id = ? AND status = 'denied' AND delivered_at IS NULL`, at, requestID)
		if eerr != nil {
			return convertError("mark denied oauth_authorize_requests delivered", eerr)
		}
		n, _ := res.RowsAffected()
		delivered = n == 1
		return nil
	})
	return delivered, err
}

// RecordAuthorizeFailure increments failure_count for a request and
// invalidates it at 10 failures (PR-08 lookup lockout support).
func (s *Store) RecordAuthorizeFailure(ctx context.Context, requestID string, at int64) (int64, error) {
	var count int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		row := tx.q.QueryRowContext(ctx, `SELECT failure_count FROM oauth_authorize_requests WHERE request_id = ?`, requestID)
		if err := row.Scan(&count); err != nil {
			if err == sql.ErrNoRows {
				return storeErr(KindNotFound, "oauth authorize request not found")
			}
			return convertError("select oauth_authorize_requests failure_count", err)
		}
		count++
		status := ""
		if count >= 10 {
			status = "invalidated"
		}
		if status != "" {
			_, err := tx.q.ExecContext(ctx,
				`UPDATE oauth_authorize_requests SET failure_count = ?, status = ?, decided_at = COALESCE(decided_at, ?) WHERE request_id = ?`,
				count, status, at, requestID)
			if err != nil {
				return convertError("invalidate oauth_authorize_requests", err)
			}
			return nil
		}
		_, err := tx.q.ExecContext(ctx,
			`UPDATE oauth_authorize_requests SET failure_count = ? WHERE request_id = ?`, count, requestID)
		if err != nil {
			return convertError("update oauth_authorize_requests failure_count", err)
		}
		return nil
	})
	return count, err
}

// ExchangeAuthCode atomically consumes an authorization code. It returns
// KindNotFound when the code does not exist and KindConflict when it was
// already consumed. The caller checks ExpiresAt against its clock.
func (s *Store) ExchangeAuthCode(ctx context.Context, codeHash string, now int64) (AuthCode, error) {
	var code AuthCode
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		row := tx.q.QueryRowContext(ctx,
			`SELECT code_hash, request_id, client_id, principal_id, resource, scope,
			        redirect_uri, code_challenge, created_at, expires_at, COALESCE(consumed_at, 0)
			   FROM oauth_auth_codes WHERE code_hash = ?`, codeHash)
		if err := row.Scan(&code.CodeHash, &code.RequestID, &code.ClientID, &code.PrincipalID, &code.Resource, &code.Scope,
			&code.RedirectURI, &code.CodeChallenge, &code.CreatedAt, &code.ExpiresAt, &code.ConsumedAt); err != nil {
			if err == sql.ErrNoRows {
				return storeErr(KindNotFound, "oauth authorization code not found")
			}
			return convertError("select oauth_auth_codes", err)
		}
		if code.ConsumedAt != 0 {
			return storeErr(KindConflict, "oauth authorization code already consumed")
		}
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE oauth_auth_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL`, now, codeHash); err != nil {
			return convertError("consume oauth_auth_codes", err)
		}
		code.ConsumedAt = now
		return nil
	})
	return code, err
}

// TokenFamily is one token_families row.
type TokenFamily struct {
	FamilyID          string
	PrincipalID       string
	ClientID          string
	Audience          string
	CreatedAt         int64
	AbsoluteExpiresAt int64
	RevokedAt         int64
	RevokedReason     string
}

// Token is one tokens row. Empty optional strings are stored as NULL.
type Token struct {
	ID            string
	TokenHash     string
	TokenType     string
	FamilyID      string
	ParentTokenID string
	ClientID      string
	PrincipalID   string
	Audience      string
	Scope         string
	CnfJKT        string
	IssuedAt      int64
	ExpiresAt     int64
	UsedAt        int64
	RevokedAt     int64
	RevokedReason string
	// Label is the optional human-readable name of a DAV app password
	// (migration 0010). Empty for every OAuth / principal token.
	Label string
}

// CreateTokenFamilyWithTokens inserts a token family and its initial tokens in
// one transaction.
func (s *Store) CreateTokenFamilyWithTokens(ctx context.Context, family TokenFamily, tokens []Token) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO token_families (family_id, principal_id, client_id, audience, created_at, absolute_expires_at, revoked_at, revoked_reason)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			family.FamilyID, family.PrincipalID, nullIfEmpty(family.ClientID), family.Audience,
			family.CreatedAt, family.AbsoluteExpiresAt, nullIfZero(family.RevokedAt), nullIfEmpty(family.RevokedReason)); err != nil {
			return convertError("insert token_families", err)
		}
		for _, t := range tokens {
			if err := tx.insertToken(ctx, t); err != nil {
				return err
			}
		}
		return nil
	})
}

func (tx *Tx) insertToken(ctx context.Context, t Token) error {
	_, err := tx.q.ExecContext(ctx,
		`INSERT INTO tokens (id, token_hash, token_type, family_id, parent_token_id, client_id,
		   principal_id, audience, scope, cnf_jkt, issued_at, expires_at, used_at, revoked_at, revoked_reason, label)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.TokenHash, t.TokenType, nullIfEmpty(t.FamilyID), nullIfEmpty(t.ParentTokenID), nullIfEmpty(t.ClientID),
		t.PrincipalID, t.Audience, t.Scope, nullIfEmpty(t.CnfJKT), t.IssuedAt, t.ExpiresAt,
		nullIfZero(t.UsedAt), nullIfZero(t.RevokedAt), nullIfEmpty(t.RevokedReason), nullIfEmpty(t.Label))
	if err != nil {
		return convertError("insert tokens", err)
	}
	return nil
}

const tokenColumns = `id, token_hash, token_type, family_id, parent_token_id, client_id,
  principal_id, audience, scope, cnf_jkt, issued_at, expires_at, used_at, revoked_at, revoked_reason, COALESCE(label,'')`

func scanToken(row rowScanner) (Token, error) {
	var t Token
	var familyID, parentID, clientID, cnfJKT, revokedReason sql.NullString
	var usedAt, revokedAt sql.NullInt64
	if err := row.Scan(&t.ID, &t.TokenHash, &t.TokenType, &familyID, &parentID, &clientID,
		&t.PrincipalID, &t.Audience, &t.Scope, &cnfJKT, &t.IssuedAt, &t.ExpiresAt,
		&usedAt, &revokedAt, &revokedReason, &t.Label); err != nil {
		return Token{}, err
	}
	t.FamilyID = familyID.String
	t.ParentTokenID = parentID.String
	t.ClientID = clientID.String
	t.CnfJKT = cnfJKT.String
	t.UsedAt = usedAt.Int64
	t.RevokedAt = revokedAt.Int64
	t.RevokedReason = revokedReason.String
	return t, nil
}

// GetTokenByHash returns the token row whose token_hash is tokenHash.
func (s *Store) GetTokenByHash(ctx context.Context, tokenHash string) (Token, error) {
	row := s.read.QueryRowContext(ctx, `SELECT `+tokenColumns+` FROM tokens WHERE token_hash = ?`, tokenHash)
	t, err := scanToken(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return Token{}, storeErr(KindNotFound, "oauth token not found")
		}
		return Token{}, convertError("select tokens", err)
	}
	return t, nil
}

// GetTokenFamily returns the token_families row with familyID.
func (s *Store) GetTokenFamily(ctx context.Context, familyID string) (TokenFamily, error) {
	var f TokenFamily
	var clientID, reason sql.NullString
	var revokedAt sql.NullInt64
	err := s.read.QueryRowContext(ctx,
		`SELECT family_id, principal_id, client_id, audience, created_at, absolute_expires_at, revoked_at, revoked_reason
		   FROM token_families WHERE family_id = ?`, familyID).
		Scan(&f.FamilyID, &f.PrincipalID, &clientID, &f.Audience, &f.CreatedAt, &f.AbsoluteExpiresAt, &revokedAt, &reason)
	if err != nil {
		if err == sql.ErrNoRows {
			return TokenFamily{}, storeErr(KindNotFound, "token family not found")
		}
		return TokenFamily{}, convertError("select token_families", err)
	}
	f.ClientID = clientID.String
	f.RevokedAt = revokedAt.Int64
	f.RevokedReason = reason.String
	return f, nil
}

// RevokeTokenFamily revokes the family row and every token belonging to it.
func (s *Store) RevokeTokenFamily(ctx context.Context, familyID, reason string, at int64) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE token_families SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = COALESCE(revoked_reason, ?)
			  WHERE family_id = ?`, at, nullIfEmpty(reason), familyID); err != nil {
			return convertError("revoke token_families", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE tokens SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = COALESCE(revoked_reason, ?)
			  WHERE family_id = ?`, at, nullIfEmpty(reason), familyID); err != nil {
			return convertError("revoke family tokens", err)
		}
		return nil
	})
}

// RevokeTokenByID revokes a single token row.
func (s *Store) RevokeTokenByID(ctx context.Context, tokenID, reason string, at int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE tokens SET revoked_at = COALESCE(revoked_at, ?), revoked_reason = COALESCE(revoked_reason, ?)
			  WHERE id = ?`, at, nullIfEmpty(reason), tokenID); err != nil {
			return convertError("revoke token", err)
		}
		return nil
	})
}

// RotateRefreshToken atomically marks oldTokenID used_at (only when it is
// still unused and not revoked) and inserts the replacement tokens. It returns
// false when the refresh token was already used or revoked (reuse detection).
func (s *Store) RotateRefreshToken(ctx context.Context, oldTokenID string, usedAt int64, tokens []Token) (bool, error) {
	var rotated bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`, usedAt, oldTokenID)
		if eerr != nil {
			return convertError("mark refresh token used", eerr)
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return nil
		}
		for _, t := range tokens {
			if err := tx.insertToken(ctx, t); err != nil {
				return err
			}
		}
		rotated = true
		return nil
	})
	return rotated, err
}

// UseNonce records a single-use nonce (kind, keyID, nonceHash). It returns
// true when the nonce is fresh and was recorded; false when it was already
// present within its window (replay). Expired rows are purged first.
func (s *Store) UseNonce(ctx context.Context, kind, keyID, nonceHash string, createdAt, expiresAt int64) (bool, error) {
	var fresh bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, eerr := tx.q.ExecContext(ctx, `DELETE FROM nonces WHERE expires_at <= ?`, createdAt); eerr != nil {
			return convertError("purge nonces", eerr)
		}
		res, eerr := tx.q.ExecContext(ctx,
			`INSERT OR IGNORE INTO nonces (kind, key_id, nonce_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
			kind, keyID, nonceHash, createdAt, expiresAt)
		if eerr != nil {
			return convertError("insert nonces", eerr)
		}
		n, _ := res.RowsAffected()
		fresh = n == 1
		return nil
	})
	return fresh, err
}

// InsertDPoPNonce stores a server-issued DPoP nonce hash. Expired nonces are
// purged in the same transaction.
func (s *Store) InsertDPoPNonce(ctx context.Context, nonceHash string, createdAt, expiresAt int64) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM dpop_nonces WHERE expires_at <= ?`, createdAt); err != nil {
			return convertError("purge dpop_nonces", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT OR REPLACE INTO dpop_nonces (nonce_hash, created_at, expires_at, used_at) VALUES (?, ?, ?, NULL)`,
			nonceHash, createdAt, expiresAt); err != nil {
			return convertError("insert dpop_nonces", err)
		}
		return nil
	})
}

// ValidDPoPNonce reports whether nonceHash is a server-issued, unexpired and
// unused DPoP nonce.
func (s *Store) ValidDPoPNonce(ctx context.Context, nonceHash string, now int64) (bool, error) {
	var n int
	if err := s.read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dpop_nonces WHERE nonce_hash = ? AND expires_at > ? AND used_at IS NULL`,
		nonceHash, now).Scan(&n); err != nil {
		return false, convertError("select dpop_nonces", err)
	}
	return n > 0, nil
}

// CIMDCacheEntry is one cimd_cache row.
type CIMDCacheEntry struct {
	ClientIDURL  string
	MetadataJSON string
	ETag         string
	FetchedAt    int64
	ExpiresAt    int64
}

// GetCIMDCache returns the cached CIMD document for clientIDURL or KindNotFound.
func (s *Store) GetCIMDCache(ctx context.Context, clientIDURL string) (CIMDCacheEntry, error) {
	var e CIMDCacheEntry
	var etag sql.NullString
	err := s.read.QueryRowContext(ctx,
		`SELECT client_id_url, metadata_json, etag, fetched_at, expires_at FROM cimd_cache WHERE client_id_url = ?`,
		clientIDURL).Scan(&e.ClientIDURL, &e.MetadataJSON, &etag, &e.FetchedAt, &e.ExpiresAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return CIMDCacheEntry{}, storeErr(KindNotFound, "cimd cache entry not found")
		}
		return CIMDCacheEntry{}, convertError("select cimd_cache", err)
	}
	e.ETag = etag.String
	return e, nil
}

// PutCIMDCache inserts or replaces a CIMD cache entry.
func (s *Store) PutCIMDCache(ctx context.Context, e CIMDCacheEntry) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO cimd_cache (client_id_url, metadata_json, etag, fetched_at, expires_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(client_id_url) DO UPDATE SET
			   metadata_json = excluded.metadata_json, etag = excluded.etag,
			   fetched_at = excluded.fetched_at, expires_at = excluded.expires_at`,
			e.ClientIDURL, e.MetadataJSON, nullIfEmpty(e.ETag), e.FetchedAt, e.ExpiresAt); err != nil {
			return convertError("upsert cimd_cache", err)
		}
		return nil
	})
}

// DeleteCIMDCache removes a CIMD cache row (used to clean up a pending fetch
// reservation that failed).
func (s *Store) DeleteCIMDCache(ctx context.Context, clientIDURL string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM cimd_cache WHERE client_id_url = ?`, clientIDURL); err != nil {
			return convertError("delete cimd_cache", err)
		}
		return nil
	})
}

// GetServerState reads a server_state row. found is false when absent.
func (s *Store) GetServerState(ctx context.Context, key string) (value string, found bool, err error) {
	err = s.read.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, convertError("select server_state", err)
	}
	return value, true, nil
}

// SetServerState inserts or updates a server_state row.
func (s *Store) SetServerState(ctx context.Context, key, value string, now int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO server_state (key, value, updated_at) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			key, value, now); err != nil {
			return convertError("upsert server_state", err)
		}
		return nil
	})
}

// Principal is a minimal view of a principals row (the token FK requires the
// row to exist; full CRUD lands with the Console API in later PRs).
type Principal struct {
	ID             string
	Kind           string
	Name           string
	DisplayName    string
	Status         string
	IsConsoleAdmin bool
	WakePolicy     string
	NotifyJSON     string
	WakeConfigJSON string
	CreatedAt      int64
	UpdatedAt      int64
	DisabledAt     int64
}

// CreatePrincipal inserts a principals row.
func (s *Store) CreatePrincipal(ctx context.Context, p Principal) error {
	if p.Status == "" {
		p.Status = "active"
	}
	if p.WakePolicy == "" {
		p.WakePolicy = "none"
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO principals (id, kind, name, display_name, status, is_console_admin,
			   wake_policy, notify_json, wake_config_json, created_at, updated_at, disabled_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, p.Kind, p.Name, nullIfEmpty(p.DisplayName), p.Status, boolToInt(p.IsConsoleAdmin),
			p.WakePolicy, nullIfEmpty(p.NotifyJSON), nullIfEmpty(p.WakeConfigJSON), p.CreatedAt, p.UpdatedAt, nullIfZero(p.DisabledAt)); err != nil {
			return convertError("insert principals", err)
		}
		return nil
	})
}

// GetPrincipal returns the principal with id or KindNotFound.
func (s *Store) GetPrincipal(ctx context.Context, id string) (Principal, error) {
	p, err := scanPrincipal(s.read.QueryRowContext(ctx,
		`SELECT `+principalColumns+` FROM principals WHERE id = ?`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return Principal{}, storeErr(KindNotFound, "principal not found")
		}
		return Principal{}, convertError("select principals", err)
	}
	return p, nil
}

func marshalStringList(v []string) (string, error) {
	if v == nil {
		v = []string{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unmarshalStringList(s string) []string {
	var out []string
	if s == "" || json.Unmarshal([]byte(s), &out) != nil {
		return nil
	}
	return out
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func nullIfZero(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}
