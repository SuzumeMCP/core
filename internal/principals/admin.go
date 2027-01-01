package principals

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// View is the Console API representation of a principal. Secrets (token
// hashes, session hashes, credentials) are never part of it.
type View struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Name           string          `json:"name"`
	DisplayName    string          `json:"display_name,omitempty"`
	Status         string          `json:"status"`
	IsConsoleAdmin bool            `json:"is_console_admin"`
	WakePolicy     string          `json:"wake_policy"`
	Notify         json.RawMessage `json:"notify,omitempty"`
	WakeConfig     json.RawMessage `json:"wake_config,omitempty"`
	CreatedAt      int64           `json:"created_at"`
	UpdatedAt      int64           `json:"updated_at"`
	DisabledAt     int64           `json:"disabled_at,omitempty"`
}

func errCode(code, detail string) *errors.Error {
	e := errors.New(code)
	if detail != "" {
		e = e.WithDetail(detail)
	}
	return e
}

func rawJSONOrEmpty(s string) json.RawMessage {
	s = strings.TrimSpace(s)
	if s == "" || !json.Valid([]byte(s)) {
		return nil
	}
	return json.RawMessage(s)
}

func viewFromStore(p store.Principal) View {
	return View{
		ID:             p.ID,
		Kind:           p.Kind,
		Name:           p.Name,
		DisplayName:    p.DisplayName,
		Status:         p.Status,
		IsConsoleAdmin: p.IsConsoleAdmin,
		WakePolicy:     p.WakePolicy,
		Notify:         rawJSONOrEmpty(p.NotifyJSON),
		WakeConfig:     rawJSONOrEmpty(p.WakeConfigJSON),
		CreatedAt:      p.CreatedAt,
		UpdatedAt:      p.UpdatedAt,
		DisabledAt:     p.DisabledAt,
	}
}

// validJSONObject accepts an empty value (nil) or a JSON object.
func validJSONObject(raw json.RawMessage) (string, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", true
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return "", false
	}
	if len(trimmed) > 16*1024 {
		return "", false
	}
	return trimmed, true
}

func validWakePolicy(p string) bool {
	switch p {
	case "none", "poll", "webhook", "node":
		return true
	}
	return false
}

// CreateInput is the POST /console/v0/principals body.
type CreateInput struct {
	Kind           string          `json:"kind"`
	Name           string          `json:"name"`
	DisplayName    string          `json:"display_name,omitempty"`
	IsConsoleAdmin bool            `json:"is_console_admin,omitempty"`
	WakePolicy     string          `json:"wake_policy,omitempty"`
	Notify         json.RawMessage `json:"notify,omitempty"`
	WakeConfig     json.RawMessage `json:"wake_config,omitempty"`
}

// UpdateInput is the PUT /console/v0/principals/{id} body. Omitted (nil)
// fields keep their current value.
type UpdateInput struct {
	Name           *string          `json:"name,omitempty"`
	DisplayName    *string          `json:"display_name,omitempty"`
	Status         *string          `json:"status,omitempty"`
	IsConsoleAdmin *bool            `json:"is_console_admin,omitempty"`
	WakePolicy     *string          `json:"wake_policy,omitempty"`
	Notify         *json.RawMessage `json:"notify,omitempty"`
	WakeConfig     *json.RawMessage `json:"wake_config,omitempty"`
}

// List returns principals with optional kind/status filters.
func (s *Service) List(ctx context.Context, kind, status string) ([]View, *errors.Error) {
	if kind != "" && kind != "owner" && kind != "ai" && kind != "node" {
		return nil, errCode("SV_REQ102", "kind must be owner, ai or node")
	}
	if status != "" && status != "active" && status != "disabled" {
		return nil, errCode("SV_REQ102", "status must be active or disabled")
	}
	rows, err := s.st.ListPrincipals(ctx, kind, status)
	if err != nil {
		return nil, errCode("SV_SYS902", "principal list failed")
	}
	out := make([]View, 0, len(rows))
	for _, p := range rows {
		out = append(out, viewFromStore(p))
	}
	return out, nil
}

// Get returns one principal or 404 CO_RES301.
func (s *Service) Get(ctx context.Context, id string) (*View, *errors.Error) {
	p, err := s.st.GetPrincipal(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	v := viewFromStore(p)
	return &v, nil
}

// Create creates an owner or ai principal. Node principals are created by the
// Node pairing flow (PR-10), not here.
func (s *Service) Create(ctx context.Context, in CreateInput) (*View, *errors.Error) {
	kind := strings.TrimSpace(in.Kind)
	if kind != "owner" && kind != "ai" {
		return nil, errCode("SV_REQ102", "kind must be owner or ai (node principals are created by Node pairing)")
	}
	if err := validateAdminName(in.Name); err != nil {
		return nil, errCode("SV_REQ102", "name is invalid")
	}
	if len(in.DisplayName) > 128 || strings.ContainsRune(in.DisplayName, 0) {
		return nil, errCode("SV_REQ102", "display_name is invalid")
	}
	if in.IsConsoleAdmin && kind != "owner" {
		return nil, errCode("SV_REQ102", "is_console_admin is only allowed for owner principals")
	}
	policy := in.WakePolicy
	if policy == "" {
		policy = "none"
	}
	if !validWakePolicy(policy) {
		return nil, errCode("SV_REQ102", "wake_policy must be none, poll, webhook or node")
	}
	notify, ok := validJSONObject(in.Notify)
	if !ok {
		return nil, errCode("SV_REQ102", "notify must be a JSON object")
	}
	wakeCfg, ok := validJSONObject(in.WakeConfig)
	if !ok {
		return nil, errCode("SV_REQ102", "wake_config must be a JSON object")
	}
	prefix := platform.PrefixAI
	if kind == "owner" {
		prefix = platform.PrefixOwner
	}
	id, err := s.ids.New(prefix)
	if err != nil {
		return nil, errCode("SV_SYS902", "principal id generation failed")
	}
	now := s.clock.Now().Unix()
	p := store.Principal{
		ID: id, Kind: kind, Name: in.Name, DisplayName: in.DisplayName,
		Status: "active", IsConsoleAdmin: in.IsConsoleAdmin,
		WakePolicy: policy, NotifyJSON: notify, WakeConfigJSON: wakeCfg,
		CreatedAt: now, UpdatedAt: now,
	}
	if cerr := s.st.CreatePrincipal(ctx, p); cerr != nil {
		if store.IsKind(cerr, store.KindConstraint) {
			return nil, errCode("SV_REQ102", "principal name or id already exists")
		}
		return nil, errCode("SV_SYS902", "principal could not be stored")
	}
	v := viewFromStore(p)
	return &v, nil
}

// Update changes a principal. Disabling the last active Console administrator
// or removing its admin flag is refused with 409 CO_RES402.
func (s *Service) Update(ctx context.Context, id string, in UpdateInput) (*View, *errors.Error) {
	p, err := s.st.GetPrincipal(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	wasActiveAdmin := p.IsConsoleAdmin && p.Status == "active"
	if in.Name != nil {
		if uerr := validateAdminName(*in.Name); uerr != nil {
			return nil, errCode("SV_REQ102", "name is invalid")
		}
		p.Name = *in.Name
	}
	if in.DisplayName != nil {
		if len(*in.DisplayName) > 128 || strings.ContainsRune(*in.DisplayName, 0) {
			return nil, errCode("SV_REQ102", "display_name is invalid")
		}
		p.DisplayName = *in.DisplayName
	}
	if in.Status != nil {
		st := strings.TrimSpace(*in.Status)
		if st != "active" && st != "disabled" {
			return nil, errCode("SV_REQ102", "status must be active or disabled")
		}
		p.Status = st
		if st == "disabled" {
			if p.DisabledAt == 0 {
				p.DisabledAt = s.clock.Now().Unix()
			}
		} else {
			p.DisabledAt = 0
		}
	}
	if in.IsConsoleAdmin != nil {
		if *in.IsConsoleAdmin && p.Kind != "owner" {
			return nil, errCode("SV_REQ102", "is_console_admin is only allowed for owner principals")
		}
		p.IsConsoleAdmin = *in.IsConsoleAdmin
	}
	if in.WakePolicy != nil {
		if !validWakePolicy(*in.WakePolicy) {
			return nil, errCode("SV_REQ102", "wake_policy must be none, poll, webhook or node")
		}
		p.WakePolicy = *in.WakePolicy
	}
	if in.Notify != nil {
		notify, ok := validJSONObject(*in.Notify)
		if !ok {
			return nil, errCode("SV_REQ102", "notify must be a JSON object")
		}
		p.NotifyJSON = notify
	}
	if in.WakeConfig != nil {
		wakeCfg, ok := validJSONObject(*in.WakeConfig)
		if !ok {
			return nil, errCode("SV_REQ102", "wake_config must be a JSON object")
		}
		if ferr := validateWakeConfig(p.WakePolicy, wakeCfg); ferr != nil {
			return nil, ferr
		}
		p.WakeConfigJSON = wakeCfg
	}
	if wasActiveAdmin && !(p.IsConsoleAdmin && p.Status == "active") {
		others, cerr := s.st.CountActiveConsoleAdminsExcluding(ctx, p.ID)
		if cerr != nil {
			return nil, errCode("SV_SYS902", "console administrator count failed")
		}
		if others == 0 {
			return nil, errCode("CO_RES402", "the last active console administrator cannot be disabled or demoted")
		}
	}
	p.UpdatedAt = s.clock.Now().Unix()
	if uerr := s.st.UpdatePrincipal(ctx, p); uerr != nil {
		if store.IsKind(uerr, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		if store.IsKind(uerr, store.KindConstraint) {
			return nil, errCode("SV_REQ102", "principal name already exists")
		}
		return nil, errCode("SV_SYS902", "principal update failed")
	}
	v := viewFromStore(p)
	return &v, nil
}

// Delete removes a principal and every credential, session, token and grant
// attached to it. The last active Console administrator is protected (409
// CO_RES402).
func (s *Service) Delete(ctx context.Context, id string) *errors.Error {
	p, err := s.st.GetPrincipal(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return errCode("CO_RES301", "principal does not exist")
		}
		return errCode("SV_SYS902", "principal lookup failed")
	}
	if p.IsConsoleAdmin && p.Status == "active" {
		others, cerr := s.st.CountActiveConsoleAdminsExcluding(ctx, id)
		if cerr != nil {
			return errCode("SV_SYS902", "console administrator count failed")
		}
		if others == 0 {
			return errCode("CO_RES402", "the last active console administrator cannot be deleted")
		}
	}
	if derr := s.st.DeletePrincipalCascade(ctx, id); derr != nil {
		if store.IsKind(derr, store.KindNotFound) {
			return errCode("CO_RES301", "principal does not exist")
		}
		return errCode("SV_SYS902", "principal deletion failed")
	}
	return nil
}

// SetNotify replaces the notification configuration of a principal.
func (s *Service) SetNotify(ctx context.Context, id string, notify json.RawMessage) (*View, *errors.Error) {
	p, err := s.st.GetPrincipal(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	norm, ok := validJSONObject(notify)
	if !ok {
		return nil, errCode("SV_REQ102", "notify must be a JSON object")
	}
	p.NotifyJSON = norm
	p.UpdatedAt = s.clock.Now().Unix()
	if uerr := s.st.UpdatePrincipal(ctx, p); uerr != nil {
		return nil, errCode("SV_SYS902", "principal update failed")
	}
	v := viewFromStore(p)
	return &v, nil
}

// SetWake replaces wake_policy and its configuration of a principal.
func (s *Service) SetWake(ctx context.Context, id, policy string, config json.RawMessage) (*View, *errors.Error) {
	p, err := s.st.GetPrincipal(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	policy = strings.TrimSpace(policy)
	if !validWakePolicy(policy) {
		return nil, errCode("SV_REQ102", "wake_policy must be none, poll, webhook or node")
	}
	norm, ok := validJSONObject(config)
	if !ok {
		return nil, errCode("SV_REQ102", "wake_config must be a JSON object")
	}
	if ferr := validateWakeConfig(policy, norm); ferr != nil {
		return nil, ferr
	}
	p.WakePolicy = policy
	p.WakeConfigJSON = norm
	p.UpdatedAt = s.clock.Now().Unix()
	if uerr := s.st.UpdatePrincipal(ctx, p); uerr != nil {
		return nil, errCode("SV_SYS902", "principal update failed")
	}
	v := viewFromStore(p)
	return &v, nil
}

// validateWakeConfig applies the webhook safety rules of §3.4 when a webhook
// wake policy is configured: an https URL without userinfo is required.
func validateWakeConfig(policy, config string) *errors.Error {
	if policy != "webhook" || config == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(config), &m); err != nil {
		return errCode("SV_REQ102", "wake_config must be a JSON object")
	}
	raw, ok := m["url"].(string)
	if !ok || raw == "" {
		return errCode("SV_REQ102", "webhook wake_config requires an https url")
	}
	u, uerr := url.Parse(raw)
	if uerr != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(raw) > 2048 {
		return errCode("SV_REQ102", "webhook wake url must be an https URL without userinfo")
	}
	return nil
}

// ---------------------------------------------------------------- grants

// GrantsView is the GET/PUT /console/v0/principals/{id}/grants document.
type GrantsView struct {
	PrincipalID string          `json:"principal_id"`
	Version     int64           `json:"version"`
	ETag        string          `json:"etag"`
	Rules       json.RawMessage `json:"rules"`
	UpdatedAt   int64           `json:"updated_at,omitempty"`
	UpdatedBy   string          `json:"updated_by,omitempty"`
}

// GetGrants returns the current grants document of a principal. A principal
// without a stored document is reported as version 1 with an empty rule list
// and ETag "1".
func (s *Service) GetGrants(ctx context.Context, principalID string) (*GrantsView, *errors.Error) {
	if _, err := s.st.GetPrincipal(ctx, principalID); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	g, err := s.st.GetPrincipalGrants(ctx, principalID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return &GrantsView{PrincipalID: principalID, Version: 1, ETag: `"1"`, Rules: json.RawMessage("[]")}, nil
		}
		return nil, errCode("SV_SYS902", "principal grants lookup failed")
	}
	return &GrantsView{
		PrincipalID: g.PrincipalID, Version: g.Version, ETag: g.ETag,
		Rules: rawJSONOrEmpty(g.RulesJSON), UpdatedAt: g.UpdatedAt, UpdatedBy: g.UpdatedBy,
	}, nil
}

// validateGrantRules accepts a JSON array of rule objects. When an effect is
// present it must be allow, deny or approve.
func validateGrantRules(rules json.RawMessage) (string, *errors.Error) {
	trimmed := strings.TrimSpace(string(rules))
	if trimmed == "" {
		return "", errCode("SV_REQ102", "rules is required")
	}
	if len(trimmed) > 128*1024 {
		return "", errCode("SV_REQ102", "rules is too large")
	}
	var arr []map[string]any
	if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
		return "", errCode("SV_REQ102", "rules must be a JSON array of rule objects")
	}
	for _, r := range arr {
		if eff, ok := r["effect"]; ok {
			s, isStr := eff.(string)
			if !isStr || (s != "allow" && s != "deny" && s != "approve") {
				return "", errCode("SV_REQ102", "rule effect must be allow, deny or approve")
			}
		}
	}
	return trimmed, nil
}

// PutGrants replaces the grants document under optimistic locking: ifMatch
// must equal the current ETag, otherwise 412 SV_REQ402 is returned and nothing
// changes. On success the version and ETag advance and the new document is
// returned.
func (s *Service) PutGrants(ctx context.Context, principalID, ifMatch string, rules json.RawMessage, updatedBy string) (*GrantsView, *errors.Error) {
	if _, err := s.st.GetPrincipal(ctx, principalID); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch == "" {
		return nil, errCode("SV_REQ402", "If-Match header with the current ETag is required")
	}
	norm, verr := validateGrantRules(rules)
	if verr != nil {
		return nil, verr
	}
	g := store.PrincipalGrants{
		PrincipalID: principalID, RulesJSON: norm,
		UpdatedAt: s.clock.Now().Unix(), UpdatedBy: updatedBy,
	}
	out, changed, err := s.st.PutPrincipalGrants(ctx, g, ifMatch)
	if err != nil {
		return nil, errCode("SV_SYS902", "principal grants update failed")
	}
	if !changed {
		return nil, errCode("SV_REQ402", "If-Match does not match the current ETag")
	}
	return &GrantsView{
		PrincipalID: out.PrincipalID, Version: out.Version, ETag: out.ETag,
		Rules: rawJSONOrEmpty(out.RulesJSON), UpdatedAt: out.UpdatedAt, UpdatedBy: out.UpdatedBy,
	}, nil
}

// ---------------------------------------------------------------- revoke-all

// RevokeAll revokes every active token, token family and Console session of a
// principal.
func (s *Service) RevokeAll(ctx context.Context, id string) (tokens int64, sessions int64, err *errors.Error) {
	if _, gerr := s.st.GetPrincipal(ctx, id); gerr != nil {
		if store.IsKind(gerr, store.KindNotFound) {
			return 0, 0, errCode("CO_RES301", "principal does not exist")
		}
		return 0, 0, errCode("SV_SYS902", "principal lookup failed")
	}
	tokens, sessions, rerr := s.st.RevokeAllForPrincipal(ctx, id, "revoke_all", s.clock.Now().Unix())
	if rerr != nil {
		return 0, 0, errCode("SV_SYS902", "revoke-all failed")
	}
	return tokens, sessions, nil
}

// ---------------------------------------------------------------- tokens

// TokenView is the secret-free view of a tokens row.
type TokenView struct {
	ID            string `json:"id"`
	TokenType     string `json:"token_type"`
	FamilyID      string `json:"family_id,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	PrincipalID   string `json:"principal_id"`
	Audience      string `json:"audience"`
	Scope         string `json:"scope"`
	CnfJKT        string `json:"cnf_jkt,omitempty"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
	UsedAt        int64  `json:"used_at,omitempty"`
	RevokedAt     int64  `json:"revoked_at,omitempty"`
	RevokedReason string `json:"revoked_reason,omitempty"`
	Label         string `json:"label,omitempty"`
	Active        bool   `json:"active"`
}

func tokenView(t store.Token, now int64) TokenView {
	return TokenView{
		ID: t.ID, TokenType: t.TokenType, FamilyID: t.FamilyID, ClientID: t.ClientID,
		PrincipalID: t.PrincipalID, Audience: t.Audience, Scope: t.Scope, CnfJKT: t.CnfJKT,
		IssuedAt: t.IssuedAt, ExpiresAt: t.ExpiresAt, UsedAt: t.UsedAt,
		RevokedAt: t.RevokedAt, RevokedReason: t.RevokedReason, Label: t.Label,
		Active: t.RevokedAt == 0 && t.ExpiresAt > now,
	}
}

func validateTokenAudience(a string) bool {
	return a == "mcp" || a == "api" || a == "board"
}

func validateTokenScope(scope string) bool {
	if scope == "" {
		return true
	}
	if strings.HasPrefix(scope, " ") || strings.HasSuffix(scope, " ") || strings.Contains(scope, "  ") {
		return false
	}
	for _, tok := range strings.Split(scope, " ") {
		if tok == "" || len(tok) > 128 {
			return false
		}
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				return false
			}
		}
	}
	return true
}

// ListTokens returns the tokens of one principal.
func (s *Service) ListTokens(ctx context.Context, principalID, audience string, activeOnly bool) ([]TokenView, *errors.Error) {
	if _, err := s.st.GetPrincipal(ctx, principalID); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	if audience != "" && !validateTokenAudience(audience) && audience != "console" {
		return nil, errCode("SV_REQ102", "audience must be mcp, api, board or console")
	}
	now := s.clock.Now().Unix()
	rows, err := s.st.ListTokens(ctx, principalID, audience, activeOnly, now)
	if err != nil {
		return nil, errCode("SV_SYS902", "token list failed")
	}
	out := make([]TokenView, 0, len(rows))
	for _, t := range rows {
		out = append(out, tokenView(t, now))
	}
	return out, nil
}

// ListAllTokens returns every token, optionally filtered by audience.
func (s *Service) ListAllTokens(ctx context.Context, audience string, activeOnly bool) ([]TokenView, *errors.Error) {
	if audience != "" && !validateTokenAudience(audience) && audience != "console" {
		return nil, errCode("SV_REQ102", "audience must be mcp, api, board or console")
	}
	now := s.clock.Now().Unix()
	rows, err := s.st.ListTokens(ctx, "", audience, activeOnly, now)
	if err != nil {
		return nil, errCode("SV_SYS902", "token list failed")
	}
	out := make([]TokenView, 0, len(rows))
	for _, t := range rows {
		out = append(out, tokenView(t, now))
	}
	return out, nil
}

// TokenIssueInput is the POST /console/v0/principals/{id}/tokens body.
type TokenIssueInput struct {
	Audience     string `json:"audience"`
	Scope        string `json:"scope,omitempty"`
	TokenType    string `json:"token_type,omitempty"` // static_bearer (default) or access
	ExpiresInSec int64  `json:"expires_in_sec,omitempty"`
}

// TokenIssued is returned once at issuance: the plaintext token is never
// stored or shown again.
type TokenIssued struct {
	Token string `json:"token"`
	TokenView
}

const (
	defaultTokenTTLSec = int64(90 * 24 * 60 * 60)
	maxTokenTTLSec     = int64(365 * 24 * 60 * 60)
	minTokenTTLSec     = int64(60)
)

// IssueToken issues a principal token (static_bearer by default) for an active
// principal and returns the plaintext once. aud=console is never issued to
// principal tokens.
func (s *Service) IssueToken(ctx context.Context, principalID string, in TokenIssueInput) (*TokenIssued, *errors.Error) {
	p, err := s.st.GetPrincipal(ctx, principalID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errCode("CO_RES301", "principal does not exist")
		}
		return nil, errCode("SV_SYS902", "principal lookup failed")
	}
	if p.Status != "active" {
		return nil, errCode("SV_AUT203", "principal is disabled")
	}
	if !validateTokenAudience(in.Audience) {
		return nil, errCode("SV_REQ102", "audience must be mcp, api or board")
	}
	if !validateTokenScope(in.Scope) {
		return nil, errCode("SV_REQ102", "scope is malformed")
	}
	tt := strings.TrimSpace(in.TokenType)
	if tt == "" {
		tt = store.TokenTypeStaticBearer
	}
	if tt != store.TokenTypeStaticBearer && tt != store.TokenTypeAccess {
		return nil, errCode("SV_REQ102", "token_type must be static_bearer or access")
	}
	ttl := in.ExpiresInSec
	if ttl == 0 {
		ttl = defaultTokenTTLSec
	}
	if ttl < minTokenTTLSec || ttl > maxTokenTTLSec {
		return nil, errCode("SV_REQ102", "expires_in_sec must be between 60 and 31536000")
	}
	raw, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, errCode("SV_SYS902", "token generation failed")
	}
	id, err := s.ids.New(platform.PrefixToken)
	if err != nil {
		return nil, errCode("SV_SYS902", "token id generation failed")
	}
	now := s.clock.Now().Unix()
	row := store.Token{
		ID: id, TokenHash: sha256Hex(raw), TokenType: tt,
		PrincipalID: principalID, Audience: in.Audience, Scope: in.Scope,
		IssuedAt: now, ExpiresAt: now + ttl,
	}
	if ierr := s.st.InsertToken(ctx, row); ierr != nil {
		return nil, errCode("SV_SYS902", "token could not be stored")
	}
	return &TokenIssued{Token: raw, TokenView: tokenView(row, now)}, nil
}

// RevokeToken revokes one token of a principal. Tokens in a token family
// revoke the whole family (refresh token reuse protection).
func (s *Service) RevokeToken(ctx context.Context, principalID, tokenID, reason string) *errors.Error {
	t, err := s.st.GetToken(ctx, tokenID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return errCode("CO_RES301", "token does not exist")
		}
		return errCode("SV_SYS902", "token lookup failed")
	}
	if t.PrincipalID != principalID {
		return errCode("CO_RES301", "token does not exist")
	}
	now := s.clock.Now().Unix()
	if t.FamilyID != "" {
		if rerr := s.st.RevokeTokenFamily(ctx, t.FamilyID, reason, now); rerr != nil {
			return errCode("SV_SYS902", "token revocation failed")
		}
		return nil
	}
	if rerr := s.st.RevokeTokenByID(ctx, tokenID, reason, now); rerr != nil {
		return errCode("SV_SYS902", "token revocation failed")
	}
	return nil
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------- sessions

// SessionView is the secret-free view of a console_sessions row.
type SessionView struct {
	ID            string `json:"id"`
	PrincipalID   string `json:"principal_id"`
	AuthMethod    string `json:"auth_method"`
	CreatedAt     int64  `json:"created_at"`
	LastSeenAt    int64  `json:"last_seen_at"`
	IdleExpiresAt int64  `json:"idle_expires_at"`
	MaxExpiresAt  int64  `json:"max_expires_at"`
	RevokedAt     int64  `json:"revoked_at,omitempty"`
	RevokeReason  string `json:"revoke_reason,omitempty"`
	Active        bool   `json:"active"`
}

// ListSessions returns Console sessions (all when principalID is empty).
func (s *Service) ListSessions(ctx context.Context, principalID string) ([]SessionView, *errors.Error) {
	if principalID != "" {
		if _, err := s.st.GetPrincipal(ctx, principalID); err != nil {
			if store.IsKind(err, store.KindNotFound) {
				return nil, errCode("CO_RES301", "principal does not exist")
			}
			return nil, errCode("SV_SYS902", "principal lookup failed")
		}
	}
	rows, err := s.st.ListConsoleSessions(ctx, principalID)
	if err != nil {
		return nil, errCode("SV_SYS902", "session list failed")
	}
	now := s.clock.Now().Unix()
	out := make([]SessionView, 0, len(rows))
	for _, c := range rows {
		v := SessionView{
			ID: c.ID, PrincipalID: c.AdminPrincipalID, AuthMethod: c.AuthMethod,
			CreatedAt: c.CreatedAt, LastSeenAt: c.LastSeenAt,
			IdleExpiresAt: c.IdleExpiresAt, MaxExpiresAt: c.MaxExpiresAt,
			RevokeReason: c.RevokeReason,
		}
		if c.RevokedAt != nil {
			v.RevokedAt = *c.RevokedAt
		}
		v.Active = v.RevokedAt == 0 && now < c.MaxExpiresAt && now < c.IdleExpiresAt
		out = append(out, v)
	}
	return out, nil
}

// RevokeSession force-terminates one Console session (404 CO_RES301 when it
// does not exist).
func (s *Service) RevokeSession(ctx context.Context, id, reason string) *errors.Error {
	found, _, err := s.st.RevokeConsoleSessionByID(ctx, id, reason, s.clock.Now().Unix())
	if err != nil {
		return errCode("SV_SYS902", "session revocation failed")
	}
	if !found {
		return errCode("CO_RES301", "session does not exist")
	}
	return nil
}
