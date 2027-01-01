package oauth

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// DCRClientView is one pending / approved DCR client as returned by the
// Console DCR approval API (docs/suzumemcp-spec-oauth-and-files.md §1).
type DCRClientView struct {
	ClientID                string          `json:"client_id"`
	ClientName              string          `json:"client_name"`
	ClientURI               string          `json:"client_uri,omitempty"`
	RedirectURIs            []string        `json:"redirect_uris"`
	RedirectHosts           []string        `json:"redirect_hosts"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types,omitempty"`
	Scope                   string          `json:"scope"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	RegistrationMethod      string          `json:"registration_method"`
	RegistrationStatus      string          `json:"registration_status"`
	CreatedAt               int64           `json:"created_at"`
	ExpiresAt               int64           `json:"expires_at"`
	RemainingSec            int64           `json:"remaining_sec"`
	PhishingWarning         PhishingWarning `json:"phishing_warning"`
	Metadata                json.RawMessage `json:"metadata,omitempty"`
	ApprovedAt              int64           `json:"approved_at,omitempty"`
	ApprovedBy              string          `json:"approved_by,omitempty"`
}

// dcrPhishing evaluates a DCR client. DCR clients can never hold aud=console,
// so the resource dimension is empty; the redirect hosts count as non-loopback
// when any registered host is not loopback.
func dcrPhishing(c store.OAuthClient) PhishingWarning {
	host := ""
	for _, h := range c.RedirectHosts {
		if !isLoopbackRedirectHost(h) {
			host = h
			break
		}
	}
	if host == "" && len(c.RedirectHosts) > 0 {
		host = c.RedirectHosts[0]
	}
	return EvaluatePhishing(PhishingInput{
		RegistrationMethod: c.RegistrationMethod,
		Resource:           "",
		Scope:              c.Scope,
		RedirectHost:       host,
		ClientName:         c.ClientName,
		IsTrustedConsole:   false,
	})
}

func dcrView(c store.OAuthClient, now int64, withMetadata bool) DCRClientView {
	remaining := int64(0)
	if c.ExpiresAt > now {
		remaining = c.ExpiresAt - now
	}
	v := DCRClientView{
		ClientID:                c.ClientID,
		ClientName:              c.ClientName,
		ClientURI:               c.ClientURI,
		RedirectURIs:            nonNilStrings(c.RedirectURIs),
		RedirectHosts:           nonNilStrings(c.RedirectHosts),
		GrantTypes:              nonNilStrings(c.GrantTypes),
		ResponseTypes:           nonNilStrings(c.ResponseTypes),
		Scope:                   c.Scope,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		RegistrationMethod:      c.RegistrationMethod,
		RegistrationStatus:      c.RegistrationStatus,
		CreatedAt:               c.CreatedAt,
		ExpiresAt:               c.ExpiresAt,
		RemainingSec:            remaining,
		PhishingWarning:         dcrPhishing(c),
		ApprovedAt:              c.ApprovedAt,
		ApprovedBy:              c.ApprovedBy,
	}
	if withMetadata && strings.TrimSpace(c.MetadataJSON) != "" {
		if json.Valid([]byte(c.MetadataJSON)) {
			v.Metadata = json.RawMessage(c.MetadataJSON)
		} else {
			b, _ := json.Marshal(c.MetadataJSON)
			v.Metadata = b
		}
	}
	return v
}

// cleanupExpiredDCR removes pending DCR registrations past their 24h TTL.
func (s *Service) cleanupExpiredDCR(ctx context.Context) *errors.Error {
	if _, err := s.st.DeleteExpiredPendingOAuthClients(ctx, s.nowUnix()); err != nil {
		return internalErr("expired pending oauth client cleanup failed")
	}
	return nil
}

// ListPendingDCR returns every pending_approval DCR client that has not
// expired yet. Expired pending registrations are deleted first.
func (s *Service) ListPendingDCR(ctx context.Context) ([]DCRClientView, *errors.Error) {
	if cerr := s.cleanupExpiredDCR(ctx); cerr != nil {
		return nil, cerr
	}
	now := s.nowUnix()
	rows, err := s.st.ListPendingDCRClients(ctx, now)
	if err != nil {
		return nil, internalErr("pending oauth clients lookup failed")
	}
	out := make([]DCRClientView, 0, len(rows))
	for _, c := range rows {
		out = append(out, dcrView(c, now, false))
	}
	return out, nil
}

// GetDCR returns the detail of a DCR client (pending or already approved),
// including its registration metadata and phishing warning. An unknown client
// or an expired pending one is 404 SV_REQ301.
func (s *Service) GetDCR(ctx context.Context, clientID string) (*DCRClientView, *errors.Error) {
	if cerr := s.cleanupExpiredDCR(ctx); cerr != nil {
		return nil, cerr
	}
	c, gerr := s.st.GetOAuthClient(ctx, clientID)
	if gerr != nil {
		if store.IsKind(gerr, store.KindNotFound) {
			return nil, oauthErr("SV_REQ301", "DCR client does not exist")
		}
		return nil, internalErr("oauth client lookup failed")
	}
	if c.RegistrationMethod != store.OAuthMethodDCR {
		return nil, oauthErr("SV_REQ301", "DCR client does not exist")
	}
	now := s.nowUnix()
	if c.RegistrationStatus == store.OAuthStatusPendingApproval && c.ExpiresAt > 0 && c.ExpiresAt <= now {
		return nil, oauthErr("SV_REQ301", "DCR client does not exist")
	}
	v := dcrView(c, now, true)
	return &v, nil
}

// dcrApprovalConflict builds the 409 SV_APR401 error of an already decided DCR
// client. The detail carries the state as a JSON object text (detail.state).
func dcrApprovalConflict(state string) *errors.Error {
	return oauthErr("SV_APR401", `{"state":"`+state+`"}`)
}

// ApproveDCR approves a pending DCR client. It returns the approved client
// view, the client name and whether the state actually changed. Errors: 404
// SV_REQ301 (absent / not DCR / expired pending), 409 SV_APR401 with
// detail.state=approved when it was already approved.
func (s *Service) ApproveDCR(ctx context.Context, clientID, approvedBy string) (*DCRClientView, string, *errors.Error) {
	if cerr := s.cleanupExpiredDCR(ctx); cerr != nil {
		return nil, "", cerr
	}
	c, gerr := s.st.GetOAuthClient(ctx, clientID)
	if gerr != nil {
		if store.IsKind(gerr, store.KindNotFound) {
			return nil, "", oauthErr("SV_REQ301", "DCR client does not exist")
		}
		return nil, "", internalErr("oauth client lookup failed")
	}
	if c.RegistrationMethod != store.OAuthMethodDCR {
		return nil, "", oauthErr("SV_REQ301", "DCR client does not exist")
	}
	now := s.nowUnix()
	switch c.RegistrationStatus {
	case store.OAuthStatusApproved:
		return nil, c.ClientName, dcrApprovalConflict("approved")
	case store.OAuthStatusDenied:
		return nil, c.ClientName, dcrApprovalConflict("denied")
	}
	if c.ExpiresAt > 0 && c.ExpiresAt <= now {
		return nil, c.ClientName, oauthErr("SV_REQ301", "DCR client does not exist")
	}
	ok, aerr := s.st.ApproveOAuthClient(ctx, clientID, approvedBy, now)
	if aerr != nil {
		return nil, c.ClientName, internalErr("oauth client approval failed")
	}
	if !ok {
		cur, err := s.st.GetOAuthClient(ctx, clientID)
		if err != nil {
			return nil, c.ClientName, oauthErr("SV_REQ301", "DCR client does not exist")
		}
		return nil, c.ClientName, dcrApprovalConflict(cur.RegistrationStatus)
	}
	c.RegistrationStatus = store.OAuthStatusApproved
	c.ApprovedAt = now
	c.ApprovedBy = approvedBy
	c.ExpiresAt = 0
	v := dcrView(c, now, true)
	return &v, c.ClientName, nil
}

// DenyDCR rejects a pending DCR client: the registration is deleted
// immediately so the client_id can never be used or reused. An already
// approved client is 409 SV_APR401 with detail.state=approved.
func (s *Service) DenyDCR(ctx context.Context, clientID, reason string) (string, *errors.Error) {
	if cerr := s.cleanupExpiredDCR(ctx); cerr != nil {
		return "", cerr
	}
	c, gerr := s.st.GetOAuthClient(ctx, clientID)
	if gerr != nil {
		if store.IsKind(gerr, store.KindNotFound) {
			return "", oauthErr("SV_REQ301", "DCR client does not exist")
		}
		return "", internalErr("oauth client lookup failed")
	}
	if c.RegistrationMethod != store.OAuthMethodDCR {
		return "", oauthErr("SV_REQ301", "DCR client does not exist")
	}
	now := s.nowUnix()
	if c.RegistrationStatus == store.OAuthStatusApproved {
		return c.ClientName, dcrApprovalConflict("approved")
	}
	if c.RegistrationStatus == store.OAuthStatusPendingApproval && c.ExpiresAt > 0 && c.ExpiresAt <= now {
		return c.ClientName, oauthErr("SV_REQ301", "DCR client does not exist")
	}
	if _, derr := s.st.DeleteOAuthClient(ctx, clientID); derr != nil {
		return c.ClientName, internalErr("oauth client deletion failed")
	}
	return c.ClientName, nil
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// redirectHostsFromURIs derives the scheme://host[:port] list of redirect_uris.
func redirectHostsFromURIs(uris []string) []string {
	out := make([]string, 0, len(uris))
	seen := map[string]bool{}
	for _, raw := range uris {
		h := redirectHostOf(raw)
		if h == "" {
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				h = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
			}
		}
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
