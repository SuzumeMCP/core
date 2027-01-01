package principals

import (
	"context"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Read-only WebDAV (/dav/) app passwords (PR-15).
//
// A DAV app password is a scope-limited static_bearer principal token with the
// dedicated audience "dav" and scope "dav.read" (migration 0010). It is
// issued, listed and revoked through the minimal Console API and is the only
// credential accepted by /dav/ Basic authentication.
const (
	// DAVAudience is the tokens.audience value of a DAV app password.
	DAVAudience = "dav"
	// DAVScope is the single scope carried by a DAV app password.
	DAVScope = "dav.read"
	// defaultDAVAppPasswordTTLSec is 90 days, the same default as principal
	// tokens.
	defaultDAVAppPasswordTTLSec = int64(90 * 24 * 60 * 60)
	// maxDAVLabelLen bounds the optional human-readable label.
	maxDAVLabelLen = 100
)

// DAVAppPasswordIssueInput is the POST /console/v0/dav/app-passwords body.
type DAVAppPasswordIssueInput struct {
	// PrincipalID names the principal the password authenticates as; empty
	// defaults to the Console session principal.
	PrincipalID  string `json:"principal_id,omitempty"`
	Label        string `json:"label,omitempty"`
	ExpiresInSec int64  `json:"expires_in_sec,omitempty"`
}

// DAVAppPasswordView is the Console representation of one app password. The
// plaintext password is only ever present on the create response.
type DAVAppPasswordView struct {
	TokenView
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
}

func validDAVLabel(label string) bool {
	if len(label) > maxDAVLabelLen {
		return false
	}
	for i := 0; i < len(label); i++ {
		if label[i] < 0x20 || label[i] == 0x7f {
			return false
		}
	}
	return true
}

// IssueDAVAppPassword creates a new DAV app password for an active principal
// and returns the plaintext password exactly once.
func (s *Service) IssueDAVAppPassword(ctx context.Context, in DAVAppPasswordIssueInput) (*DAVAppPasswordView, *errors.Error) {
	principalID := strings.TrimSpace(in.PrincipalID)
	if principalID == "" {
		return nil, errCode("SV_REQ102", "principal_id is required")
	}
	label := strings.TrimSpace(in.Label)
	if !validDAVLabel(label) {
		return nil, errCode("SV_REQ102", "label is malformed or too long")
	}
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
	ttl := in.ExpiresInSec
	if ttl == 0 {
		ttl = defaultDAVAppPasswordTTLSec
	}
	if ttl < minTokenTTLSec || ttl > maxTokenTTLSec {
		return nil, errCode("SV_REQ102", "expires_in_sec must be between 60 and 31536000")
	}
	raw, gerr := platform.NewOpaqueToken()
	if gerr != nil {
		return nil, errCode("SV_SYS902", "app password generation failed")
	}
	id, ierr := s.ids.New(platform.PrefixToken)
	if ierr != nil {
		return nil, errCode("SV_SYS902", "app password id generation failed")
	}
	now := s.clock.Now().Unix()
	row := store.Token{
		ID: id, TokenHash: sha256Hex(raw), TokenType: store.TokenTypeStaticBearer,
		PrincipalID: principalID, Audience: DAVAudience, Scope: DAVScope,
		IssuedAt: now, ExpiresAt: now + ttl, Label: label,
	}
	if ierr := s.st.InsertToken(ctx, row); ierr != nil {
		return nil, errCode("SV_SYS902", "app password could not be stored")
	}
	return &DAVAppPasswordView{
		TokenView: tokenView(row, now),
		Username:  p.Name,
		Password:  raw,
	}, nil
}

// ListDAVAppPasswords lists DAV app passwords (all principals when
// principalID is empty) with the password itself never present.
func (s *Service) ListDAVAppPasswords(ctx context.Context, principalID string) ([]DAVAppPasswordView, *errors.Error) {
	principalID = strings.TrimSpace(principalID)
	now := s.clock.Now().Unix()
	var rows []store.Token
	var err error
	if principalID != "" {
		if _, perr := s.st.GetPrincipal(ctx, principalID); perr != nil {
			if store.IsKind(perr, store.KindNotFound) {
				return nil, errCode("CO_RES301", "principal does not exist")
			}
			return nil, errCode("SV_SYS902", "principal lookup failed")
		}
		rows, err = s.st.ListTokens(ctx, principalID, DAVAudience, false, now)
	} else {
		rows, err = s.st.ListTokens(ctx, "", DAVAudience, false, now)
	}
	if err != nil {
		return nil, errCode("SV_SYS902", "app password list failed")
	}
	names := map[string]string{}
	out := make([]DAVAppPasswordView, 0, len(rows))
	for _, t := range rows {
		name, ok := names[t.PrincipalID]
		if !ok {
			if p, perr := s.st.GetPrincipal(ctx, t.PrincipalID); perr == nil {
				name = p.Name
			}
			names[t.PrincipalID] = name
		}
		out = append(out, DAVAppPasswordView{TokenView: tokenView(t, now), Username: name})
	}
	return out, nil
}

// RevokeDAVAppPassword revokes one DAV app password. Revoking an already
// revoked password is idempotent; unknown ids and tokens of any other
// audience answer CO_RES301 so this API can only reach DAV app passwords.
func (s *Service) RevokeDAVAppPassword(ctx context.Context, id string) (DAVAppPasswordView, *errors.Error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return DAVAppPasswordView{}, errCode("CO_RES301", "app password does not exist")
	}
	t, err := s.st.GetToken(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return DAVAppPasswordView{}, errCode("CO_RES301", "app password does not exist")
		}
		return DAVAppPasswordView{}, errCode("SV_SYS902", "app password lookup failed")
	}
	if t.Audience != DAVAudience {
		return DAVAppPasswordView{}, errCode("CO_RES301", "app password does not exist")
	}
	now := s.clock.Now().Unix()
	if t.RevokedAt == 0 {
		if rerr := s.st.RevokeTokenByID(ctx, id, "dav_app_password_revoked", now); rerr != nil {
			return DAVAppPasswordView{}, errCode("SV_SYS902", "app password revocation failed")
		}
		t.RevokedAt = now
		t.RevokedReason = "dav_app_password_revoked"
	}
	name := ""
	if p, perr := s.st.GetPrincipal(ctx, t.PrincipalID); perr == nil {
		name = p.Name
	}
	return DAVAppPasswordView{TokenView: tokenView(t, now), Username: name}, nil
}
