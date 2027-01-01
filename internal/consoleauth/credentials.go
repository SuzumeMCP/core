package consoleauth

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"math/big"

	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// CredentialView is a secret-free summary of one Console credential.
type CredentialView struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Name       string `json:"name,omitempty"`
	Label      string `json:"label,omitempty"`
	Alg        string `json:"alg,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	Status     string `json:"status"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt *int64 `json:"last_used_at,omitempty"`
}

// CredentialList is the /auth/credentials response.
type CredentialList struct {
	WebAuthn   []CredentialView `json:"webauthn"`
	TOTP       []CredentialView `json:"totp"`
	DeviceKeys []CredentialView `json:"device_keys"`
}

// ListCredentials returns the credential summaries of the session principal.
// Secrets, public keys and credential IDs are never included.
func (s *Service) ListCredentials(ctx context.Context, sess *SessionInfo) (*CredentialList, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	out := &CredentialList{
		WebAuthn:   []CredentialView{},
		TOTP:       []CredentialView{},
		DeviceKeys: []CredentialView{},
	}
	wa, err := s.st.ListWebAuthnCredentials(ctx, sess.PrincipalID)
	if err != nil {
		return nil, internalFault("credential lookup failed")
	}
	for _, c := range wa {
		out.WebAuthn = append(out.WebAuthn, CredentialView{
			ID: c.ID, Type: "webauthn", Name: c.Name, Status: c.Status,
			CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt,
		})
	}
	tp, err := s.st.ListTotpCredentials(ctx, sess.PrincipalID)
	if err != nil {
		return nil, internalFault("credential lookup failed")
	}
	for _, c := range tp {
		out.TOTP = append(out.TOTP, CredentialView{
			ID: c.ID, Type: "totp", Name: "TOTP", Status: c.Status,
			CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt,
		})
	}
	dk, err := s.st.ListDeviceKeys(ctx, sess.PrincipalID)
	if err != nil {
		return nil, internalFault("credential lookup failed")
	}
	for _, k := range dk {
		out.DeviceKeys = append(out.DeviceKeys, CredentialView{
			ID: k.ID, Type: "device_key", Label: k.Label, Alg: k.Alg, KeyID: k.KeyID,
			Status: k.Status, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt,
		})
	}
	return out, nil
}

func credentialGuardFault(err error) *Fault {
	switch {
	case err == nil:
		return nil
	case store.IsKind(err, store.KindNotFound):
		return fault("CO_RES301", "console credential does not exist")
	case isLastCredential(err):
		return fault("CO_RES402", "cannot remove or disable the last Console credential or the last MFA factor")
	default:
		return internalFault("credential update failed")
	}
}

func isLastCredential(err error) bool {
	return stderrors.Is(err, store.ErrLastCredential)
}

// DisableCredential disables one credential of the session principal. The last
// active Console credential and the last active MFA factor (WebAuthn / TOTP)
// are protected: 409 CO_RES402.
func (s *Service) DisableCredential(ctx context.Context, sess *SessionInfo, credentialID string) *Fault {
	if sess == nil {
		return fault("CO_AUT205", "console session required")
	}
	return credentialGuardFault(s.st.DisableCredential(ctx, sess.PrincipalID, credentialID))
}

// DeleteCredential deletes one credential of the session principal with the
// same last-credential protection (409 CO_RES402).
func (s *Service) DeleteCredential(ctx context.Context, sess *SessionInfo, credentialID string) *Fault {
	if sess == nil {
		return fault("CO_AUT205", "console session required")
	}
	return credentialGuardFault(s.st.DeleteCredential(ctx, sess.PrincipalID, credentialID))
}

// p256PublicKeyFromSPKI parses an SPKI DER public key and accepts only ECDSA
// P-256. Ed25519 (or any other) keys are rejected: device keys are P-256 only.
func p256PublicKeyFromSPKI(spki []byte) (*ecdsa.PublicKey, bool) {
	pubAny, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, false
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
		return nil, false
	}
	return pub, true
}

// jwkThumbprintP256 computes the RFC 7638 JWK thumbprint of a P-256 public
// key: base64url(sha256(`{"crv":"P-256","kty":"EC","x":"...","y":"..."}`)).
func jwkThumbprintP256(pub *ecdsa.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pad32(pub.X))
	y := base64.RawURLEncoding.EncodeToString(pad32(pub.Y))
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func pad32(v *big.Int) []byte {
	b := v.Bytes()
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// p256FromXY validates that (x, y) is a point on P-256 and returns the key.
func p256FromXY(x, y []byte) (*ecdsa.PublicKey, bool) {
	if len(x) != 32 || len(y) != 32 {
		return nil, false
	}
	uncompressed := make([]byte, 0, 65)
	uncompressed = append(uncompressed, 4)
	uncompressed = append(uncompressed, x...)
	uncompressed = append(uncompressed, y...)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, false
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(x),
		Y:     new(big.Int).SetBytes(y),
	}, true
}

func sameP256PublicKey(a, b *ecdsa.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Curve == b.Curve && a.X.Cmp(b.X) == 0 && a.Y.Cmp(b.Y) == 0
}

// RegisterDeviceKey registers a P-256 device key for the session principal.
// alg must be one of ecdsa-p256-sha256 / ES256; an Ed25519 or otherwise
// non-P-256 public key is rejected (400 SV_REQ102).
func (s *Service) RegisterDeviceKey(ctx context.Context, sess *SessionInfo, label, alg string, spkiDER []byte) (*CredentialView, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	if alg != AlgDeviceRFC9421 && alg != AlgDeviceDPoP {
		return nil, fault("SV_REQ102", "device key alg must be ecdsa-p256-sha256 or ES256")
	}
	pub, ok := p256PublicKeyFromSPKI(spkiDER)
	if !ok {
		return nil, fault("SV_REQ102", "device key must be an ECDSA P-256 public key")
	}
	id, err := s.ids.New(platform.PrefixDeviceKey)
	if err != nil {
		return nil, internalFault("device key id generation failed")
	}
	now := s.nowUnix()
	row := store.DeviceKey{
		ID: id, AdminPrincipalID: sess.PrincipalID,
		KeyID: crypto.KeyIDFromSPKI(spkiDER), JKT: jwkThumbprintP256(pub),
		Alg: alg, PublicKey: append([]byte(nil), spkiDER...), Label: label,
		Status: "active", CreatedAt: now,
	}
	if cerr := s.st.CreateDeviceKey(ctx, row); cerr != nil {
		if store.IsKind(cerr, store.KindConstraint) {
			return nil, fault("SV_REQ102", "device key is already registered")
		}
		return nil, internalFault("device key persistence failed")
	}
	return &CredentialView{
		ID: id, Type: "device_key", Label: label, Alg: alg, KeyID: row.KeyID,
		Status: "active", CreatedAt: now,
	}, nil
}

// parseDPoPPublicJWK parses the public EC P-256 JWK of a DPoP proof. Any
// private or symmetric parameter (d, k, p, q, dp, dq, qi, oth) and any other
// key type (OKP / Ed25519, RSA) is rejected.
func parseDPoPPublicJWK(raw json.RawMessage) (*ecdsa.PublicKey, bool) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, false
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, false
	}
	for _, forbidden := range []string{"d", "k", "p", "q", "dp", "dq", "qi", "oth"} {
		if _, present := all[forbidden]; present {
			return nil, false
		}
	}
	var jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, false
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, false
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, false
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, false
	}
	return p256FromXY(x, y)
}
