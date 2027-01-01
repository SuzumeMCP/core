package consoleauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// TOTP parameters fixed by plan §2.3.3 (RFC 6238, SHA-1, 6 digits, 30s).
const (
	totpPeriod      int64 = 30
	totpDigits      int64 = 6
	totpSecretBytes       = 20 // 160-bit shared secret
	totpClockOffset int64 = 1  // ±1 step accepted
)

var totpSecretEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// totpAAD binds a totp_credentials.secret_enc ciphertext to its row id
// (plan §2.5: AAD includes the table name and row key).
func totpAAD(credentialID string) string {
	return "totp_credentials|" + credentialID
}

// GenerateTOTPSecret returns a fresh 160-bit TOTP shared secret.
func GenerateTOTPSecret() ([]byte, error) {
	b := make([]byte, totpSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("consoleauth: generate TOTP secret: %w", err)
	}
	return b, nil
}

// totpCode computes the 6-digit TOTP code for step using HMAC-SHA1 and the
// RFC 4226 dynamic truncation.
func totpCode(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 |
		(uint32(sum[off+1])&0xff)<<16 |
		(uint32(sum[off+2])&0xff)<<8 |
		(uint32(sum[off+3]) & 0xff)
	code := bin % 1_000_000
	return fmt.Sprintf("%06d", code)
}

// matchTOTPStep returns the step (current-1, current or current+1) whose code
// equals code, or false when the code is malformed or outside ±1 step.
func matchTOTPStep(secret []byte, code string, nowUnix int64) (int64, bool) {
	if len(code) != int(totpDigits) {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	current := nowUnix / totpPeriod
	for delta := -totpClockOffset; delta <= totpClockOffset; delta++ {
		step := current + delta
		if step < 0 {
			continue
		}
		want := totpCode(secret, step)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// TOTPCodeAt returns the TOTP code for the step containing t. It is exported
// for clients and tests that need to compute a code from an enrollment secret.
func TOTPCodeAt(secret []byte, t time.Time) string {
	return totpCode(secret, t.Unix()/totpPeriod)
}

// LoginTOTP authenticates a Console administrator with a TOTP code (the
// fallback when no WebAuthn authenticator is available). Same-step replay and
// codes outside ±1 step are rejected with 401 CO_AUT204; repeated failures
// lock the (principal_id, IP) bucket (429 CO_AUT501 + Retry-After).
func (s *Service) LoginTOTP(ctx context.Context, principalName, code string, r *http.Request) (*LoginResult, *Fault) {
	name := strings.TrimSpace(principalName)
	if name == "" || code == "" {
		return nil, fault("SV_REQ101", "principal and code are required")
	}
	ipHash := s.ipHash(r)
	p, err := s.st.GetPrincipalByName(ctx, name)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			// Unknown principal: keep the response indistinguishable from a
			// wrong code and still count failures under a hashed key so the
			// bucket is not an oracle for principal existence.
			s.recordFailure(ctx, authKindLogin, lockoutBucket(authKindLogin, "unknown:"+sha256Hex(name)[:16], ipHash))
			return nil, fault("CO_AUT204", "MFA verification failed")
		}
		return nil, internalFault("principal lookup failed")
	}
	if !p.IsConsoleAdmin || p.Status != "active" || p.Kind != "owner" {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	bucket := lockoutBucket(authKindLogin, p.ID, ipHash)
	if f := s.checkLockout(ctx, authKindLogin, bucket); f != nil {
		return nil, f
	}
	creds, lerr := s.st.ListTotpCredentials(ctx, p.ID)
	if lerr != nil {
		return nil, internalFault("TOTP credential lookup failed")
	}
	now := s.clock.Now()
	for _, c := range creds {
		if c.Status != "active" {
			continue
		}
		secret, oerr := crypto.Open(s.kek, totpAAD(c.ID), c.SecretEnc)
		if oerr != nil {
			s.log.Error("totp secret decrypt failed", "credential_id", c.ID)
			continue
		}
		step, matched := matchTOTPStep(secret, code, now.Unix())
		clear(secret)
		if !matched {
			continue
		}
		if c.UsedTotpStep != nil && step <= *c.UsedTotpStep {
			// Same (or older) step presented again: replay.
			continue
		}
		used, merr := s.st.MarkTotpStepUsed(ctx, c.ID, step, now.Unix())
		if merr != nil {
			return nil, internalFault("TOTP step update failed")
		}
		if !used {
			// Lost a concurrent race or replay: reject.
			continue
		}
		s.clearFailures(ctx, authKindLogin, bucket)
		return s.createSession(ctx, p, AuthMethodCookieTOTP, r)
	}
	s.recordFailure(ctx, authKindLogin, bucket)
	return nil, fault("CO_AUT204", "MFA verification failed")
}

// TOTPEnrollBegin is the response of BeginTOTPEnrollment.
type TOTPEnrollBegin struct {
	ChallengeID string `json:"challenge_id"`
	Secret      string `json:"secret"`
	OtpauthURI  string `json:"otpauth_uri"`
	ExpiresAt   int64  `json:"expires_at"`
	Algorithm   string `json:"algorithm"`
	Digits      int64  `json:"digits"`
	Period      int64  `json:"period"`
}

type totpEnrollPayload struct {
	CredentialID string `json:"credential_id"`
}

// BeginTOTPEnrollment creates a pending (disabled) TOTP credential with its
// secret encrypted under the KEK and returns the base32 secret plus an
// otpauth:// URI. The credential becomes active only after FinishTOTPEnrollment
// verifies a code from it.
func (s *Service) BeginTOTPEnrollment(ctx context.Context, sess *SessionInfo, r *http.Request) (*TOTPEnrollBegin, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	p, err := s.st.GetPrincipal(ctx, sess.PrincipalID)
	if err != nil || !p.IsConsoleAdmin || p.Status != "active" {
		return nil, fault("CO_AUT205", "console principal is not active")
	}
	secret, gerr := GenerateTOTPSecret()
	if gerr != nil {
		return nil, internalFault("TOTP secret generation failed")
	}
	defer clear(secret)
	credID, ierr := s.ids.New(platform.PrefixTOTP)
	if ierr != nil {
		return nil, internalFault("TOTP credential id generation failed")
	}
	enc, eerr := crypto.Seal(s.kek, totpAAD(credID), secret)
	if eerr != nil {
		return nil, internalFault("TOTP secret encryption failed")
	}
	now := s.nowUnix()
	if cerr := s.st.CreateTotpCredential(ctx, store.TotpCredential{
		ID: credID, AdminPrincipalID: p.ID, SecretEnc: enc,
		Algorithm: "SHA1", Digits: totpDigits, Period: totpPeriod,
		Status: "disabled", CreatedAt: now,
	}); cerr != nil {
		return nil, internalFault("TOTP credential persistence failed")
	}
	payload, _ := json.Marshal(totpEnrollPayload{CredentialID: credID})
	challengeID, expiresAt, f := s.createChallenge(ctx, p.ID, PurposeTOTPEnroll, string(payload))
	if f != nil {
		return nil, f
	}
	b32 := totpSecretEnc.EncodeToString(secret)
	label := url.PathEscape("SuzumeMCP:" + p.Name)
	uri := "otpauth://totp/" + label + "?secret=" + b32 + "&issuer=SuzumeMCP&algorithm=SHA1&digits=6&period=30"
	return &TOTPEnrollBegin{
		ChallengeID: challengeID, Secret: b32, OtpauthURI: uri,
		ExpiresAt: expiresAt, Algorithm: "SHA1", Digits: totpDigits, Period: totpPeriod,
	}, nil
}

// FinishTOTPEnrollment verifies the first code from the pending credential
// and activates it.
func (s *Service) FinishTOTPEnrollment(ctx context.Context, sess *SessionInfo, challengeID, code string) (*CredentialView, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	now := s.nowUnix()
	ch, cerr := s.st.ConsumeConsoleChallenge(ctx, challengeID, now)
	if cerr != nil {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	if ch.Purpose != PurposeTOTPEnroll || ch.AdminPrincipalID != sess.PrincipalID {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	var payload totpEnrollPayload
	if err := json.Unmarshal([]byte(ch.PayloadJSON), &payload); err != nil || payload.CredentialID == "" {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	cred, gerr := s.st.GetTotpCredential(ctx, payload.CredentialID)
	if gerr != nil || cred.AdminPrincipalID != sess.PrincipalID || cred.Status != "disabled" {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	secret, oerr := crypto.Open(s.kek, totpAAD(cred.ID), cred.SecretEnc)
	if oerr != nil {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	step, matched := matchTOTPStep(secret, code, now)
	clear(secret)
	if !matched {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	if aerr := s.st.ActivateTotpCredential(ctx, cred.ID, step, now); aerr != nil {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	return &CredentialView{
		ID: cred.ID, Type: "totp", Name: "TOTP", Status: "active", CreatedAt: cred.CreatedAt,
	}, nil
}

// createChallenge stores a single-use, expiring console challenge and returns
// its id and expiry.
func (s *Service) createChallenge(ctx context.Context, principalID, purpose, payloadJSON string) (string, int64, *Fault) {
	if _, derr := s.st.DeleteExpiredConsoleChallenges(ctx, s.nowUnix()); derr != nil {
		s.log.Error("delete expired challenges", "error", "store")
	}
	id, err := s.ids.New(platform.PrefixChallenge)
	if err != nil {
		return "", 0, internalFault("challenge id generation failed")
	}
	raw, err := platform.NewNonce(32)
	if err != nil {
		return "", 0, internalFault("challenge generation failed")
	}
	now := s.nowUnix()
	expires := now + s.challengeTTLSec
	if err := s.st.CreateConsoleChallenge(ctx, store.ConsoleChallenge{
		ID: id, ChallengeHash: sha256Hex(raw), AdminPrincipalID: principalID,
		Purpose: purpose, PayloadJSON: payloadJSON, CreatedAt: now, ExpiresAt: expires,
	}); err != nil {
		return "", 0, internalFault("challenge persistence failed")
	}
	return id, expires, nil
}
