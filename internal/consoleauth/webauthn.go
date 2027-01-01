package consoleauth

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// waUser adapts a Console administrator to the webauthn.User interface.
type waUser struct {
	id          []byte
	name        string
	displayName string
	creds       []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// webauthnChallengePayload is stored in console_challenges.payload_json.
type webauthnChallengePayload struct {
	SessionData webauthn.SessionData `json:"session_data"`
	PrincipalID string               `json:"principal_id,omitempty"`
	Name        string               `json:"name,omitempty"`
}

// WebAuthnLoginBegin is the response of the WebAuthn login begin step.
type WebAuthnLoginBegin struct {
	ChallengeID string                                     `json:"challenge_id"`
	PublicKey   protocol.PublicKeyCredentialRequestOptions `json:"publicKey"`
	ExpiresAt   int64                                      `json:"expires_at"`
	Preferred   string                                     `json:"preferred"`
	Methods     []string                                   `json:"methods"`
}

// WebAuthnRegisterBegin is the response of the WebAuthn registration begin step.
type WebAuthnRegisterBegin struct {
	ChallengeID string                                      `json:"challenge_id"`
	PublicKey   protocol.PublicKeyCredentialCreationOptions `json:"publicKey"`
	ExpiresAt   int64                                       `json:"expires_at"`
}

// newWebAuthn builds the relying-party configuration for r: RPID is the host of
// public_url (or of the Host header), and the accepted origins are the Console
// same-origin plus console.allowed_origins.
func (s *Service) newWebAuthn(r *http.Request) (*webauthn.WebAuthn, error) {
	base, err := url.Parse(s.absoluteBase(r))
	if err != nil || base.Hostname() == "" {
		return nil, err
	}
	rpID := base.Hostname()
	origins := []string{s.sameOrigin(r)}
	for _, raw := range s.cfg.Console.AllowedOrigins {
		if norm, ok := normalizeOrigin(raw); ok {
			dup := false
			for _, o := range origins {
				if o == norm {
					dup = true
					break
				}
			}
			if !dup {
				origins = append(origins, norm)
			}
		}
	}
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "SuzumeMCP Console",
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
}

func toLibraryCredential(c store.WebAuthnCredential) webauthn.Credential {
	var flags protocol.AuthenticatorFlags
	if c.BackupEligible {
		flags |= protocol.FlagBackupEligible
	}
	if c.BackupState {
		flags |= protocol.FlagBackupState
	}
	var aaguid []byte
	if c.AAGUID != "" {
		if b, err := hex.DecodeString(c.AAGUID); err == nil && len(b) == 16 {
			aaguid = b
		}
	}
	var transports []protocol.AuthenticatorTransport
	if c.Transports != "" {
		var names []string
		if err := json.Unmarshal([]byte(c.Transports), &names); err == nil {
			for _, n := range names {
				switch protocol.AuthenticatorTransport(n) {
				case protocol.USB, protocol.NFC, protocol.BLE, protocol.SmartCard, protocol.Hybrid, protocol.Internal:
					transports = append(transports, protocol.AuthenticatorTransport(n))
				}
			}
		}
	}
	signCount := uint32(0)
	if c.SignCount > 0 && c.SignCount <= math.MaxUint32 {
		signCount = uint32(c.SignCount)
	}
	return webauthn.Credential{
		ID:        c.CredentialID,
		PublicKey: c.PublicKey,
		Flags:     webauthn.NewCredentialFlags(flags),
		Transport: transports,
		Authenticator: webauthn.Authenticator{
			AAGUID:    aaguid,
			SignCount: signCount,
		},
	}
}

func (s *Service) activeWebAuthnCredentials(ctx context.Context, principalID string) ([]webauthn.Credential, error) {
	rows, err := s.st.ListWebAuthnCredentials(ctx, principalID)
	if err != nil {
		return nil, err
	}
	out := make([]webauthn.Credential, 0, len(rows))
	for _, c := range rows {
		if c.Status == "active" {
			out = append(out, toLibraryCredential(c))
		}
	}
	return out, nil
}

// BeginWebAuthnLogin starts a WebAuthn assertion ceremony for principalName.
// The options list the principal's registered credentials (no allow-list when
// the principal is unknown, so the response does not reveal whether it exists);
// the challenge is single-use and expires after 300 seconds.
func (s *Service) BeginWebAuthnLogin(ctx context.Context, principalName string, r *http.Request) (*WebAuthnLoginBegin, *Fault) {
	name := strings.TrimSpace(principalName)
	if name == "" {
		return nil, fault("SV_REQ101", "principal is required")
	}
	user := &waUser{}
	var allowed []protocol.CredentialDescriptor
	var principalID string
	if p, err := s.st.GetPrincipalByName(ctx, name); err == nil {
		if p.IsConsoleAdmin && p.Status == "active" && p.Kind == "owner" {
			principalID = p.ID
			creds, cerr := s.activeWebAuthnCredentials(ctx, p.ID)
			if cerr != nil {
				return nil, internalFault("webauthn credential lookup failed")
			}
			user = &waUser{id: []byte(p.ID), name: p.Name, displayName: p.DisplayName, creds: creds}
			for _, c := range creds {
				allowed = append(allowed, c.Descriptor())
			}
		}
	}
	if principalID == "" {
		// Unknown principal: still return a well-formed challenge so the
		// response is indistinguishable from a known one.
		raw, rerr := platform.NewNonce(16)
		if rerr != nil {
			return nil, internalFault("challenge generation failed")
		}
		user = &waUser{id: []byte(raw), name: "console"}
	}
	w, err := s.newWebAuthn(r)
	if err != nil {
		return nil, internalFault("webauthn configuration failed")
	}
	var assertion *protocol.CredentialAssertion
	var session *webauthn.SessionData
	if len(allowed) > 0 {
		assertion, session, err = w.BeginLogin(user,
			webauthn.WithUserVerification(protocol.VerificationRequired),
			webauthn.WithAllowedCredentials(allowed),
		)
	} else {
		// No registered WebAuthn credential for this name (or unknown name):
		// still issue a well-formed, single-use challenge without an allow-list
		// so the response does not reveal whether the principal exists. The
		// finish step always fails with CO_AUT204.
		assertion, session, err = w.BeginDiscoverableLogin(
			webauthn.WithUserVerification(protocol.VerificationRequired),
		)
	}
	if err != nil || session == nil {
		return nil, internalFault("webauthn login begin failed")
	}
	session.UserVerification = protocol.VerificationRequired
	payload, _ := json.Marshal(webauthnChallengePayload{SessionData: *session, PrincipalID: principalID})
	challengeID, expiresAt, f := s.createChallengeWithHash(ctx, principalID, PurposeWebAuthnLogin, string(payload), sha256Hex(session.Challenge))
	if f != nil {
		return nil, f
	}
	methods, preferred := s.loginMethods()
	return &WebAuthnLoginBegin{
		ChallengeID: challengeID,
		PublicKey:   assertion.Response,
		ExpiresAt:   expiresAt,
		Preferred:   preferred,
		Methods:     methods,
	}, nil
}

// FinishWebAuthnLogin validates the assertion against the single-use challenge
// and, on success, creates the __Host-suzume_session Cookie session
// (auth_method cookie_webauthn, userVerification required). Every failure is
// 401 CO_AUT204 with details not exposed; repeated failures lock (principal,
// IP) with 429 CO_AUT501 + Retry-After.
func (s *Service) FinishWebAuthnLogin(ctx context.Context, challengeID string, credentialJSON []byte, r *http.Request) (*LoginResult, *Fault) {
	if challengeID == "" || len(credentialJSON) == 0 {
		return nil, fault("SV_REQ101", "challenge_id and credential are required")
	}
	now := s.nowUnix()
	ipHash := s.ipHash(r)
	ch, cerr := s.st.ConsumeConsoleChallenge(ctx, challengeID, now)
	if cerr != nil || ch.Purpose != PurposeWebAuthnLogin {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	var payload webauthnChallengePayload
	if err := json.Unmarshal([]byte(ch.PayloadJSON), &payload); err != nil || payload.PrincipalID == "" {
		s.recordFailure(ctx, authKindLogin, lockoutBucket(authKindLogin, "unknown:"+sha256Hex(challengeID)[:16], ipHash))
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	p, perr := s.st.GetPrincipal(ctx, payload.PrincipalID)
	if perr != nil || !p.IsConsoleAdmin || p.Status != "active" || p.Kind != "owner" {
		s.recordFailure(ctx, authKindLogin, lockoutBucket(authKindLogin, payload.PrincipalID, ipHash))
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	bucket := lockoutBucket(authKindLogin, p.ID, ipHash)
	if f := s.checkLockout(ctx, authKindLogin, bucket); f != nil {
		return nil, f
	}
	creds, lerr := s.activeWebAuthnCredentials(ctx, p.ID)
	if lerr != nil {
		return nil, internalFault("webauthn credential lookup failed")
	}
	user := &waUser{id: []byte(p.ID), name: p.Name, displayName: p.DisplayName, creds: creds}
	w, werr := s.newWebAuthn(r)
	if werr != nil {
		return nil, internalFault("webauthn configuration failed")
	}
	parsed, perr2 := protocol.ParseCredentialRequestResponseBytes(credentialJSON)
	if perr2 != nil {
		s.recordFailure(ctx, authKindLogin, bucket)
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	cred, verr := w.ValidateLogin(user, payload.SessionData, parsed)
	if verr != nil || cred == nil {
		s.recordFailure(ctx, authKindLogin, bucket)
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	stored, serr := s.st.GetWebAuthnCredentialByCredentialID(ctx, parsed.RawID)
	if serr != nil || stored.AdminPrincipalID != p.ID || stored.Status != "active" {
		s.recordFailure(ctx, authKindLogin, bucket)
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	signCount := int64(cred.Authenticator.SignCount)
	if uerr := s.st.UpdateWebAuthnCredentialUse(ctx, stored.ID, signCount, cred.Flags.BackupState, now); uerr != nil {
		return nil, internalFault("webauthn credential update failed")
	}
	s.clearFailures(ctx, authKindLogin, bucket)
	return s.createSession(ctx, p, AuthMethodCookieWebAuthn, r)
}

// BeginWebAuthnRegistration starts the registration of a new passkey for the
// session principal. The challenge is single-use and bound to the principal.
func (s *Service) BeginWebAuthnRegistration(ctx context.Context, sess *SessionInfo, name string, r *http.Request) (*WebAuthnRegisterBegin, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	p, perr := s.st.GetPrincipal(ctx, sess.PrincipalID)
	if perr != nil || !p.IsConsoleAdmin || p.Status != "active" || p.Kind != "owner" {
		return nil, fault("CO_AUT205", "console principal is not active")
	}
	if len(name) > 64 || strings.ContainsRune(name, 0) {
		return nil, fault("SV_REQ102", "credential name is invalid")
	}
	creds, cerr := s.activeWebAuthnCredentials(ctx, p.ID)
	if cerr != nil {
		return nil, internalFault("webauthn credential lookup failed")
	}
	user := &waUser{id: []byte(p.ID), name: p.Name, displayName: p.DisplayName, creds: creds}
	w, werr := s.newWebAuthn(r)
	if werr != nil {
		return nil, internalFault("webauthn configuration failed")
	}
	creation, session, berr := w.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		}),
	)
	if berr != nil {
		return nil, internalFault("webauthn registration begin failed")
	}
	session.UserVerification = protocol.VerificationRequired
	payload, _ := json.Marshal(webauthnChallengePayload{SessionData: *session, PrincipalID: p.ID, Name: name})
	challengeID, expiresAt, f := s.createChallengeWithHash(ctx, p.ID, PurposeWebAuthnRegister, string(payload), sha256Hex(session.Challenge))
	if f != nil {
		return nil, f
	}
	return &WebAuthnRegisterBegin{
		ChallengeID: challengeID,
		PublicKey:   creation.Response,
		ExpiresAt:   expiresAt,
	}, nil
}

// FinishWebAuthnRegistration verifies the attestation response against the
// single-use challenge and stores the credential (status active).
func (s *Service) FinishWebAuthnRegistration(ctx context.Context, sess *SessionInfo, challengeID string, credentialJSON []byte, name string, r *http.Request) (*CredentialView, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	if challengeID == "" || len(credentialJSON) == 0 {
		return nil, fault("SV_REQ101", "challenge_id and credential are required")
	}
	now := s.nowUnix()
	ch, cerr := s.st.ConsumeConsoleChallenge(ctx, challengeID, now)
	if cerr != nil || ch.Purpose != PurposeWebAuthnRegister || ch.AdminPrincipalID != sess.PrincipalID {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	var payload webauthnChallengePayload
	if err := json.Unmarshal([]byte(ch.PayloadJSON), &payload); err != nil || payload.PrincipalID != sess.PrincipalID {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	p, perr := s.st.GetPrincipal(ctx, sess.PrincipalID)
	if perr != nil || !p.IsConsoleAdmin || p.Status != "active" || p.Kind != "owner" {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	creds, lerr := s.activeWebAuthnCredentials(ctx, p.ID)
	if lerr != nil {
		return nil, internalFault("webauthn credential lookup failed")
	}
	user := &waUser{id: []byte(p.ID), name: p.Name, displayName: p.DisplayName, creds: creds}
	w, werr := s.newWebAuthn(r)
	if werr != nil {
		return nil, internalFault("webauthn configuration failed")
	}
	parsed, perr2 := protocol.ParseCredentialCreationResponseBytes(credentialJSON)
	if perr2 != nil {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	cred, verr := w.CreateCredential(user, payload.SessionData, parsed)
	if verr != nil || cred == nil {
		return nil, fault("CO_AUT204", "MFA verification failed")
	}
	if _, dup := s.st.GetWebAuthnCredentialByCredentialID(ctx, cred.ID); dup == nil {
		return nil, fault("SV_REQ102", "credential is already registered")
	}
	id, ierr := s.ids.New(platform.PrefixWebAuthn)
	if ierr != nil {
		return nil, internalFault("webauthn credential id generation failed")
	}
	if name == "" {
		name = payload.Name
	}
	if len(name) > 64 || strings.ContainsRune(name, 0) {
		return nil, fault("SV_REQ102", "credential name is invalid")
	}
	transportsJSON := "[]"
	if names := transportsToStrings(parsed.Response.Transports); len(names) > 0 {
		if b, merr := json.Marshal(names); merr == nil {
			transportsJSON = string(b)
		}
	}
	aaguid := ""
	if len(cred.Authenticator.AAGUID) == 16 {
		aaguid = hex.EncodeToString(cred.Authenticator.AAGUID)
	}
	row := store.WebAuthnCredential{
		ID: id, AdminPrincipalID: p.ID,
		CredentialID: append([]byte(nil), cred.ID...),
		PublicKey:    append([]byte(nil), cred.PublicKey...),
		SignCount:    int64(cred.Authenticator.SignCount),
		AAGUID:       aaguid, Transports: transportsJSON, Name: name,
		BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
		Status: "active", CreatedAt: now,
	}
	if serr := s.st.CreateWebAuthnCredential(ctx, row); serr != nil {
		if store.IsKind(serr, store.KindConstraint) {
			return nil, fault("SV_REQ102", "credential is already registered")
		}
		return nil, internalFault("webauthn credential persistence failed")
	}
	return &CredentialView{
		ID: id, Type: "webauthn", Name: name, Status: "active", CreatedAt: now,
	}, nil
}

func transportsToStrings(in []protocol.AuthenticatorTransport) []string {
	out := make([]string, 0, len(in))
	for _, t := range in {
		out = append(out, string(t))
	}
	return out
}

// createChallengeWithHash is createChallenge with an explicit challenge hash
// (WebAuthn stores sha256(challenge) as challenge_hash).
func (s *Service) createChallengeWithHash(ctx context.Context, principalID, purpose, payloadJSON, challengeHash string) (string, int64, *Fault) {
	if _, derr := s.st.DeleteExpiredConsoleChallenges(ctx, s.nowUnix()); derr != nil {
		s.log.Error("delete expired challenges", "error", "store")
	}
	id, err := s.ids.New(platform.PrefixChallenge)
	if err != nil {
		return "", 0, internalFault("challenge id generation failed")
	}
	now := s.nowUnix()
	expires := now + s.challengeTTLSec
	if err := s.st.CreateConsoleChallenge(ctx, store.ConsoleChallenge{
		ID: id, ChallengeHash: challengeHash, AdminPrincipalID: principalID,
		Purpose: purpose, PayloadJSON: payloadJSON, CreatedAt: now, ExpiresAt: expires,
	}); err != nil {
		return "", 0, internalFault("challenge persistence failed")
	}
	return id, expires, nil
}

// challengeTTL returns the challenge lifetime in seconds.
func (s *Service) challengeTTL() int64 {
	if s.challengeTTLSec > 0 {
		return s.challengeTTLSec
	}
	return defaultChallengeTTLSec
}
