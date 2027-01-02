package consoleentry

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
)

// Route paths of the Console authentication foundation.
const (
	PathLogin             = "/console/v0/auth/login"
	PathLogout            = "/console/v0/auth/logout"
	PathReauth            = "/console/v0/auth/reauth"
	PathMe                = "/console/v0/auth/me"
	PathCredentials       = "/console/v0/auth/credentials"
	PathCredential        = "/console/v0/auth/credentials/{id}"
	PathDeviceKeys        = "/console/v0/auth/device-keys"
	PathCredentialDisable = "/console/v0/auth/credentials/{id}/disable"
	PathWebAuthnRegBegin  = "/console/v0/auth/webauthn/register/begin"
	PathWebAuthnRegFinish = "/console/v0/auth/webauthn/register/finish"
	PathTOTPEnrollBegin   = "/console/v0/auth/totp/enroll/begin"
	PathTOTPEnrollFinish  = "/console/v0/auth/totp/enroll/finish"
)

// reauthNewCredentialTarget is the fixed target_id of the single-use
// keys.manage reauth scope for registering a new credential or MFA factor
// (Q8 確定仕様: keys.manage の target_id は "new").
const reauthNewCredentialTarget = "new"

// maxRequestBodyBytes bounds every Console authentication request body.
const maxRequestBodyBytes int64 = 64 * 1024

// Options configures Register.
type Options struct {
	Config  *config.Config
	Clock   platform.Clock
	Logger  *slog.Logger
	Service *consoleauth.Service
	// OAuth is the OAuth domain service used by the Console OAuth management
	// API (code lookup/decide, DCR approval, clients CRUD). Required.
	OAuth *oauth.Service
	// Principals is the principal/token/session/grants domain service. Required.
	Principals *principals.Service
	// Auditor writes the append-only audit log; nil uses a Recorder on Clock.
	Auditor *audit.Recorder
	// Core is the shared use-case gateway (PR-09). nil builds one from
	// Service, OAuth, Principals and Auditor so the Console API and the local
	// Console socket run the same use cases.
	Core *core.App
}

type handler struct {
	cfg        *config.Config
	clock      platform.Clock
	log        *slog.Logger
	svc        *consoleauth.Service
	oauth      *oauth.Service
	principals *principals.Service
	auditor    *audit.Recorder
	core       *core.App
}

// Register adds the PR-07 Console authentication routes to r:
//
//	POST   /console/v0/auth/login                      WebAuthn / TOTP / device key login
//	POST   /console/v0/auth/logout                     session revocation
//	POST   /console/v0/auth/reauth                     short-lived reauth token
//	GET    /console/v0/auth/me                         session + credential summary
//	GET    /console/v0/auth/credentials                credential list
//	DELETE /console/v0/auth/credentials/{id}           credential deletion (single-use reauth admin.credential.manage, target_id={id}; 409 CO_RES402 on last)
//	POST   /console/v0/auth/credentials/{id}/disable   credential disable (same reauth; 409 CO_RES402 on last)
//	POST   /console/v0/auth/device-keys                device key registration (single-use reauth keys.manage, target_id="new"; 201 CredentialView)
//	POST   /console/v0/auth/webauthn/register/begin    passkey enrollment begin (single-use reauth keys.manage, target_id="new")
//	POST   /console/v0/auth/webauthn/register/finish   passkey enrollment finish (same reauth)
//	POST   /console/v0/auth/totp/enroll/begin          TOTP enrollment begin (same reauth)
//	POST   /console/v0/auth/totp/enroll/finish         TOTP enrollment finish (same reauth)
//
// Every single-use token is consumed by the one request that presents it, so
// begin and finish each require their own reauth token (the spec attaches
// "同上の reauth" to both members of each begin/finish pair).
//
// Unknown /console/v0 paths answer 404 SV_REQ301 and unsupported methods on a
// registered path answer 405 SV_REQ302 with an Allow header (httpapi.Router).
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.NewInvalidConfig("consoleentry: nil router")
	}
	if opts.Service == nil {
		return errors.NewInvalidConfig("consoleentry: consoleauth service is required")
	}
	if opts.OAuth == nil {
		return errors.NewInvalidConfig("consoleentry: oauth service is required")
	}
	if opts.Principals == nil {
		return errors.NewInvalidConfig("consoleentry: principals service is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	auditor := opts.Auditor
	if auditor == nil {
		auditor = audit.NewRecorder(clock)
	}
	coreApp := opts.Core
	if coreApp == nil {
		var cerr error
		coreApp, cerr = core.New(core.Options{
			OAuth: opts.OAuth, Principals: opts.Principals, ConsoleAuth: opts.Service,
			Auditor: auditor, Clock: clock, Logger: opts.Logger,
		})
		if cerr != nil {
			return cerr
		}
	}
	h := &handler{
		cfg: cfg, clock: clock, log: opts.Logger, svc: opts.Service,
		oauth: opts.OAuth, principals: opts.Principals, auditor: auditor, core: coreApp,
	}

	r.HandleFunc(http.MethodPost, PathLogin, h.handleLogin)
	r.HandleFunc(http.MethodPost, PathLogout, h.withAuth(h.handleLogout))
	r.HandleFunc(http.MethodPost, PathReauth, h.withAuth(h.handleReauth))
	r.HandleFunc(http.MethodGet, PathMe, h.withAuth(h.handleMe))
	r.HandleFunc(http.MethodGet, PathCredentials, h.withAuth(h.handleCredentials))
	r.HandleFunc(http.MethodDelete, PathCredential, h.withAuth(h.handleCredentialDelete))
	r.HandleFunc(http.MethodPost, PathCredentialDisable, h.withAuth(h.handleCredentialDisable))
	r.HandleFunc(http.MethodPost, PathDeviceKeys, h.withAuth(h.handleDeviceKeyRegister))
	r.HandleFunc(http.MethodPost, PathWebAuthnRegBegin, h.withAuth(h.handleWebAuthnRegBegin))
	r.HandleFunc(http.MethodPost, PathWebAuthnRegFinish, h.withAuth(h.handleWebAuthnRegFinish))
	r.HandleFunc(http.MethodPost, PathTOTPEnrollBegin, h.withAuth(h.handleTOTPEnrollBegin))
	r.HandleFunc(http.MethodPost, PathTOTPEnrollFinish, h.withAuth(h.handleTOTPEnrollFinish))

	// PR-08: Console OAuth administration API. There is deliberately NO
	// listing endpoint for 8-digit approval codes (GET /console/v0/oauth/code
	// etc. fall through to 404 SV_REQ301).
	r.HandleFunc(http.MethodPost, PathOAuthCodeLookup, h.withAuth(h.handleOAuthCodeLookup))
	r.HandleFunc(http.MethodPost, PathOAuthCodeDecide, h.withAuth(h.handleOAuthCodeDecide))
	r.HandleFunc(http.MethodGet, PathOAuthDCRPending, h.withAuth(h.handleDCRPending))
	r.HandleFunc(http.MethodGet, PathOAuthDCRClient, h.withAuth(h.handleDCRGet))
	r.HandleFunc(http.MethodPost, PathOAuthDCRApprove, h.withAuth(h.handleDCRApprove))
	r.HandleFunc(http.MethodPost, PathOAuthDCRDeny, h.withAuth(h.handleDCRDeny))
	r.HandleFunc(http.MethodGet, PathOAuthClients, h.withAuth(h.handleClientsList))
	r.HandleFunc(http.MethodPost, PathOAuthClients, h.withAuth(h.handleClientCreate))
	r.HandleFunc(http.MethodGet, PathOAuthClient, h.withAuth(h.handleClientGet))
	r.HandleFunc(http.MethodPut, PathOAuthClient, h.withAuth(h.handleClientUpdate))
	r.HandleFunc(http.MethodDelete, PathOAuthClient, h.withAuth(h.handleClientDelete))

	// PR-08: principals, grants, tokens and sessions.
	r.HandleFunc(http.MethodGet, PathPrincipals, h.withAuth(h.handlePrincipalsList))
	r.HandleFunc(http.MethodPost, PathPrincipals, h.withAuth(h.handlePrincipalCreate))
	r.HandleFunc(http.MethodGet, PathPrincipal, h.withAuth(h.handlePrincipalGet))
	r.HandleFunc(http.MethodPut, PathPrincipal, h.withAuth(h.handlePrincipalUpdate))
	r.HandleFunc(http.MethodDelete, PathPrincipal, h.withAuth(h.handlePrincipalDelete))
	r.HandleFunc(http.MethodPut, PathPrincipalNotify, h.withAuth(h.handlePrincipalNotify))
	r.HandleFunc(http.MethodPut, PathPrincipalWake, h.withAuth(h.handlePrincipalWake))
	r.HandleFunc(http.MethodGet, PathPrincipalGrants, h.withAuth(h.handlePrincipalGrantsGet))
	r.HandleFunc(http.MethodPut, PathPrincipalGrants, h.withAuth(h.handlePrincipalGrantsPut))
	r.HandleFunc(http.MethodPost, PathPrincipalRevokeAll, h.withAuth(h.handlePrincipalRevokeAll))
	r.HandleFunc(http.MethodGet, PathPrincipalTokens, h.withAuth(h.handlePrincipalTokensList))
	r.HandleFunc(http.MethodPost, PathPrincipalTokens, h.withAuth(h.handlePrincipalTokenIssue))
	r.HandleFunc(http.MethodDelete, PathPrincipalToken, h.withAuth(h.handlePrincipalTokenDelete))
	r.HandleFunc(http.MethodGet, PathTokens, h.withAuth(h.handleTokensList))
	r.HandleFunc(http.MethodGet, PathSessions, h.withAuth(h.handleSessionsList))
	r.HandleFunc(http.MethodDelete, PathSession, h.withAuth(h.handleSessionDelete))

	// PR-11: safety documents and administration API.
	r.HandleFunc(http.MethodGet, PathStops, h.withAuth(h.handleStopsList))
	r.HandleFunc(http.MethodPost, PathStops, h.withAuth(h.handleStopCreate))
	r.HandleFunc(http.MethodDelete, PathStop, h.withAuth(h.handleStopRelease))
	r.HandleFunc(http.MethodGet, PathGuardrails, h.withAuth(h.handleGuardrailsGet))
	r.HandleFunc(http.MethodPut, PathGuardrails, h.withAuth(h.handleGuardrailsPut))
	r.HandleFunc(http.MethodPost, PathGuardrailRule, h.withAuth(h.handleGuardrailRuleCreate))
	r.HandleFunc(http.MethodPut, PathGuardrailByID, h.withAuth(h.handleGuardrailRuleUpdate))
	r.HandleFunc(http.MethodDelete, PathGuardrailByID, h.withAuth(h.handleGuardrailRuleDelete))
	r.HandleFunc(http.MethodGet, PathSettings, h.withAuth(h.handleSettingsGet))
	r.HandleFunc(http.MethodPut, PathSettings, h.withAuth(h.handleSettingsPut))
	r.HandleFunc(http.MethodGet, PathFeatures, h.withAuth(h.handleFeaturesGet))
	r.HandleFunc(http.MethodPut, PathFeatures, h.withAuth(h.handleFeaturesPut))
	r.HandleFunc(http.MethodGet, PathMCPAliases, h.withAuth(h.handleMCPAliasesList))
	r.HandleFunc(http.MethodPost, PathMCPAliases, h.withAuth(h.handleMCPAliasCreate))
	r.HandleFunc(http.MethodDelete, PathMCPAlias, h.withAuth(h.handleMCPAliasDelete))
	r.HandleFunc(http.MethodGet, PathApprovals, h.withAuth(h.handleApprovalsList))
	r.HandleFunc(http.MethodGet, PathApproval, h.withAuth(h.handleApprovalGet))
	r.HandleFunc(http.MethodPost, PathApprovalDecision, h.withAuth(h.handleApprovalDecision))
	r.HandleFunc(http.MethodGet, PathGuideProposals, h.withAuth(h.handleGuideProposalsList))
	r.HandleFunc(http.MethodGet, PathGuideProposal, h.withAuth(h.handleGuideProposalGet))
	r.HandleFunc(http.MethodPost, PathGuideProposalDecide, h.withAuth(h.handleGuideProposalDecision))
	r.HandleFunc(http.MethodGet, PathGuides, h.withAuth(h.handleGuidesList))
	r.HandleFunc(http.MethodPost, PathGuides, h.withAuth(h.handleGuideCreate))
	r.HandleFunc(http.MethodGet, PathGuide, h.withAuth(h.handleGuideGet))
	r.HandleFunc(http.MethodPut, PathGuide, h.withAuth(h.handleGuideUpdate))
	r.HandleFunc(http.MethodDelete, PathGuide, h.withAuth(h.handleGuideDelete))
	r.HandleFunc(http.MethodGet, PathNodeGroups, h.withAuth(h.handleNodeGroupsList))
	r.HandleFunc(http.MethodPost, PathNodeGroups, h.withAuth(h.handleNodeGroupCreate))
	r.HandleFunc(http.MethodPut, PathNodeGroup, h.withAuth(h.handleNodeGroupUpdate))
	r.HandleFunc(http.MethodDelete, PathNodeGroup, h.withAuth(h.handleNodeGroupDelete))
	r.HandleFunc(http.MethodPost, PathNodeGroupStop, h.withAuth(h.handleNodeGroupStop))
	r.HandleFunc(http.MethodGet, PathNodePairings, h.withAuth(h.handlePairingsList))
	r.HandleFunc(http.MethodPost, PathNodePairingDecision, h.withAuth(h.handlePairingDecision))
	r.HandleFunc(http.MethodGet, PathNodeRequests, h.withAuth(h.handleNodeRequestsList))
	r.HandleFunc(http.MethodPost, PathNodeRequestDecision, h.withAuth(h.handleNodeRequestDecision))
	r.HandleFunc(http.MethodGet, PathNodes, h.withAuth(h.handleNodesList))
	r.HandleFunc(http.MethodGet, PathNode, h.withAuth(h.handleNodeGet))
	r.HandleFunc(http.MethodDelete, PathNode, h.withAuth(h.handleNodeDelete))
	r.HandleFunc(http.MethodPut, PathNodeGroupAssign, h.withAuth(h.handleNodeGroupAssign))
	r.HandleFunc(http.MethodGet, PathNodeManifest, h.withAuth(h.handleNodeManifestGet))
	r.HandleFunc(http.MethodPut, PathNodeManifestOp, h.withAuth(h.handleNodeManifestOperationPut))
	r.HandleFunc(http.MethodPut, PathNodeManifestDoc, h.withAuth(h.handleNodeManifestDocPut))
	r.HandleFunc(http.MethodGet, PathSigns, h.withAuth(h.handleSignsList))
	r.HandleFunc(http.MethodPut, PathSign, h.withAuth(h.handleSignSet))
	r.HandleFunc(http.MethodDelete, PathSign, h.withAuth(h.handleSignClear))
	// PR-12: job queue listing, detail and cancellation.
	r.HandleFunc(http.MethodGet, PathJobs, h.withAuth(h.handleJobsList))
	r.HandleFunc(http.MethodGet, PathJob, h.withAuth(h.handleJobGet))
	r.HandleFunc(http.MethodPost, PathJobCancel, h.withAuth(h.handleJobCancel))
	// PR-13: files, share links and upload sessions.
	r.HandleFunc(http.MethodGet, PathFileStats, h.withAuth(h.handleFileStats))
	r.HandleFunc(http.MethodGet, PathFiles, h.withAuth(h.handleFilesList))
	r.HandleFunc(http.MethodGet, PathFile, h.withAuth(h.handleFileGet))
	r.HandleFunc(http.MethodGet, PathFileVersions, h.withAuth(h.handleFileVersions))
	r.HandleFunc(http.MethodPost, PathFileRestore, h.withAuth(h.handleFileRestore))
	r.HandleFunc(http.MethodDelete, PathFile, h.withAuth(h.handleFileDelete))
	r.HandleFunc(http.MethodGet, PathShares, h.withAuth(h.handleSharesList))
	r.HandleFunc(http.MethodDelete, PathShare, h.withAuth(h.handleShareRevoke))
	r.HandleFunc(http.MethodGet, PathUploads, h.withAuth(h.handleUploadsList))
	r.HandleFunc(http.MethodDelete, PathUpload, h.withAuth(h.handleUploadAbort))
	// PR-14: Console SSE stream, mail, board threads/posts, schema update and
	// overview/dashboard/badges aggregations.
	r.HandleFunc(http.MethodGet, PathConsoleEvents, h.withAuth(h.handleConsoleEvents))
	r.HandleFunc(http.MethodGet, PathConsoleMail, h.withAuth(h.handleConsoleMailList))
	r.HandleFunc(http.MethodGet, PathConsoleMessage, h.withAuth(h.handleConsoleMailGet))
	r.HandleFunc(http.MethodDelete, PathConsoleMessage, h.withAuth(h.handleConsoleMailDelete))
	r.HandleFunc(http.MethodGet, PathBoardThreads, h.withAuth(h.handleBoardThreadsList))
	r.HandleFunc(http.MethodGet, PathBoardThread, h.withAuth(h.handleBoardThreadGet))
	r.HandleFunc(http.MethodPut, PathBoardThread, h.withAuth(h.handleBoardThreadUpdate))
	r.HandleFunc(http.MethodDelete, PathBoardThread, h.withAuth(h.handleBoardThreadDelete))
	r.HandleFunc(http.MethodDelete, PathBoardPost, h.withAuth(h.handleBoardPostDelete))
	r.HandleFunc(http.MethodGet, PathBoardSchema, h.withAuth(h.handleBoardSchemaGet))
	r.HandleFunc(http.MethodPut, PathBoardSchema, h.withAuth(h.handleBoardSchemaPut))
	r.HandleFunc(http.MethodGet, PathOverview, h.withAuth(h.handleOverview))
	r.HandleFunc(http.MethodGet, PathDashboard, h.withAuth(h.handleDashboard))
	r.HandleFunc(http.MethodGet, PathBadges, h.withAuth(h.handleBadges))
	// PR-15: read-only WebDAV (/dav/) app passwords (issue / list / revoke).
	r.HandleFunc(http.MethodGet, PathDAVAppPasswords, h.withAuth(h.handleDAVAppPasswordsList))
	r.HandleFunc(http.MethodPost, PathDAVAppPasswords, h.withAuth(h.handleDAVAppPasswordIssue))
	r.HandleFunc(http.MethodDelete, PathDAVAppPassword, h.withAuth(h.handleDAVAppPasswordRevoke))
	// PR-E4: screenshot (画面ログ) list, detail and immediate delete
	// (DELETE requires the screenshots.delete reauth scope and is audited).
	r.HandleFunc(http.MethodGet, PathScreenshots, h.withAuth(h.handleScreenshotsList))
	r.HandleFunc(http.MethodGet, PathScreenshot, h.withAuth(h.handleScreenshotGet))
	r.HandleFunc(http.MethodDelete, PathScreenshot, h.withAuth(h.handleScreenshotDelete))
	// Console 監査・ログ area: audit log search and action types, merged
	// system logs, and AI activity list/detail/review. This closes the last
	// spec-only routes of §2.4 (spec-only 0).
	r.HandleFunc(http.MethodGet, PathAudit, h.withAuth(h.handleAuditList))
	r.HandleFunc(http.MethodGet, PathAuditActionTypes, h.withAuth(h.handleAuditActionTypes))
	r.HandleFunc(http.MethodGet, PathLogs, h.withAuth(h.handleLogsList))
	r.HandleFunc(http.MethodGet, PathActivity, h.withAuth(h.handleActivityList))
	r.HandleFunc(http.MethodGet, PathActivityByID, h.withAuth(h.handleActivityGet))
	r.HandleFunc(http.MethodPost, PathActivityReview, h.withAuth(h.handleActivityReview))
	return nil
}

// RFC 9421 signature header names (the Console verifier lives in consoleauth).
const (
	headerSignatureInput = "Signature-Input"
	headerSignature      = "Signature"
)

// hasSessionCookie reports whether the request carries a non-empty
// __Host-suzume_session Cookie.
func hasSessionCookie(r *http.Request) bool {
	c, err := r.Cookie(consoleauth.SessionCookieName)
	return err == nil && c != nil && c.Value != ""
}

// parseDPoPAuthorization extracts the credential of an Authorization: DPoP
// header. ok is true whenever the header uses the DPoP scheme (even when the
// token after the scheme is empty); token is the trimmed credential.
func parseDPoPAuthorization(h string) (token string, ok bool) {
	h = strings.TrimSpace(h)
	if len(h) < 4 || !strings.EqualFold(h[:4], "DPoP") {
		return "", false
	}
	if len(h) > 4 && h[4] != ' ' && h[4] != '\t' {
		return "", false
	}
	return strings.TrimSpace(h[4:]), true
}

// readSignedBody reads the request body (bounded by maxRequestBodyBytes; over
// the bound is 413 SV_REQ501) for RFC 9421 signature verification and restores
// r.Body with io.NopCloser(bytes.NewReader(body)) so the handler can read the
// very same bytes again.
func readSignedBody(w http.ResponseWriter, r *http.Request) ([]byte, *consoleauth.Fault) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var mbe *http.MaxBytesError
		if stderrors.As(err, &mbe) {
			return nil, consoleauth.FaultFromCode("SV_REQ501", "request body is too large")
		}
		return nil, consoleauth.FaultFromCode("SV_REQ101", "request body could not be read")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// withAuth authenticates a Console API request as one of:
//
//   - a __Host-suzume_session Cookie session (with the X-Suzume-CSRF / Origin /
//     Sec-Fetch-Site verification on unsafe methods, 403 CO_AUT203), or
//   - a per-request P-256 device-key RFC 9421 signature (Signature-Input +
//     Signature headers), or
//   - a per-request P-256 device-key DPoP proof (DPoP header, optionally with
//     Authorization: DPoP <aud=console token> bound through ath and cnf.jkt).
//
// Authorization: Bearer is refused first with 403 CO_AUT201 (before any mixed
// detection). A request carrying both the session Cookie and any device-key
// authentication header (DPoP / Signature-Input / Signature / Authorization:
// DPoP), or both the RFC 9421 headers and a DPoP header, is refused up front
// with 400 SV_REQ102 (mixed authentication). Per-request device-key
// authentication fabricates no session (no console_sessions row, no
// Set-Cookie) and skips the Cookie-only CSRF checks; its SessionInfo has an
// empty ID, AuthMethod device_key_rfc9421 / device_key_dpop and KeyID set to
// the authenticating device key's key_id. The authenticated session is attached
// to the request context so consoleauth.Service.RequireReauth and the audit
// helpers can consume it.
func (h *handler) withAuth(fn func(http.ResponseWriter, *http.Request, *consoleauth.SessionInfo)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// AI principal tokens and OAuth client tokens (Bearer) may never access
		// the Console API: 403 CO_AUT201 before any session or mixed check.
		if bf := h.svc.RejectBearerCredential(r.Context(), r); bf != nil {
			writeFault(w, bf)
			return
		}
		hasCookie := hasSessionCookie(r)
		dpopHeader := strings.TrimSpace(r.Header.Get(consoleauth.DPoPHeaderName)) != ""
		hasSigHeaders := strings.TrimSpace(r.Header.Get(headerSignatureInput)) != "" ||
			strings.TrimSpace(r.Header.Get(headerSignature)) != ""
		dpopToken, hasDPoPAuth := parseDPoPAuthorization(r.Header.Get("Authorization"))
		hasDeviceHeader := dpopHeader || hasSigHeaders || hasDPoPAuth

		// Mixed authentication is ambiguous: refuse it before verifying anything.
		if hasCookie && hasDeviceHeader {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "mixed authentication: session cookie and device key headers must not be combined"))
			return
		}
		if hasSigHeaders && dpopHeader {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "mixed authentication: RFC 9421 signature and DPoP headers must not be combined"))
			return
		}

		var sess *consoleauth.SessionInfo
		var f *consoleauth.Fault
		switch {
		case hasSigHeaders:
			body, bf := readSignedBody(w, r)
			if bf != nil {
				writeFault(w, bf)
				return
			}
			sess, f = h.svc.AuthenticateDeviceKeyRFC9421(r.Context(), r, body)
		case dpopHeader || hasDPoPAuth:
			if hasDPoPAuth && dpopToken == "" {
				f = consoleauth.FaultFromCode("CO_AUT206", "DPoP access token is missing")
				break
			}
			var nonce string
			sess, nonce, f = h.svc.AuthenticateDeviceKeyDPoP(r.Context(), r.Header.Get(consoleauth.DPoPHeaderName), dpopToken, r)
			if nonce != "" {
				w.Header().Set(consoleauth.DPoPNonceHeaderName, nonce)
			}
		default:
			sess, f = h.svc.Authenticate(r.Context(), r)
			if f == nil && consoleauth.IsUnsafeMethod(r.Method) {
				if cf := h.svc.ValidateUnsafeRequest(sess, r); cf != nil {
					f = cf
				}
			}
		}
		if f != nil {
			writeFault(w, f)
			return
		}
		ctx := consoleauth.WithSession(r.Context(), sess)
		fn(w, r.WithContext(ctx), sess)
	}
}

func (h *handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	body, f := readBody(w, r)
	if f != nil {
		writeFault(w, f)
		return
	}
	ctx := r.Context()

	// Device keys prove possession with headers instead of a JSON envelope.
	if r.Header.Get(consoleauth.DPoPHeaderName) != "" {
		res, nonce, df := h.svc.LoginDeviceKeyDPoP(ctx, r.Header.Get(consoleauth.DPoPHeaderName), r)
		if nonce != "" {
			w.Header().Set(consoleauth.DPoPNonceHeaderName, nonce)
		}
		writeLogin(w, res, df)
		return
	}
	if r.Header.Get("Signature-Input") != "" || r.Header.Get("Signature") != "" {
		res, sf := h.svc.LoginDeviceKeyRFC9421(ctx, r, body)
		writeLogin(w, res, sf)
		return
	}

	if len(body) == 0 {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is required"))
		return
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ103", "Content-Type must be application/json"))
		return
	}
	var req loginRequest
	if err := decodeJSON(body, &req); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	switch req.Method {
	case "webauthn":
		if len(req.Credential) > 0 {
			res, wf := h.svc.FinishWebAuthnLogin(ctx, req.ChallengeID, req.Credential, r)
			writeLogin(w, res, wf)
			return
		}
		begin, bf := h.svc.BeginWebAuthnLogin(ctx, req.Principal, r)
		if bf != nil {
			writeFault(w, bf)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		httpapi.WriteJSON(w, http.StatusOK, begin)
	case "totp":
		res, tf := h.svc.LoginTOTP(ctx, req.Principal, req.Code, r)
		writeLogin(w, res, tf)
	case "device_key_dpop":
		res, nonce, df := h.svc.LoginDeviceKeyDPoP(ctx, r.Header.Get(consoleauth.DPoPHeaderName), r)
		if nonce != "" {
			w.Header().Set(consoleauth.DPoPNonceHeaderName, nonce)
		}
		writeLogin(w, res, df)
	case "device_key_rfc9421":
		res, sf := h.svc.LoginDeviceKeyRFC9421(ctx, r, body)
		writeLogin(w, res, sf)
	default:
		// There is no password authentication: "password" (or any unsupported
		// method) is refused as an invalid parameter.
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "unsupported login method"))
	}
}

func (h *handler) handleLogout(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	if f := h.svc.Logout(r.Context(), sess); f != nil {
		writeFault(w, f)
		return
	}
	// Only a Cookie session has a cookie to clear. A per-request device-key
	// authentication has no session (ID is empty) and must emit no Set-Cookie.
	if sess.ID != "" {
		consoleauth.ClearSessionCookie(w)
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (h *handler) handleReauth(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, f := readBody(w, r)
	if f != nil {
		writeFault(w, f)
		return
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ103", "Content-Type must be application/json"))
		return
	}
	var req consoleauth.ReauthRequest
	if err := decodeJSON(body, &req); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	res, rf := h.svc.IssueReauth(r.Context(), sess, req, r)
	if rf != nil {
		writeFault(w, rf)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleMe(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	res, f := h.svc.Me(r.Context(), sess)
	if f != nil {
		writeFault(w, f)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleCredentials(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	res, f := h.svc.ListCredentials(r.Context(), sess)
	if f != nil {
		writeFault(w, f)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleCredentialDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	// Single-use reauth scope admin.credential.manage bound to the credential
	// id: a missing, mismatched, expired or reused token is 403 CO_AUT202.
	if !h.requireReauth(w, r, sess, consoleauth.ScopeAdminCredentialManage, id) {
		return
	}
	if f := h.svc.DeleteCredential(r.Context(), sess, id); f != nil {
		writeFault(w, f)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"credential_id": id, "status": "deleted"})
}

func (h *handler) handleCredentialDisable(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	// Single-use reauth scope admin.credential.manage bound to the credential
	// id (same rule as DELETE /auth/credentials/{id}).
	if !h.requireReauth(w, r, sess, consoleauth.ScopeAdminCredentialManage, id) {
		return
	}
	if f := h.svc.DisableCredential(r.Context(), sess, id); f != nil {
		writeFault(w, f)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"credential_id": id, "status": "disabled"})
}

// handleDeviceKeyRegister is POST /console/v0/auth/device-keys: registers a
// P-256 device key (ES256 for DPoP, ecdsa-p256-sha256 for RFC 9421) for the
// session principal and answers 201 CredentialView (key_id, jkt). The client
// must present a single-use keys.manage reauth token bound to target_id
// "new"; the body is {label?, alg, public_key} with public_key the base64
// standard (padded) SPKI DER of a P-256 key. Invalid JSON is 400 SV_REQ101,
// an invalid base64 public_key, invalid alg, non-P-256 key or duplicate key is
// 400 SV_REQ102, and bodies over 64 KiB are 413 SV_REQ501.
func (h *handler) handleDeviceKeyRegister(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Label     string `json:"label,omitempty"`
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
	}
	if err := decodeStrictJSON(body, &req); err != nil {
		h.recordAudit(r.Context(), sess.PrincipalID, audit.ActionConsoleDeviceKeyDenied, "device_key", "",
			audit.OutcomeDenied, map[string]any{"reason": "invalid_request"}, h.svc.BucketIP(r))
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	// Single-use reauth scope keys.manage with target_id "new".
	if !h.requireReauth(w, r, sess, consoleauth.ScopeKeysManage, reauthNewCredentialTarget) {
		return
	}
	spki, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil {
		h.recordAudit(r.Context(), sess.PrincipalID, audit.ActionConsoleDeviceKeyDenied, "device_key", "",
			audit.OutcomeDenied, map[string]any{"reason": "invalid_base64"}, h.svc.BucketIP(r))
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "public_key must be base64 standard encoded SPKI DER"))
		return
	}
	ctx := consoleauth.WithAuditMeta(r.Context(), httpapi.RequestID(r.Context()), h.svc.BucketIP(r))
	view, f := h.svc.RegisterDeviceKey(ctx, sess, req.Label, req.Alg, spki)
	if f != nil {
		writeFault(w, f)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

func (h *handler) handleWebAuthnRegBegin(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	var req struct {
		Name string `json:"name,omitempty"`
	}
	if body, f := readBody(w, r); f != nil {
		writeFault(w, f)
		return
	} else if len(body) > 0 {
		if err := decodeJSON(body, &req); err != nil {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
			return
		}
	}
	// Single-use reauth scope keys.manage with target_id "new".
	if !h.requireReauth(w, r, sess, consoleauth.ScopeKeysManage, reauthNewCredentialTarget) {
		return
	}
	res, f := h.svc.BeginWebAuthnRegistration(r.Context(), sess, req.Name, r)
	if f != nil {
		writeFault(w, f)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleWebAuthnRegFinish(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, f := readBody(w, r)
	if f != nil {
		writeFault(w, f)
		return
	}
	var req struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
		Name        string          `json:"name,omitempty"`
	}
	if err := decodeJSON(body, &req); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	// Single-use reauth scope keys.manage with target_id "new": finish spends
	// its own token, separate from the one begin spent.
	if !h.requireReauth(w, r, sess, consoleauth.ScopeKeysManage, reauthNewCredentialTarget) {
		return
	}
	view, vf := h.svc.FinishWebAuthnRegistration(r.Context(), sess, req.ChallengeID, req.Credential, req.Name, r)
	if vf != nil {
		writeFault(w, vf)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleTOTPEnrollBegin(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	// Single-use reauth scope keys.manage with target_id "new".
	if !h.requireReauth(w, r, sess, consoleauth.ScopeKeysManage, reauthNewCredentialTarget) {
		return
	}
	res, f := h.svc.BeginTOTPEnrollment(r.Context(), sess, r)
	if f != nil {
		writeFault(w, f)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleTOTPEnrollFinish(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, f := readBody(w, r)
	if f != nil {
		writeFault(w, f)
		return
	}
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
	}
	if err := decodeJSON(body, &req); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	// Single-use reauth scope keys.manage with target_id "new": finish spends
	// its own token, separate from the one begin spent.
	if !h.requireReauth(w, r, sess, consoleauth.ScopeKeysManage, reauthNewCredentialTarget) {
		return
	}
	view, vf := h.svc.FinishTOTPEnrollment(r.Context(), sess, req.ChallengeID, req.Code)
	if vf != nil {
		writeFault(w, vf)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

type loginRequest struct {
	Method      string          `json:"method"`
	Principal   string          `json:"principal,omitempty"`
	Code        string          `json:"code,omitempty"`
	ChallengeID string          `json:"challenge_id,omitempty"`
	Credential  json.RawMessage `json:"credential,omitempty"`
}

func writeLogin(w http.ResponseWriter, res *consoleauth.LoginResult, f *consoleauth.Fault) {
	if f != nil {
		writeFault(w, f)
		return
	}
	consoleauth.SetSessionCookie(w, res.SessionToken, res.Session.MaxExpiresAt-res.Session.CreatedAt)
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func writeFault(w http.ResponseWriter, f *consoleauth.Fault) {
	if f == nil {
		httpapi.WriteCode(w, "SV_SYS902")
		return
	}
	if f.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(f.RetryAfter))
	}
	if f.Err != nil {
		if f.Err.Code == "CO_AUT501" || f.Err.Code == "CO_AUT208" || f.Err.Code == "CO_AUT205" || f.Err.Code == "CO_AUT201" || f.Err.Code == "CO_AUT206" || f.Err.Code == "CO_AUT207" {
			w.Header().Set("Cache-Control", "no-store")
		}
		httpapi.WriteError(w, f.Err)
		return
	}
	httpapi.WriteCode(w, "SV_SYS902")
}

// readBody reads at most maxRequestBodyBytes; a larger body is 413 SV_REQ501.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, *consoleauth.Fault) {
	if r.Body == nil {
		return nil, nil
	}
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var mbe *http.MaxBytesError
		if stderrors.As(err, &mbe) {
			return nil, consoleauth.FaultFromCode("SV_REQ501", "request body is too large")
		}
		return nil, consoleauth.FaultFromCode("SV_REQ101", "request body could not be read")
	}
	return body, nil
}

func decodeJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject trailing non-whitespace data.
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return stderrors.New("trailing data after JSON value")
	}
	return nil
}

// decodeStrictJSON decodes exactly one JSON value and rejects unknown fields
// (DeviceKeyRegisterRequest declares additionalProperties: false).
func decodeStrictJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return stderrors.New("trailing data after JSON value")
	}
	return nil
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	return mt == "application/json"
}
