package consoleentry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/store"
)

// testCodeHMAC mirrors oauth.Service.codeHMAC with the test CodeHMAC key used
// by newEnv (32 bytes of 0x33).
func testCodeHMAC(code string) string {
	m := hmac.New(sha256.New, []byte(strings.Repeat("\x33", 32)))
	m.Write([]byte(code))
	return hex.EncodeToString(m.Sum(nil))
}

func testSHA256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// reauth issues a fresh single-use / reusable reauth token through the HTTP
// API using a fresh TOTP step.
func (e *consoleEnv) reauth(ls *loginState, secret []byte, scope, target string) string {
	e.t.Helper()
	e.clock.Advance(30 * time.Second)
	body := fmt.Sprintf(`{"action_scope":%q,"target_id":%q,"mfa_proof":{"method":"totp","code":%q}}`,
		scope, target, totpAt(secret, e.clock.Now()))
	rec := e.do(http.MethodPost, PathReauth, body, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("reauth(%s,%s) = %d %s", scope, target, rec.Code, rec.Body.String())
	}
	tok, _ := decodeBody(e.t, rec)["reauth_token"].(string)
	if tok == "" {
		e.t.Fatalf("reauth returned no token: %s", rec.Body.String())
	}
	return tok
}

func withReauth(ls *loginState, token string) header {
	h := ls.secureHeaders()
	if token != "" {
		h[consoleauth.ReauthHeaderName] = token
	}
	return h
}

func (e *consoleEnv) seedClient(c store.OAuthClient) store.OAuthClient {
	e.t.Helper()
	now := e.clock.Now().Unix()
	if c.ClientID == "" {
		c.ClientID = "cli_01JQZ0000000000000000001"
	}
	if c.ClientName == "" {
		c.ClientName = "Office App"
	}
	if len(c.RedirectURIs) == 0 {
		c.RedirectURIs = []string{"http://127.0.0.1:8787/callback"}
	}
	if len(c.RedirectHosts) == 0 {
		c.RedirectHosts = []string{"http://127.0.0.1:8787"}
	}
	if len(c.GrantTypes) == 0 {
		c.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if len(c.ResponseTypes) == 0 {
		c.ResponseTypes = []string{"code"}
	}
	if c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = "none"
	}
	if c.RegistrationMethod == "" {
		c.RegistrationMethod = store.OAuthMethodPreRegistered
	}
	if c.RegistrationStatus == "" {
		c.RegistrationStatus = store.OAuthStatusApproved
	}
	if c.CreatedAt == 0 {
		c.CreatedAt = now
	}
	if err := e.st.CreateOAuthClient(e.ctx, c); err != nil {
		e.t.Fatalf("CreateOAuthClient(%s): %v", c.ClientID, err)
	}
	return c
}

func (e *consoleEnv) seedAuthRequest(requestID, code, clientID, redirectURI, redirectHost, resource, scope string, mutate func(*store.AuthorizeRequest)) store.AuthorizeRequest {
	e.t.Helper()
	now := e.clock.Now().Unix()
	req := store.AuthorizeRequest{
		RequestID: requestID, CodeHMAC: testCodeHMAC(code), ClientID: clientID,
		RedirectURI: redirectURI, RedirectHost: redirectHost, Resource: resource, Scope: scope,
		State: "st-1", CodeChallenge: strings.Repeat("A", 43), CodeChallengeMethod: "S256",
		Status: "issued", WaitCookieHash: "wait-" + requestID,
		CreatedAt: now, ExpiresAt: now + 600,
	}
	if mutate != nil {
		mutate(&req)
	}
	if err := e.st.CreateAuthorizeRequest(e.ctx, req); err != nil {
		e.t.Fatalf("CreateAuthorizeRequest(%s): %v", requestID, err)
	}
	return req
}

func (e *consoleEnv) auditLogs() []store.AuditLogRecord {
	e.t.Helper()
	rows, err := e.st.ListAuditLogs(e.ctx, 500)
	if err != nil {
		e.t.Fatalf("ListAuditLogs: %v", err)
	}
	return rows
}

func findAudit(rows []store.AuditLogRecord, action, targetID string) *store.AuditLogRecord {
	for i := range rows {
		if rows[i].Action == action && (targetID == "" || rows[i].TargetID == targetID) {
			return &rows[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------- lookup

func TestLookupReturnsRequiredFieldsAndNoListAPI(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	e.seedClient(store.OAuthClient{ClientID: "cli_lookup_01"})
	req := e.seedAuthRequest("oar_lookup_01", "12345678", "cli_lookup_01",
		"http://127.0.0.1:8787/callback", "http://127.0.0.1:8787", "mcp", "file_read", nil)

	// Unauthenticated -> 401 CO_AUT205.
	rec := e.do(http.MethodPost, PathOAuthCodeLookup, `{"code":"12345678"}`, nil)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
		t.Fatalf("lookup without session = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}
	// Bad CSRF -> 403 CO_AUT203.
	bad := ls.secureHeaders()
	bad[consoleauth.CSRFHeaderName] = "wrong"
	rec = e.do(http.MethodPost, PathOAuthCodeLookup, `{"code":"12345678"}`, bad, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT203" {
		t.Fatalf("lookup bad CSRF = %d %s, want 403 CO_AUT203", rec.Code, rec.Body.String())
	}

	rec = e.do(http.MethodPost, PathOAuthCodeLookup, `{"code":"12345678"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("lookup = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("lookup Cache-Control = %q, want no-store", cc)
	}
	body := decodeBody(t, rec)
	required := []string{
		"request_id", "client_id", "client_name", "redirect_uri", "redirect_host",
		"resource", "registration_method", "scope", "created_at", "expires_at",
		"remaining_sec", "phishing_warning",
	}
	for _, k := range required {
		if _, ok := body[k]; !ok {
			t.Errorf("lookup response is missing required field %q: %v", k, body)
		}
	}
	if body["request_id"] != req.RequestID || body["client_id"] != "cli_lookup_01" ||
		body["client_name"] != "Office App" || body["redirect_host"] != "http://127.0.0.1:8787" ||
		body["resource"] != "mcp" || body["registration_method"] != "pre_registered" ||
		body["scope"] != "file_read" {
		t.Fatalf("lookup body = %v", body)
	}
	if rem, _ := body["remaining_sec"].(float64); int64(rem) != 600 {
		t.Fatalf("remaining_sec = %v, want 600", body["remaining_sec"])
	}
	pw, ok := body["phishing_warning"].(map[string]any)
	if !ok {
		t.Fatalf("phishing_warning = %v", body["phishing_warning"])
	}
	if pw["level"] != "none" || pw["message_ja"] == "" {
		t.Fatalf("phishing_warning = %v, want level none with message_ja", pw)
	}
	if _, ok := pw["reasons"].([]any); !ok {
		t.Fatalf("phishing_warning.reasons is not an array: %v", pw["reasons"])
	}
	// The plaintext code must never be echoed back.
	if strings.Contains(rec.Body.String(), "12345678") {
		t.Fatalf("lookup response leaks the approval code")
	}
	// The code was transitioned to looked_up.
	got, err := e.st.GetAuthorizeRequest(e.ctx, req.RequestID)
	if err != nil || got.Status != "looked_up" || got.LookedUpAt == 0 || got.PhishingLevel != "none" {
		t.Fatalf("stored request after lookup = %+v, %v", got, err)
	}

	// There is NO listing API for approval codes: unknown paths are 404 SV_REQ301.
	for _, path := range []string{
		"/console/v0/oauth/code", "/console/v0/oauth/codes", "/console/v0/oauth/approvals",
		"/console/v0/oauth/code/lookup",
	} {
		rec := e.do(http.MethodGet, path, "", nil, ls.cookie)
		if path == PathOAuthCodeLookup {
			// registered path, wrong method -> 405 SV_REQ302
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("GET %s = %d, want 405", path, rec.Code)
			}
			continue
		}
		if rec.Code != http.StatusNotFound || errorCode(t, rec) != "SV_REQ301" {
			t.Errorf("GET %s = %d %s, want 404 SV_REQ301", path, rec.Code, rec.Body.String())
		}
	}
}

func TestLookupLockoutBackoffAndSameCodeInvalidation(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)
	e.seedClient(store.OAuthClient{ClientID: "cli_lock_01"})
	e.seedAuthRequest("oar_lock_01", "24681357", "cli_lock_01",
		"http://127.0.0.1:8787/cb", "http://127.0.0.1:8787", "mcp", "file_read", nil)

	lookup := func(code string) *httptestRecorder {
		rec := e.do(http.MethodPost, PathOAuthCodeLookup, fmt.Sprintf(`{"code":%q}`, code), ls.secureHeaders(), ls.cookie)
		return &httptestRecorder{rec.Code, rec.Header().Get("Retry-After"), rec.Body.String(), func() string { return errorCode(t, rec) }}
	}

	// Four wrong codes: 404 SV_OAU301 and no lock yet.
	for i := 1; i <= 4; i++ {
		r := lookup(fmt.Sprintf("%08d", i))
		if r.code != http.StatusNotFound || r.errCode() != "SV_OAU301" {
			t.Fatalf("failure %d = %d %s, want 404 SV_OAU301", i, r.code, r.body)
		}
	}
	// Fifth failure locks the bucket: the 6th call is 429 CO_AUT501 + Retry-After 60.
	r := lookup("00000005")
	if r.code != http.StatusNotFound {
		t.Fatalf("5th failure = %d %s, want 404", r.code, r.body)
	}
	r = lookup("24681357")
	if r.code != http.StatusTooManyRequests || r.errCode() != "CO_AUT501" {
		t.Fatalf("locked lookup = %d %s, want 429 CO_AUT501", r.code, r.body)
	}
	if ra, _ := strconv.Atoi(r.retryAfter); ra != 60 {
		t.Fatalf("Retry-After = %q, want 60", r.retryAfter)
	}
	// The valid code is also refused while locked (the check runs before lookup).
	if r.code != http.StatusTooManyRequests {
		t.Fatalf("locked valid lookup = %d", r.code)
	}

	// Time passes: the lock releases automatically (60s) without a reset.
	e.clock.Advance(61 * time.Second)
	r = lookup("00000006")
	if r.code != http.StatusNotFound {
		t.Fatalf("post-lock failure = %d %s, want 404", r.code, r.body)
	}
	// Four more failures (total 6..9) then the 10th failure doubles the lock to 120s.
	for i := 7; i <= 10; i++ {
		r = lookup(fmt.Sprintf("%08d", i))
		if r.code != http.StatusNotFound {
			t.Fatalf("failure %d = %d %s, want 404", i, r.code, r.body)
		}
	}
	r = lookup("24681357")
	if r.code != http.StatusTooManyRequests || r.errCode() != "CO_AUT501" {
		t.Fatalf("second lock = %d %s, want 429 CO_AUT501", r.code, r.body)
	}
	if ra, _ := strconv.Atoi(r.retryAfter); ra != 120 {
		t.Fatalf("second Retry-After = %q, want 120 (doubled backoff)", r.retryAfter)
	}
	e.clock.Advance(121 * time.Second)

	// A successful lookup resets the failure counter.
	r = lookup("24681357")
	if r.code != http.StatusOK {
		t.Fatalf("valid lookup after lock expiry = %d %s, want 200", r.code, r.body)
	}
	for i := 21; i <= 24; i++ {
		r = lookup(fmt.Sprintf("%08d", i))
		if r.code != http.StatusNotFound {
			t.Fatalf("post-reset failure %d = %d %s, want 404", i, r.code, r.body)
		}
	}
	// Still not locked (counter was reset by the success above).
	r = lookup("24681357")
	if r.code != http.StatusOK {
		t.Fatalf("lookup after 4 post-reset failures = %d %s, want 200 (counter reset on success)", r.code, r.body)
	}

	// Same code failing 10 times invalidates the request; later lookups are 410 SV_OAU302.
	e.seedAuthRequest("oar_expired_01", "11223344", "cli_lock_01",
		"http://127.0.0.1:8787/cb", "http://127.0.0.1:8787", "mcp", "file_read", nil)
	e.clock.Advance(601 * time.Second)
	for i := 1; i <= 10; i++ {
		r = lookup("11223344")
		if r.code != http.StatusGone || r.errCode() != "SV_OAU302" {
			t.Fatalf("expired lookup %d = %d %s, want 410 SV_OAU302", i, r.code, r.body)
		}
	}
	got, err := e.st.GetAuthorizeRequest(e.ctx, "oar_expired_01")
	if err != nil {
		t.Fatalf("GetAuthorizeRequest: %v", err)
	}
	if got.Status != "invalidated" || got.FailureCount != 10 {
		t.Fatalf("request after 10 same-code failures = status %q failure_count %d, want invalidated/10",
			got.Status, got.FailureCount)
	}
	r = lookup("11223344")
	if r.code != http.StatusGone || r.errCode() != "SV_OAU302" {
		t.Fatalf("invalidated lookup = %d %s, want 410 SV_OAU302", r.code, r.body)
	}
}

type httptestRecorder struct {
	code       int
	retryAfter string
	body       string
	errCode    func() string
}

// ---------------------------------------------------------------- decide

func TestDecideReauthAckAndErrors(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	// A DCR client with a non-loopback redirect and a write scope -> danger.
	e.seedClient(store.OAuthClient{
		ClientID: "cli_danger_01", ClientName: "Evil App",
		RedirectURIs: []string{"https://evil.example/cb"}, RedirectHosts: []string{"https://evil.example"},
		Scope: "file_write", RegistrationMethod: store.OAuthMethodDCR,
	})
	req := e.seedAuthRequest("oar_decide_01", "11112222", "cli_danger_01",
		"https://evil.example/cb", "https://evil.example", "mcp", "file_write", nil)

	// lookup reports danger.
	rec := e.do(http.MethodPost, PathOAuthCodeLookup, `{"code":"11112222"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("lookup = %d %s", rec.Code, rec.Body.String())
	}
	pw := decodeBody(t, rec)["phishing_warning"].(map[string]any)
	if pw["level"] != "danger" {
		t.Fatalf("phishing level = %v, want danger (%v)", pw["level"], pw)
	}
	reasons := pw["reasons"].([]any)
	if len(reasons) < 2 {
		t.Fatalf("reasons = %v, want multiple reasons", reasons)
	}

	decide := func(hdr header, body string) *httptestRecorder {
		rec := e.do(http.MethodPost, PathOAuthCodeDecide, body, hdr, ls.cookie)
		var ec func() string
		if rec.Code >= 400 {
			ec = func() string { return errorCode(t, rec) }
		}
		return &httptestRecorder{rec.Code, rec.Header().Get("Retry-After"), rec.Body.String(), ec}
	}

	// 1. No reauth -> 403 CO_AUT202.
	r := decide(ls.secureHeaders(), fmt.Sprintf(`{"request_id":%q,"decision":"approve","acknowledge_redirect_host":true}`, req.RequestID))
	if r.code != http.StatusForbidden || r.errCode() != "CO_AUT202" {
		t.Fatalf("decide without reauth = %d %s, want 403 CO_AUT202", r.code, r.body)
	}
	// 2. reauth for a different target_id -> 403 CO_AUT202.
	wrong := e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "oar_some_other")
	r = decide(withReauth(ls, wrong), fmt.Sprintf(`{"request_id":%q,"decision":"approve","acknowledge_redirect_host":true}`, req.RequestID))
	if r.code != http.StatusForbidden || r.errCode() != "CO_AUT202" {
		t.Fatalf("decide wrong target = %d %s, want 403 CO_AUT202", r.code, r.body)
	}

	// 3. danger without acknowledge_redirect_host -> 400 SV_REQ102 (reauth consumed).
	tok := e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, req.RequestID)
	r = decide(withReauth(ls, tok), fmt.Sprintf(`{"request_id":%q,"decision":"approve"}`, req.RequestID))
	if r.code != http.StatusBadRequest || r.errCode() != "SV_REQ102" {
		t.Fatalf("decide danger without ack = %d %s, want 400 SV_REQ102", r.code, r.body)
	}
	// 4. The single-use reauth token cannot be reused -> 403 CO_AUT202.
	r = decide(withReauth(ls, tok), fmt.Sprintf(`{"request_id":%q,"decision":"approve","acknowledge_redirect_host":true}`, req.RequestID))
	if r.code != http.StatusForbidden || r.errCode() != "CO_AUT202" {
		t.Fatalf("decide reauth reuse = %d %s, want 403 CO_AUT202", r.code, r.body)
	}

	// 5. Fresh reauth + acknowledge -> approved.
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, req.RequestID)
	r = decide(withReauth(ls, tok), fmt.Sprintf(`{"request_id":%q,"decision":"approve","acknowledge_redirect_host":true,"reason":"known app"}`, req.RequestID))
	if r.code != http.StatusOK {
		t.Fatalf("decide danger with ack = %d %s, want 200", r.code, r.body)
	}
	res := decodeRecorder(t, r.body)
	if res["decision"] != "approved" || res["acknowledged_redirect_host"] != true {
		t.Fatalf("decide result = %v", res)
	}
	got, _ := e.st.GetAuthorizeRequest(e.ctx, req.RequestID)
	if got.Status != "approved" || got.DecidedBy != testAdminID || !got.AcknowledgedRedirectHost || got.PhishingLevel != "danger" {
		t.Fatalf("stored decision = %+v", got)
	}

	// 6. Already decided -> 409 SV_APR401.
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, req.RequestID)
	r = decide(withReauth(ls, tok), fmt.Sprintf(`{"request_id":%q,"decision":"approve","acknowledge_redirect_host":true}`, req.RequestID))
	if r.code != http.StatusConflict || r.errCode() != "SV_APR401" {
		t.Fatalf("decide already decided = %d %s, want 409 SV_APR401", r.code, r.body)
	}

	// 7. Nonexistent request -> 404 SV_OAU301.
	ghost := "oar_ghost_01"
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, ghost)
	r = decide(withReauth(ls, tok), fmt.Sprintf(`{"request_id":%q,"decision":"approve","acknowledge_redirect_host":true}`, ghost))
	if r.code != http.StatusNotFound || r.errCode() != "SV_OAU301" {
		t.Fatalf("decide nonexistent = %d %s, want 404 SV_OAU301", r.code, r.body)
	}

	// 8. Expired request -> 410 SV_OAU302.
	e.seedAuthRequest("oar_decide_exp", "33334444", "cli_danger_01",
		"https://evil.example/cb", "https://evil.example", "mcp", "file_write", func(q *store.AuthorizeRequest) {
			q.ExpiresAt = e.clock.Now().Unix() - 5
		})
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "oar_decide_exp")
	r = decide(withReauth(ls, tok), `{"code":"33334444","decision":"approve","acknowledge_redirect_host":true}`)
	if r.code != http.StatusGone || r.errCode() != "SV_OAU302" {
		t.Fatalf("decide expired = %d %s, want 410 SV_OAU302", r.code, r.body)
	}

	// 9. deny by code (request_id derived from the code) -> denied + audit.
	e.seedAuthRequest("oar_decide_deny", "55556666", "cli_danger_01",
		"https://evil.example/cb", "https://evil.example", "mcp", "file_write", nil)
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "oar_decide_deny")
	r = decide(withReauth(ls, tok), `{"code":"55556666","decision":"deny","reason":"not mine"}`)
	if r.code != http.StatusOK {
		t.Fatalf("decide deny = %d %s, want 200", r.code, r.body)
	}
	if decodeRecorder(t, r.body)["decision"] != "denied" {
		t.Fatalf("deny result = %s", r.body)
	}
	got, _ = e.st.GetAuthorizeRequest(e.ctx, "oar_decide_deny")
	if got.Status != "denied" || got.DecisionReason != "not mine" {
		t.Fatalf("stored deny = %+v", got)
	}

	// Audit records exist and never contain a plaintext 8-digit code.
	logs := e.auditLogs()
	if a := findAudit(logs, "oauth.code.approved", req.RequestID); a == nil || a.Outcome != store.AuditOutcomeSuccess {
		t.Fatalf("audit oauth.code.approved missing: %+v", logs)
	}
	if a := findAudit(logs, "oauth.code.denied", "oar_decide_deny"); a == nil || a.Outcome != store.AuditOutcomeSuccess {
		t.Fatalf("audit oauth.code.denied missing")
	}
	codes := []string{"11112222", "33334444", "55556666", "24681357", "11223344"}
	for _, a := range logs {
		blob := a.Action + "|" + a.TargetID + "|" + a.ActorID + "|" + a.RequestID + "|" + a.DetailJSON
		for _, c := range codes {
			if strings.Contains(blob, c) {
				t.Fatalf("audit log row %d (%s) contains plaintext approval code %s: %s", a.ID, a.Action, c, blob)
			}
		}
	}
}

func decodeRecorder(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("body is not JSON: %s", body)
	}
	return m
}

// ---------------------------------------------------------------- DCR approval

func TestDCRPendingDetailApproveDenyAuditAndExpiry(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)
	now := e.clock.Now().Unix()

	e.seedClient(store.OAuthClient{
		ClientID: "cli_dcr_p1", ClientName: "Pending One",
		RedirectURIs: []string{"https://p1.example/cb"}, RedirectHosts: []string{"https://p1.example"},
		Scope: "file_read", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusPendingApproval, MetadataJSON: `{"client_name":"Pending One","redirect_uris":["https://p1.example/cb"]}`,
		ExpiresAt: now + 86400,
	})
	e.seedClient(store.OAuthClient{
		ClientID: "cli_dcr_p2", ClientName: "Pending Two",
		RedirectURIs: []string{"https://p2.example/cb"}, RedirectHosts: []string{"https://p2.example"},
		Scope: "command_run", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusPendingApproval, ExpiresAt: now + 86400,
	})

	// pending list
	rec := e.do(http.MethodGet, PathOAuthDCRPending, "", nil, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("pending = %d %s", rec.Code, rec.Body.String())
	}
	list := decodeArrayBody(t, rec.Body.Bytes())
	if len(list) != 2 {
		t.Fatalf("pending count = %d, want 2: %s", len(list), rec.Body.String())
	}
	item := list[0]
	for _, k := range []string{"client_id", "client_name", "redirect_uris", "redirect_hosts", "grant_types",
		"scope", "token_endpoint_auth_method", "registration_method", "created_at", "expires_at",
		"remaining_sec", "phishing_warning"} {
		if _, ok := item[k]; !ok {
			t.Errorf("pending item missing %q: %v", k, item)
		}
	}
	if item["registration_method"] != "dcr" {
		t.Fatalf("registration_method = %v, want dcr", item["registration_method"])
	}
	// phishing: dcr + non-loopback + write scope (for p2) -> danger.
	var p2 map[string]any
	for _, it := range list {
		if it["client_id"] == "cli_dcr_p2" {
			p2 = it
		}
	}
	if p2 == nil || p2["phishing_warning"].(map[string]any)["level"] != "danger" {
		t.Fatalf("p2 phishing = %v, want danger", p2)
	}

	// detail includes metadata + phishing warning
	rec = e.do(http.MethodGet, "/console/v0/oauth/dcr/cli_dcr_p1", "", nil, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("dcr detail = %d %s", rec.Code, rec.Body.String())
	}
	detail := decodeBody(t, rec)
	if detail["client_id"] != "cli_dcr_p1" || detail["metadata"] == nil || detail["phishing_warning"] == nil {
		t.Fatalf("dcr detail = %v", detail)
	}
	rec = e.do(http.MethodGet, "/console/v0/oauth/dcr/cli_missing", "", nil, ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "SV_REQ301" {
		t.Fatalf("dcr detail missing = %d %s, want 404 SV_REQ301", rec.Code, rec.Body.String())
	}

	// approve without reauth / wrong target -> 403 CO_AUT202
	rec = e.do(http.MethodPost, "/console/v0/oauth/dcr/cli_dcr_p1/approve", `{}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("dcr approve without reauth = %d %s", rec.Code, rec.Body.String())
	}
	wrong := e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "cli_dcr_p2")
	rec = e.do(http.MethodPost, "/console/v0/oauth/dcr/cli_dcr_p1/approve", `{}`, withReauth(ls, wrong), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("dcr approve wrong target = %d %s", rec.Code, rec.Body.String())
	}

	// approve with reauth target=client_id -> 200 approved
	tok := e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "cli_dcr_p1")
	rec = e.do(http.MethodPost, "/console/v0/oauth/dcr/cli_dcr_p1/approve", `{}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("dcr approve = %d %s", rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["registration_status"] != "approved" {
		t.Fatalf("approved view = %s", rec.Body.String())
	}
	// already decided -> 409 SV_APR401 with detail.state=approved
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "cli_dcr_p1")
	rec = e.do(http.MethodPost, "/console/v0/oauth/dcr/cli_dcr_p1/approve", `{}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "SV_APR401" {
		t.Fatalf("dcr approve twice = %d %s, want 409 SV_APR401", rec.Code, rec.Body.String())
	}
	if d, _ := decodeBody(t, rec)["detail"].(string); !strings.Contains(d, `"state":"approved"`) {
		t.Fatalf("dcr conflict detail = %q, want detail.state=approved", d)
	}
	// deny an already approved client -> 409 SV_APR401
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "cli_dcr_p1")
	rec = e.do(http.MethodPost, "/console/v0/oauth/dcr/cli_dcr_p1/deny", `{}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "SV_APR401" {
		t.Fatalf("dcr deny approved = %d %s, want 409 SV_APR401", rec.Code, rec.Body.String())
	}

	// pending list now has only p2
	rec = e.do(http.MethodGet, PathOAuthDCRPending, "", nil, ls.cookie)
	if got := len(decodeArrayBody(t, rec.Body.Bytes())); got != 1 {
		t.Fatalf("pending after approve = %d, want 1", got)
	}

	// deny p2 -> deleted immediately, client_id unusable
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "cli_dcr_p2")
	rec = e.do(http.MethodPost, "/console/v0/oauth/dcr/cli_dcr_p2/deny", `{"reason":"unknown app"}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("dcr deny = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := e.st.GetOAuthClient(e.ctx, "cli_dcr_p2"); err == nil || !store.IsKind(err, store.KindNotFound) {
		t.Fatalf("denied client still present: %v", err)
	}
	rec = e.do(http.MethodGet, "/console/v0/oauth/dcr/cli_dcr_p2", "", nil, ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "SV_REQ301" {
		t.Fatalf("denied client detail = %d %s, want 404 SV_REQ301", rec.Code, rec.Body.String())
	}
	// denying again -> 404 SV_REQ301 (already deleted)
	tok = e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "cli_dcr_p2")
	rec = e.do(http.MethodPost, "/console/v0/oauth/dcr/cli_dcr_p2/deny", `{}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "SV_REQ301" {
		t.Fatalf("dcr deny again = %d %s, want 404 SV_REQ301", rec.Code, rec.Body.String())
	}

	// audit records
	logs := e.auditLogs()
	if a := findAudit(logs, "oauth.dcr.approved", "cli_dcr_p1"); a == nil || a.Outcome != store.AuditOutcomeSuccess {
		t.Fatalf("audit oauth.dcr.approved missing")
	}
	if a := findAudit(logs, "oauth.dcr.denied", "cli_dcr_p2"); a == nil || a.Outcome != store.AuditOutcomeSuccess {
		t.Fatalf("audit oauth.dcr.denied missing")
	}

	// 24h expiry: a pending client past expires_at is deleted automatically.
	e.seedClient(store.OAuthClient{
		ClientID: "cli_dcr_exp", ClientName: "Expired Pending",
		RedirectURIs: []string{"http://127.0.0.1:9000/cb"}, RedirectHosts: []string{"http://127.0.0.1:9000"},
		RegistrationMethod: store.OAuthMethodDCR, RegistrationStatus: store.OAuthStatusPendingApproval,
		ExpiresAt: e.clock.Now().Unix() + 5,
	})
	e.clock.Advance(10 * time.Second)
	rec = e.do(http.MethodGet, PathOAuthDCRPending, "", nil, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("pending after expiry = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := e.st.GetOAuthClient(e.ctx, "cli_dcr_exp"); err == nil || !store.IsKind(err, store.KindNotFound) {
		t.Fatalf("expired pending client was not auto-deleted: %v", err)
	}
	// detail of the expired client is 404 SV_REQ301 too.
	rec = e.do(http.MethodGet, "/console/v0/oauth/dcr/cli_dcr_exp", "", nil, ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "SV_REQ301" {
		t.Fatalf("expired dcr detail = %d %s, want 404 SV_REQ301", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------- clients CRUD

func TestClientsCRUDAndSecretRotation(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	createBody := `{"client_name":"My Web App","redirect_uris":["https://app.example.com/cb"],"scope":"file_read","token_endpoint_auth_method":"client_secret_basic","is_trusted_console":true}`
	rec := e.do(http.MethodPost, PathOAuthClients, createBody, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create client = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("create client Cache-Control = %q, want no-store", cc)
	}
	created := decodeBody(t, rec)
	id, _ := created["client_id"].(string)
	firstSecret, _ := created["client_secret"].(string)
	if !strings.HasPrefix(id, "cli_") || len(firstSecret) < 32 || created["has_secret"] != true ||
		created["registration_method"] != "pre_registered" || created["is_trusted_console"] != true {
		t.Fatalf("created client = %v", created)
	}

	// invalid input -> 400 SV_REQ102
	rec = e.do(http.MethodPost, PathOAuthClients, `{"client_name":"No Redirects","redirect_uris":[]}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("create invalid client = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}

	// list + get never leak the secret
	rec = e.do(http.MethodGet, PathOAuthClients, "", nil, ls.cookie)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), firstSecret) {
		t.Fatalf("client list = %d (leaks secret? %v)", rec.Code, strings.Contains(rec.Body.String(), firstSecret))
	}
	rec = e.do(http.MethodGet, "/console/v0/oauth/clients/"+id, "", nil, ls.cookie)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), firstSecret) || decodeBody(t, rec)["client_secret"] != nil {
		t.Fatalf("client get = %d %s", rec.Code, rec.Body.String())
	}

	// rotation
	rec = e.do(http.MethodPut, "/console/v0/oauth/clients/"+id, `{"rotate_secret":true}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate secret = %d %s", rec.Code, rec.Body.String())
	}
	rotated := decodeBody(t, rec)
	secondSecret, _ := rotated["client_secret"].(string)
	if secondSecret == "" || secondSecret == firstSecret {
		t.Fatalf("rotated secret = %q, want a new secret", secondSecret)
	}
	// update scope/name
	rec = e.do(http.MethodPut, "/console/v0/oauth/clients/"+id, `{"scope":"file_read file_write","client_name":"Renamed App"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["scope"] != "file_read file_write" || decodeBody(t, rec)["client_secret"] != nil {
		t.Fatalf("update client = %d %s", rec.Code, rec.Body.String())
	}

	logs := e.auditLogs()
	for _, action := range []string{"oauth.client.created", "oauth.client.secret_rotated", "oauth.client.updated"} {
		if findAudit(logs, action, id) == nil {
			t.Errorf("audit %s missing", action)
		}
	}
	for _, a := range logs {
		if strings.Contains(a.DetailJSON, firstSecret) || strings.Contains(a.DetailJSON, secondSecret) {
			t.Fatalf("audit log leaks a client secret: %s", a.DetailJSON)
		}
	}

	// delete + 404
	rec = e.do(http.MethodDelete, "/console/v0/oauth/clients/"+id, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete client = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/oauth/clients/"+id, "", nil, ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
		t.Fatalf("get deleted client = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------- grants ETag

func TestGrantsOptimisticLockAndETag(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	// GET default grants: version 1, ETag "1".
	rec := e.do(http.MethodGet, "/console/v0/principals/"+testAdminID+"/grants", "", nil, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("get grants = %d %s", rec.Code, rec.Body.String())
	}
	if et := rec.Header().Get("ETag"); et != `"1"` {
		t.Fatalf("default ETag = %q, want %q", et, `"1"`)
	}
	g := decodeBody(t, rec)
	if g["version"].(float64) != 1 || g["etag"] != `"1"` {
		t.Fatalf("default grants = %v", g)
	}

	// Without reauth -> 403 CO_AUT202.
	put := func(hdr header, ifMatch, body string) *httptestRecorderLike {
		h := header{}
		for k, v := range hdr {
			h[k] = v
		}
		if ifMatch != "" {
			h["If-Match"] = ifMatch
		}
		r := e.do(http.MethodPut, "/console/v0/principals/"+testAdminID+"/grants", body, h, ls.cookie)
		return &httptestRecorderLike{Code: r.Code, Header: r.Header(), Body: r.Body.String()}
	}
	body1 := `{"rules":[{"resource":"files","pattern":"/server/**","effect":"allow"}]}`
	r := put(ls.secureHeaders(), `"1"`, body1)
	if r.Code != http.StatusForbidden {
		t.Fatalf("grants PUT without reauth = %d %s", r.Code, r.Body)
	}
	// Reusable grants.write reauth token (300s TTL).
	tok := e.reauth(ls, secret, consoleauth.ScopeGrantsWrite, "")
	hdr := withReauth(ls, tok)

	// Wrong If-Match -> 412 SV_REQ402 (never SV_FIL402).
	r = put(hdr, `"99"`, body1)
	if r.Code != http.StatusPreconditionFailed || errorCodeFrom(t, r.Body) != "SV_REQ402" {
		t.Fatalf("grants PUT wrong If-Match = %d %s, want 412 SV_REQ402", r.Code, r.Body)
	}
	if strings.Contains(r.Body, "SV_FIL402") {
		t.Fatalf("grants PUT must not use SV_FIL402: %s", r.Body)
	}
	// Missing If-Match -> 412 SV_REQ402.
	r = put(hdr, "", body1)
	if r.Code != http.StatusPreconditionFailed || errorCodeFrom(t, r.Body) != "SV_REQ402" {
		t.Fatalf("grants PUT missing If-Match = %d %s, want 412 SV_REQ402", r.Code, r.Body)
	}
	// Matching If-Match -> 200 and ETag advances to "2".
	r = put(hdr, `"1"`, body1)
	if r.Code != http.StatusOK {
		t.Fatalf("grants PUT = %d %s", r.Code, r.Body)
	}
	if et := r.Header.Get("ETag"); et != `"2"` {
		t.Fatalf("ETag after update = %q, want %q", et, `"2"`)
	}
	res := decodeRecorder(t, r.Body)
	if res["version"].(float64) != 2 || res["etag"] != `"2"` {
		t.Fatalf("grants PUT body = %v", res)
	}
	// GET now returns the new ETag.
	rec = e.do(http.MethodGet, "/console/v0/principals/"+testAdminID+"/grants", "", nil, ls.cookie)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("GET grants after update = %d ETag %q", rec.Code, rec.Header().Get("ETag"))
	}
	// Reusing the same stale If-Match "1" now fails with 412.
	r = put(hdr, `"1"`, body1)
	if r.Code != http.StatusPreconditionFailed || errorCodeFrom(t, r.Body) != "SV_REQ402" {
		t.Fatalf("stale If-Match = %d %s, want 412 SV_REQ402", r.Code, r.Body)
	}
	// The reusable scope_reusable token still works within 300s for the next write.
	body2 := `{"rules":[{"resource":"files","pattern":"/server/secret/**","effect":"deny"}]}`
	r = put(hdr, `"2"`, body2)
	if r.Code != http.StatusOK || r.Header.Get("ETag") != `"3"` {
		t.Fatalf("reusable reauth second write = %d ETag %q body %s", r.Code, r.Header.Get("ETag"), r.Body)
	}
	// Invalid rule effect -> 400 SV_REQ102.
	r = put(hdr, `"3"`, `{"rules":[{"effect":"maybe"}]}`)
	if r.Code != http.StatusBadRequest || errorCodeFrom(t, r.Body) != "SV_REQ102" {
		t.Fatalf("invalid rules = %d %s, want 400 SV_REQ102", r.Code, r.Body)
	}
	logs := e.auditLogs()
	if findAudit(logs, "principal.grants.updated", testAdminID) == nil {
		t.Fatalf("audit principal.grants.updated missing")
	}
}

type httptestRecorderLike struct {
	Code   int
	Header http.Header
	Body   string
}

func errorCodeFrom(t *testing.T, body string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("body is not JSON: %s", body)
	}
	s, _ := m["code"].(string)
	return s
}

// ---------------------------------------------------------------- AI token

func TestAITokenForbiddenOnConsoleAPI(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	now := e.clock.Now().Unix()
	aiID := "ai_01JQZ00000000000000000001"
	if err := e.st.CreatePrincipal(e.ctx, store.Principal{
		ID: aiID, Kind: "ai", Name: "assistant", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	rawToken := "ai-token-value-0123456789abcdef"
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: "tok_01JQZ00000000000000000001", TokenHash: testSHA256Hex(rawToken),
		TokenType: store.TokenTypeAccess, PrincipalID: aiID, Audience: "mcp",
		Scope: "file_read", IssuedAt: now, ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatalf("InsertToken: %v", err)
	}

	bearer := header{"Authorization": "Bearer " + rawToken}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, PathOAuthCodeLookup, `{"code":"12345678"}`},
		{http.MethodGet, PathPrincipals, ""},
		{http.MethodGet, PathOAuthDCRPending, ""},
		{http.MethodGet, PathTokens, ""},
		{http.MethodGet, PathSessions, ""},
	} {
		rec := e.do(tc.method, tc.path, tc.body, bearer)
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT201" {
			t.Errorf("%s %s with AI token = %d %s, want 403 CO_AUT201", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// An unknown Bearer value is not a token: 401 CO_AUT205 (no console session).
	rec := e.do(http.MethodGet, PathPrincipals, "", header{"Authorization": "Bearer not-a-real-token"})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
		t.Fatalf("unknown bearer = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}

	// A token issued through the Console API is also rejected as a Bearer token.
	rec = e.do(http.MethodPost, "/console/v0/principals/"+aiID+"/tokens",
		`{"audience":"mcp","scope":"file_read"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue AI token = %d %s", rec.Code, rec.Body.String())
	}
	issued, _ := decodeBody(t, rec)["token"].(string)
	if issued == "" {
		t.Fatalf("issued token missing")
	}
	rec = e.do(http.MethodGet, PathPrincipals, "", header{"Authorization": "Bearer " + issued})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT201" {
		t.Fatalf("issued AI token on Console API = %d %s, want 403 CO_AUT201", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------- principals / tokens / sessions

func TestPrincipalsTokensSessionsAdmin(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	// Create an AI principal.
	rec := e.do(http.MethodPost, PathPrincipals,
		`{"kind":"ai","name":"assistant-1","display_name":"Assistant","wake_policy":"poll"}`,
		ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create principal = %d %s", rec.Code, rec.Body.String())
	}
	p := decodeBody(t, rec)
	aiID, _ := p["id"].(string)
	if !strings.HasPrefix(aiID, "ai_") || p["name"] != "assistant-1" || p["wake_policy"] != "poll" || p["status"] != "active" {
		t.Fatalf("created principal = %v", p)
	}
	// node principals are not created here.
	rec = e.do(http.MethodPost, PathPrincipals, `{"kind":"node","name":"node-x"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("create node principal = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}
	// duplicate name -> 400 SV_REQ102
	rec = e.do(http.MethodPost, PathPrincipals, `{"kind":"ai","name":"assistant-1"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("duplicate principal = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}

	// list + get
	rec = e.do(http.MethodGet, PathPrincipals+"?kind=ai", "", nil, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("list principals = %d %s", rec.Code, rec.Body.String())
	}
	if arr := decodeArrayBody(t, rec.Body.Bytes()); len(arr) != 1 || arr[0]["id"] != aiID {
		t.Fatalf("list principals = %s", rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathPrincipals+"/"+aiID, "", nil, ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["name"] != "assistant-1" {
		t.Fatalf("get principal = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathPrincipals+"/ai_missing", "", nil, ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
		t.Fatalf("get missing principal = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// update display_name + disable/enable
	rec = e.do(http.MethodPut, PathPrincipals+"/"+aiID, `{"display_name":"Renamed"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["display_name"] != "Renamed" {
		t.Fatalf("update principal = %d %s", rec.Code, rec.Body.String())
	}
	// the last active console administrator can not be disabled or demoted/deleted -> 409 CO_RES402
	rec = e.do(http.MethodPut, PathPrincipals+"/"+testAdminID, `{"status":"disabled"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES402" {
		t.Fatalf("disable last admin = %d %s, want 409 CO_RES402", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, PathPrincipals+"/"+testAdminID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES402" {
		t.Fatalf("delete last admin = %d %s, want 409 CO_RES402", rec.Code, rec.Body.String())
	}

	// notify
	rec = e.do(http.MethodPut, PathPrincipals+"/"+aiID+"/notify", `{"channels":["mail"]}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("set notify = %d %s", rec.Code, rec.Body.String())
	}
	notify, _ := decodeBody(t, rec)["notify"].(map[string]any)
	if notify == nil || len(notify["channels"].([]any)) != 1 {
		t.Fatalf("notify = %v", notify)
	}
	// notify must be an object
	rec = e.do(http.MethodPut, PathPrincipals+"/"+aiID+"/notify", `[1,2,3]`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("set notify array = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}

	// wake: reauth scope_reusable principals.wake
	rec = e.do(http.MethodPut, PathPrincipals+"/"+aiID+"/wake", `{"wake_policy":"webhook","wake_config":{"url":"https://hook.example/w"}}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("set wake without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	wakeTok := e.reauth(ls, secret, consoleauth.ScopePrincipalsWake, "")
	rec = e.do(http.MethodPut, PathPrincipals+"/"+aiID+"/wake", `{"wake_policy":"webhook","wake_config":{"url":"http://insecure.example/w"}}`, withReauth(ls, wakeTok), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("set insecure webhook = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPut, PathPrincipals+"/"+aiID+"/wake", `{"wake_policy":"webhook","wake_config":{"url":"https://hook.example/w"}}`, withReauth(ls, wakeTok), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["wake_policy"] != "webhook" {
		t.Fatalf("set wake = %d %s", rec.Code, rec.Body.String())
	}

	// tokens: issue -> list -> revoke
	rec = e.do(http.MethodPost, PathPrincipals+"/"+aiID+"/tokens", `{"audience":"mcp","scope":"file_read"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue token = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("issue token Cache-Control = %q, want no-store", cc)
	}
	issued := decodeBody(t, rec)
	tokenRaw, _ := issued["token"].(string)
	tokenID, _ := issued["id"].(string)
	if tokenRaw == "" || !strings.HasPrefix(tokenID, "tok_") || issued["audience"] != "mcp" || issued["token_type"] != "static_bearer" || issued["active"] != true {
		t.Fatalf("issued token = %v", issued)
	}
	// console audience is refused for principal tokens
	rec = e.do(http.MethodPost, PathPrincipals+"/"+aiID+"/tokens", `{"audience":"console"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("issue console token = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}
	// list never exposes the plaintext or the hash
	rec = e.do(http.MethodGet, PathPrincipals+"/"+aiID+"/tokens", "", nil, ls.cookie)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), tokenRaw) || strings.Contains(rec.Body.String(), testSHA256Hex(tokenRaw)) {
		t.Fatalf("token list = %d %s", rec.Code, rec.Body.String())
	}
	// all tokens
	rec = e.do(http.MethodGet, PathTokens, "", nil, ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tokenID) {
		t.Fatalf("global token list = %d %s", rec.Code, rec.Body.String())
	}
	// audit has no plaintext token
	logs := e.auditLogs()
	if findAudit(logs, "principal.tokens.issued", tokenID) == nil {
		t.Fatalf("audit principal.tokens.issued missing")
	}
	for _, a := range logs {
		if strings.Contains(a.DetailJSON, tokenRaw) {
			t.Fatalf("audit leaks plaintext token: %s", a.DetailJSON)
		}
	}
	// revoke single token
	rec = e.do(http.MethodDelete, PathPrincipals+"/"+aiID+"/tokens/"+tokenID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke token = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathPrincipals+"/"+aiID+"/tokens?active=true", "", nil, ls.cookie)
	if rec.Code != http.StatusOK || len(decodeArrayBody(t, rec.Body.Bytes())) != 0 {
		t.Fatalf("active tokens after revoke = %s", rec.Body.String())
	}
	rec = e.do(http.MethodDelete, PathPrincipals+"/"+aiID+"/tokens/tok_missing", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
		t.Fatalf("revoke missing token = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// revoke-all revokes tokens and sessions of the principal
	rec = e.do(http.MethodPost, PathPrincipals+"/"+aiID+"/tokens", `{"audience":"api"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue second token = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, PathPrincipals+"/"+aiID+"/revoke-all", `{}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke-all = %d %s", rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["tokens_revoked"].(float64) < 1 {
		t.Fatalf("revoke-all response = %s", rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathPrincipals+"/"+aiID+"/tokens?active=true", "", nil, ls.cookie)
	if len(decodeArrayBody(t, rec.Body.Bytes())) != 0 {
		t.Fatalf("active tokens after revoke-all = %s", rec.Body.String())
	}

	// sessions: list includes the current session; force-terminate another one.
	now := e.clock.Now().Unix()
	otherSess := store.ConsoleSession{
		ID: "cs_01JQZ00000000000000000001", SessionHash: testSHA256Hex("other-session"),
		AdminPrincipalID: testAdminID, AuthMethod: "cookie_totp", UAHash: "ua", InitialIPHash: "ip",
		CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now + 3600, MaxExpiresAt: now + 7200,
	}
	if err := e.st.CreateConsoleSession(e.ctx, otherSess); err != nil {
		t.Fatalf("CreateConsoleSession: %v", err)
	}
	rec = e.do(http.MethodGet, PathSessions+"?principal_id="+testAdminID, "", nil, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("list sessions = %d %s", rec.Code, rec.Body.String())
	}
	sessions := decodeArrayBody(t, rec.Body.Bytes())
	if len(sessions) < 2 {
		t.Fatalf("sessions = %s, want at least 2", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), otherSess.SessionHash) {
		t.Fatalf("session list leaks session_hash")
	}
	rec = e.do(http.MethodDelete, PathSessions+"/"+otherSess.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete session = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, "/console/v0/sessions/cs_missing", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
		t.Fatalf("delete missing session = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// delete the AI principal (cascades tokens/sessions/grants)
	rec = e.do(http.MethodDelete, PathPrincipals+"/"+aiID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete principal = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathPrincipals+"/"+aiID, "", nil, ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
		t.Fatalf("get deleted principal = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}
}

func decodeArrayBody(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	var arr []map[string]any
	if err := json.Unmarshal(b, &arr); err != nil {
		t.Fatalf("body is not a JSON array: %s", string(b))
	}
	return arr
}
