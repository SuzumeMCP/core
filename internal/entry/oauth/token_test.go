package oauthentry

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/store"
)

type tokenJSON struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// authCode runs GET /authorize → approve → GET /authorize/status and returns
// the delivered authorization code (and state).
func (e *testEnv) authCode(clientID, redirect, state, verifier, resource, scope string) (string, string) {
	e.t.Helper()
	q := authorizeQuery(clientID, redirect, state, verifier, resource, scope)
	rec, requestID, _, cookie := e.authorize(q)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("authorize status = %d body=%s", rec.Code, rec.Body.String())
	}
	e.approve(requestID)
	r := e.status(requestID, cookie)
	if r.Code != http.StatusOK {
		e.t.Fatalf("status = %d body=%s", r.Code, r.Body.String())
	}
	var st struct {
		Status   string `json:"status"`
		Location string `json:"location"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &st); err != nil || st.Status != "approved" {
		e.t.Fatalf("approved status: %s err=%v", r.Body.String(), err)
	}
	u, err := url.Parse(st.Location)
	if err != nil {
		e.t.Fatalf("parse Location: %v", err)
	}
	code := u.Query().Get("code")
	if code == "" {
		e.t.Fatalf("no code in Location %q", st.Location)
	}
	return code, u.Query().Get("state")
}

func parseTokenResponse(t *testing.T, rec interface {
	Result() *http.Response
}) tokenJSON {
	t.Helper()
	var tok tokenJSON
	body, _ := readBody(rec)
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatalf("token response is not JSON: %v body=%s", err, body)
	}
	return tok
}

func readBody(rec interface{ Result() *http.Response }) ([]byte, error) {
	r := rec.Result()
	defer r.Body.Close()
	var buf strings.Builder
	b := make([]byte, 4096)
	for {
		n, err := r.Body.Read(b)
		buf.Write(b[:n])
		if err != nil {
			break
		}
	}
	return []byte(buf.String()), nil
}

func (e *testEnv) exchangeCode(code, redirect, verifier, clientID string, extra map[string]string) *httpResponse {
	e.t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	}
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	for k, v := range extra {
		form.Set(k, v)
	}
	rec := e.doForm(PathToken, form, nil)
	return &httpResponse{Code: rec.Code, Header: rec.Header(), Body: rec.Body.Bytes(), Cookies: rec.Result().Cookies()}
}

type httpResponse struct {
	Code    int
	Header  http.Header
	Body    []byte
	Cookies []*http.Cookie
}

func (r *httpResponse) token(t *testing.T) tokenJSON {
	t.Helper()
	var tok tokenJSON
	if err := json.Unmarshal(r.Body, &tok); err != nil {
		t.Fatalf("token body is not JSON: %v body=%s", err, r.Body)
	}
	return tok
}

func (r *httpResponse) rfcError(t *testing.T) oauth.RFCErrorBody {
	t.Helper()
	var e oauth.RFCErrorBody
	if err := json.Unmarshal(r.Body, &e); err != nil {
		t.Fatalf("error body is not JSON: %v body=%s", err, r.Body)
	}
	return e
}

func TestAuthorizationCodeFlow(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "flow-client", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
	})
	clientID := client["client_id"].(string)
	verifier := newVerifier()

	code, state := env.authCode(clientID, testRedirectURI, "st-flow", verifier, "", "mcp.read")
	if state != "st-flow" {
		t.Errorf("state = %q, want st-flow", state)
	}
	rec := env.exchangeCode(code, testRedirectURI, verifier, clientID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("token status = %d body=%s", rec.Code, rec.Body)
	}
	tok := rec.token(t)
	if tok.AccessToken == "" || tok.RefreshToken == "" {
		t.Fatalf("tokens missing: %+v", tok)
	}
	if tok.TokenType != "Bearer" || tok.ExpiresIn != 3600 || tok.Scope != "mcp.read" {
		t.Errorf("token response = %+v", tok)
	}
	if cc := rec.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	// Only SHA-256 hashes of the tokens are stored.
	row, err := env.st.GetTokenByHash(env.ctx, sha256HexTest(tok.AccessToken))
	if err != nil {
		t.Fatalf("GetTokenByHash: %v", err)
	}
	if row.TokenHash == tok.AccessToken || row.Audience != "mcp" || row.TokenType != "access" {
		t.Errorf("stored token row = %+v", row)
	}
	if row.CnfJKT != "" {
		t.Errorf("cnf_jkt = %q for a non-DPoP token, want empty", row.CnfJKT)
	}
	if row.ExpiresAt != env.clock.Now().Unix()+3600 {
		t.Errorf("access expires_at = %d, want now+3600", row.ExpiresAt)
	}

	// Audience separation: the token is valid for mcp and rejected for api.
	ac, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{})
	if aerr != nil {
		t.Fatalf("VerifyAccessToken(mcp): %v", aerr)
	}
	if ac.Audience != "mcp" || ac.Scope != "mcp.read" || ac.PrincipalID != testOwnerID || ac.ClientID != clientID {
		t.Errorf("AccessContext = %+v", ac)
	}
	_, aerr = env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "api", oauth.DPoPInput{})
	if aerr == nil || aerr.Code != "SV_AUT202" || aerr.HTTPStatus != http.StatusForbidden {
		t.Errorf("VerifyAccessToken(api) error = %v, want SV_AUT202 403", aerr)
	}
	if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "", oauth.DPoPInput{}); aerr == nil {
		t.Errorf("empty expected audience must fail closed")
	}
	if _, aerr := env.svc.VerifyAccessToken(env.ctx, "", "mcp", oauth.DPoPInput{}); aerr == nil || aerr.Code != "SV_OAU201" {
		t.Errorf("missing token error = %v, want SV_OAU201", aerr)
	}
	if _, aerr := env.svc.VerifyAccessToken(env.ctx, "not-a-token", "mcp", oauth.DPoPInput{}); aerr == nil || aerr.Code != "SV_OAU202" {
		t.Errorf("unknown token error = %v, want SV_OAU202", aerr)
	}

	// Authorization code is single use: replay -> 400 invalid_grant SV_OAU301.
	rec = env.exchangeCode(code, testRedirectURI, verifier, clientID, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code replay status = %d, want 400", rec.Code)
	}
	if e := rec.rfcError(t); e.Code != "SV_OAU301" || e.Error != "invalid_grant" {
		t.Errorf("code replay error = %+v, want SV_OAU301 invalid_grant", e)
	}

	// PKCE verifier mismatch -> 400 invalid_grant SV_OAU102 (code consumed).
	code2, _ := env.authCode(clientID, testRedirectURI, "s2", verifier, "", "mcp.read")
	rec = env.exchangeCode(code2, testRedirectURI, newVerifier(), clientID, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PKCE mismatch status = %d", rec.Code)
	}
	if e := rec.rfcError(t); e.Code != "SV_OAU102" || e.Error != "invalid_grant" {
		t.Errorf("PKCE mismatch error = %+v, want SV_OAU102 invalid_grant", e)
	}

	// redirect_uri mismatch at /token -> 400 invalid_grant.
	code3, _ := env.authCode(clientID, testRedirectURI, "s3", verifier, "", "mcp.read")
	rec = env.exchangeCode(code3, "https://client.example.test/other", verifier, clientID, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("redirect mismatch status = %d", rec.Code)
	}
	if e := rec.rfcError(t); e.Code != "SV_OAU101" || e.Error != "invalid_grant" {
		t.Errorf("redirect mismatch error = %+v", e)
	}

	// Wrong client binding -> 400 invalid_grant.
	other := env.mustDCR(map[string]any{
		"client_name": "other-client", "redirect_uris": []string{testRedirectURI},
	})
	code4, _ := env.authCode(clientID, testRedirectURI, "s4", verifier, "", "mcp.read")
	rec = env.exchangeCode(code4, testRedirectURI, verifier, other["client_id"].(string), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong client status = %d", rec.Code)
	}
	if e := rec.rfcError(t); e.Code != "SV_OAU101" || e.Error != "invalid_grant" {
		t.Errorf("wrong client error = %+v", e)
	}

	// Expired authorization code (60s TTL) -> 400 invalid_grant SV_OAU302.
	code5, _ := env.authCode(clientID, testRedirectURI, "s5", verifier, "", "mcp.read")
	env.clock.Advance(61 * time.Second)
	rec = env.exchangeCode(code5, testRedirectURI, verifier, clientID, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expired code status = %d", rec.Code)
	}
	if e := rec.rfcError(t); e.Code != "SV_OAU302" || e.Error != "invalid_grant" || e.HTTPStatus != 400 {
		t.Errorf("expired code error = %+v, want SV_OAU302 invalid_grant 400", e)
	}

	// Unknown code -> 400 invalid_grant SV_OAU301.
	rec = env.exchangeCode("nonexistent-code", testRedirectURI, verifier, clientID, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown code status = %d", rec.Code)
	}
	if e := rec.rfcError(t); e.Code != "SV_OAU301" || e.Error != "invalid_grant" {
		t.Errorf("unknown code error = %+v", e)
	}

	// Unsupported grant type -> 400 SV_OAU107 unsupported_grant_type.
	rec2 := &httpResponse{}
	formRec := env.doForm(PathToken, url.Values{"grant_type": {"password"}}, nil)
	rec2.Code, rec2.Body = formRec.Code, formRec.Body.Bytes()
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("unsupported grant status = %d", rec2.Code)
	}
	if e := rec2.rfcError(t); e.Code != "SV_OAU107" || e.Error != "unsupported_grant_type" {
		t.Errorf("unsupported grant error = %+v", e)
	}
}

func sha256HexTest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum[:])
}

func basicAuthHeader(id, secret string) map[string]string {
	raw := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id) + ":" + url.QueryEscape(secret)))
	return map[string]string{"Authorization": "Basic " + raw}
}

func TestClientAuthenticationMethods(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	verifier := newVerifier()

	t.Run("client_secret_basic", func(t *testing.T) {
		client := env.mustDCR(map[string]any{
			"client_name": "basic-client", "redirect_uris": []string{testRedirectURI},
			"token_endpoint_auth_method": "client_secret_basic",
		})
		id := client["client_id"].(string)
		secret := client["client_secret"].(string)
		code, _ := env.authCode(id, testRedirectURI, "b", verifier, "", "")
		// Missing credentials -> 401 SV_OAU205 invalid_client.
		rec := env.exchangeCode(code, testRedirectURI, verifier, id, nil)
		if rec.Code != http.StatusUnauthorized || rec.rfcError(t).Code != "SV_OAU205" {
			t.Fatalf("missing basic auth: %d %s", rec.Code, rec.Body)
		}
		// Wrong secret -> 401 SV_OAU205 (code still unconsumed because auth fails first).
		form := url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {testRedirectURI}, "code_verifier": {verifier},
		}
		recRec := env.doForm(PathToken, form, basicAuthHeader(id, "wrong-secret"))
		if recRec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong secret status = %d body=%s", recRec.Code, recRec.Body.String())
		}
		if e := decodeRFCError(t, recRec.Body.Bytes()); e.Code != "SV_OAU205" || e.Error != "invalid_client" {
			t.Errorf("wrong secret error = %+v", e)
		}
		// Correct secret via HTTP Basic succeeds.
		recRec = env.doForm(PathToken, form, basicAuthHeader(id, secret))
		if recRec.Code != http.StatusOK {
			t.Fatalf("basic auth success status = %d body=%s", recRec.Code, recRec.Body.String())
		}
	})

	t.Run("client_secret_post", func(t *testing.T) {
		client := env.mustDCR(map[string]any{
			"client_name": "post-client", "redirect_uris": []string{testRedirectURI},
			"token_endpoint_auth_method": "client_secret_post",
		})
		id := client["client_id"].(string)
		secret := client["client_secret"].(string)
		code, _ := env.authCode(id, testRedirectURI, "p", verifier, "", "")
		// Post credentials in the body.
		rec := env.exchangeCode(code, testRedirectURI, verifier, id, map[string]string{"client_secret": secret})
		if rec.Code != http.StatusOK {
			t.Fatalf("post auth status = %d body=%s", rec.Code, rec.Body)
		}
		// Basic auth is refused for a client_secret_post client.
		code2, _ := env.authCode(id, testRedirectURI, "p2", verifier, "", "")
		form := url.Values{
			"grant_type": {"authorization_code"}, "code": {code2},
			"redirect_uri": {testRedirectURI}, "code_verifier": {verifier},
		}
		recRec := env.doForm(PathToken, form, basicAuthHeader(id, secret))
		if recRec.Code != http.StatusUnauthorized {
			t.Errorf("basic for post client status = %d, want 401", recRec.Code)
		}
	})

	t.Run("public client must not send a secret", func(t *testing.T) {
		client := env.mustDCR(map[string]any{
			"client_name": "public-client", "redirect_uris": []string{testRedirectURI},
		})
		id := client["client_id"].(string)
		code, _ := env.authCode(id, testRedirectURI, "pub", verifier, "", "")
		rec := env.exchangeCode(code, testRedirectURI, verifier, id, map[string]string{"client_secret": "unexpected"})
		if rec.Code != http.StatusUnauthorized || rec.rfcError(t).Code != "SV_OAU205" {
			t.Errorf("public client with secret: %d %s, want 401 SV_OAU205", rec.Code, rec.Body)
		}
	})
}

func TestRefreshRotationReuseAndAbsoluteLimit(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "refresh-client", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
	})
	clientID := client["client_id"].(string)
	verifier := newVerifier()

	code, _ := env.authCode(clientID, testRedirectURI, "r1", verifier, "", "mcp.read")
	rec := env.exchangeCode(code, testRedirectURI, verifier, clientID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial token status = %d body=%s", rec.Code, rec.Body)
	}
	tok1 := rec.token(t)
	ac1, aerr := env.svc.VerifyAccessToken(env.ctx, tok1.AccessToken, "mcp", oauth.DPoPInput{})
	if aerr != nil {
		t.Fatalf("VerifyAccessToken(at1): %v", aerr)
	}
	fam1, err := env.st.GetTokenFamily(env.ctx, ac1.FamilyID)
	if err != nil {
		t.Fatalf("GetTokenFamily: %v", err)
	}
	wantAbs := env.clock.Now().Unix() + oauth.DefaultAbsoluteTokenTTLSec
	if fam1.AbsoluteExpiresAt != wantAbs {
		t.Fatalf("absolute_expires_at = %d, want %d", fam1.AbsoluteExpiresAt, wantAbs)
	}

	// Refresh rotates to a new RT and AT; absolute limit is NOT extended.
	env.clock.Advance(100 * time.Second)
	refreshForm := func(rt string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {clientID}}
	}
	r1 := env.doForm(PathToken, refreshForm(tok1.RefreshToken), nil)
	if r1.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body=%s", r1.Code, r1.Body.String())
	}
	tok2 := parseTokenResponse(t, r1)
	if tok2.AccessToken == tok1.AccessToken || tok2.RefreshToken == tok1.RefreshToken {
		t.Errorf("refresh did not rotate the tokens")
	}
	if tok2.ExpiresIn != 3600 {
		t.Errorf("expires_in = %d, want 3600", tok2.ExpiresIn)
	}
	fam2, _ := env.st.GetTokenFamily(env.ctx, ac1.FamilyID)
	if fam2.AbsoluteExpiresAt != wantAbs {
		t.Errorf("absolute_expires_at moved from %d to %d (sliding extension is forbidden)", wantAbs, fam2.AbsoluteExpiresAt)
	}
	// The old RT row is marked used_at.
	oldRT, err := env.st.GetTokenByHash(env.ctx, sha256HexTest(tok1.RefreshToken))
	if err != nil || oldRT.UsedAt == 0 {
		t.Errorf("old refresh token used_at = %d err=%v, want non-zero", oldRT.UsedAt, err)
	}

	// 0-second grace: presenting the used RT again (same second) is reuse.
	r2 := env.doForm(PathToken, refreshForm(tok1.RefreshToken), nil)
	if r2.Code != http.StatusBadRequest {
		t.Fatalf("RT reuse status = %d body=%s, want 400", r2.Code, r2.Body.String())
	}
	if e := decodeRFCError(t, r2.Body.Bytes()); e.Code != "SV_OAU101" || e.Error != "invalid_grant" {
		t.Errorf("RT reuse error = %+v, want SV_OAU101 invalid_grant", e)
	}

	// The whole family is revoked immediately: the newest AT is 401/202 and
	// the newest RT no longer refreshes.
	if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok2.AccessToken, "mcp", oauth.DPoPInput{}); aerr == nil || aerr.Code != "SV_OAU202" {
		t.Errorf("family AT after reuse error = %v, want SV_OAU202", aerr)
	}
	r3 := env.doForm(PathToken, refreshForm(tok2.RefreshToken), nil)
	if r3.Code != http.StatusBadRequest || decodeRFCError(t, r3.Body.Bytes()).Code != "SV_OAU101" {
		t.Errorf("family RT after reuse: %d %s, want 400 SV_OAU101", r3.Code, r3.Body.String())
	}
	// Audit record for the reuse.
	logs, err := env.st.ListAuditLogs(env.ctx, 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	found := false
	for _, l := range logs {
		if l.Action == oauth.AuditActionRefreshReuse && l.TargetID == ac1.FamilyID && l.Outcome == store.AuditOutcomeFailure {
			found = true
		}
	}
	if !found {
		t.Errorf("audit log has no %s entry for family %s", oauth.AuditActionRefreshReuse, ac1.FamilyID)
	}

	t.Run("absolute expiry revokes refresh without sliding extension", func(t *testing.T) {
		code, _ := env.authCode(clientID, testRedirectURI, "abs", verifier, "", "mcp.read")
		rec := env.exchangeCode(code, testRedirectURI, verifier, clientID, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("token status = %d", rec.Code)
		}
		tok := rec.token(t)
		// Access token expiry (3600s): still refreshable afterwards.
		env.clock.Advance(3601 * time.Second)
		if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{}); aerr == nil || aerr.Code != "SV_OAU202" {
			t.Errorf("expired AT error = %v, want SV_OAU202", aerr)
		}
		rr := env.doForm(PathToken, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {clientID},
		}, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("refresh after AT expiry status = %d body=%s", rr.Code, rr.Body.String())
		}
		tok2 := parseTokenResponse(t, rr)
		// Jump beyond the absolute family lifetime: refresh fails permanently.
		env.clock.Advance(time.Duration(oauth.DefaultAbsoluteTokenTTLSec) * time.Second)
		rr = env.doForm(PathToken, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {tok2.RefreshToken}, "client_id": {clientID},
		}, nil)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("refresh past absolute limit status = %d body=%s, want 400", rr.Code, rr.Body.String())
		}
		if e := decodeRFCError(t, rr.Body.Bytes()); e.Code != "SV_OAU101" || e.Error != "invalid_grant" {
			t.Errorf("absolute limit error = %+v, want SV_OAU101 invalid_grant", e)
		}
	})
}

// --- DPoP ----------------------------------------------------------------

func jktOf(k *dpopKey) string {
	canonical := `{"crv":"P-256","kty":"EC","x":"` + k.x + `","y":"` + k.y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func athOf(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestDPoPFlow(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "dpop-client", "redirect_uris": []string{testRedirectURI},
	})
	clientID := client["client_id"].(string)
	verifier := newVerifier()
	key := newDPoPKey(t)
	tokenURL := testPublicURL + "/token"
	nowIat := func() int64 { return env.clock.Now().Unix() }

	code, _ := env.authCode(clientID, testRedirectURI, "d1", verifier, "", "")
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {testRedirectURI}, "code_verifier": {verifier}, "client_id": {clientID},
	}

	// 1. Proof without a nonce -> 401 SV_OAU208 use_dpop_nonce with DPoP-Nonce.
	proofNoNonce := key.proof(t, dpopOpts{htm: "POST", htu: tokenURL, iat: nowIat()})
	rr := env.doForm(PathToken, form, map[string]string{"DPoP": proofNoNonce})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("no-nonce status = %d body=%s, want 401", rr.Code, rr.Body.String())
	}
	e := decodeRFCError(t, rr.Body.Bytes())
	if e.Code != "SV_OAU208" || e.Error != "use_dpop_nonce" || !e.Retryable {
		t.Errorf("no-nonce error = %+v, want SV_OAU208 use_dpop_nonce retryable", e)
	}
	nonce := rr.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatalf("DPoP-Nonce response header missing")
	}
	if wa := rr.Header().Get("WWW-Authenticate"); !strings.Contains(wa, `error="use_dpop_nonce"`) {
		t.Errorf("WWW-Authenticate = %q", wa)
	}

	// 2. Retry the SAME authorization code with the nonce: succeeds (the code
	//    was not consumed by the nonce challenge).
	proof := key.proof(t, dpopOpts{htm: "POST", htu: tokenURL, iat: nowIat(), nonce: nonce})
	rr = env.doForm(PathToken, form, map[string]string{"DPoP": proof})
	if rr.Code != http.StatusOK {
		t.Fatalf("DPoP token status = %d body=%s", rr.Code, rr.Body.String())
	}
	tok := parseTokenResponse(t, rr)
	if tok.TokenType != "DPoP" {
		t.Errorf("token_type = %q, want DPoP", tok.TokenType)
	}
	nextNonce := rr.Header().Get("DPoP-Nonce")
	if nextNonce == "" {
		t.Errorf("successful DPoP token response should carry a fresh DPoP-Nonce")
	}
	row, err := env.st.GetTokenByHash(env.ctx, sha256HexTest(tok.AccessToken))
	if err != nil {
		t.Fatalf("GetTokenByHash: %v", err)
	}
	if row.CnfJKT != jktOf(key) {
		t.Errorf("cnf_jkt = %q, want %q", row.CnfJKT, jktOf(key))
	}

	// 3. Resource verification requires a valid proof with ath.
	resourceURL := testPublicURL + "/mcp"
	cases := []struct {
		name     string
		opts     dpopOpts
		proofKey *dpopKey
		wantCode string
	}{
		{
			name:     "missing proof",
			wantCode: "SV_OAU206",
		},
		{
			name: "valid proof",
			opts: dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken)},
		},
		{
			name:     "ath mismatch",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf("other-access-token")},
			wantCode: "SV_OAU206",
		},
		{
			name:     "alg none",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken), alg: "none"},
			wantCode: "SV_OAU206",
		},
		{
			name:     "alg HS256",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken), alg: "HS256"},
			wantCode: "SV_OAU206",
		},
		{
			name:     "typ wrong",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken), typ: "JWT"},
			wantCode: "SV_OAU206",
		},
		{
			name:     "private key parameter d",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken), extraJWK: map[string]any{"d": "AAAA"}},
			wantCode: "SV_OAU206",
		},
		{
			name:     "iat too old",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat() - 61, nonce: nextNonce, ath: athOf(tok.AccessToken)},
			wantCode: "SV_OAU206",
		},
		{
			name:     "iat too new",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat() + 61, nonce: nextNonce, ath: athOf(tok.AccessToken)},
			wantCode: "SV_OAU206",
		},
		{
			name:     "htm mismatch",
			opts:     dpopOpts{htm: "POST", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken)},
			wantCode: "SV_OAU206",
		},
		{
			name:     "htu mismatch",
			opts:     dpopOpts{htm: "GET", htu: testPublicURL + "/api/v0", iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken)},
			wantCode: "SV_OAU206",
		},
		{
			name:     "missing nonce",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), ath: athOf(tok.AccessToken)},
			wantCode: "SV_OAU208",
		},
		{
			name:     "unknown nonce",
			opts:     dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: "bogus-nonce", ath: athOf(tok.AccessToken)},
			wantCode: "SV_OAU208",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proof := ""
			if tc.name != "missing proof" {
				proof = key.proof(t, tc.opts)
			}
			ac, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{
				Proof: proof, Method: "GET", URL: resourceURL,
			})
			if tc.wantCode == "" {
				if aerr != nil {
					t.Fatalf("VerifyAccessToken error = %v, want ok", aerr)
				}
				if ac.CnfJKT != jktOf(key) {
					t.Errorf("CnfJKT = %q, want %q", ac.CnfJKT, jktOf(key))
				}
				return
			}
			if aerr == nil || aerr.Code != tc.wantCode {
				t.Errorf("error = %v, want %s", aerr, tc.wantCode)
			}
		})
	}

	// 4. jti replay: the exact same accepted proof cannot be used twice.
	replayProof := key.proof(t, dpopOpts{htm: "GET", htu: resourceURL, iat: nowIat(), nonce: nextNonce, ath: athOf(tok.AccessToken)})
	if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{Proof: replayProof, Method: "GET", URL: resourceURL}); aerr != nil {
		t.Fatalf("first use of proof: %v", aerr)
	}
	if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{Proof: replayProof, Method: "GET", URL: resourceURL}); aerr == nil || aerr.Code != "SV_OAU206" {
		t.Errorf("replayed jti error = %v, want SV_OAU206", aerr)
	}

	// 5. Refresh of a DPoP-bound RT: proof from the same key is required.
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {clientID}}
	rr = env.doForm(PathToken, refreshForm, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("refresh without proof status = %d, want 401", rr.Code)
	}
	if e := decodeRFCError(t, rr.Body.Bytes()); e.Code != "SV_OAU206" || e.Error != "invalid_dpop_proof" {
		t.Errorf("refresh without proof error = %+v", e)
	}
	// Fresh nonce, different key -> rejected; same key -> succeeds.
	freshNonce, err := env.svc.NewDPoPNonce(env.ctx)
	if err != nil {
		t.Fatalf("NewDPoPNonce: %v", err)
	}
	otherKey := newDPoPKey(t)
	rr = env.doForm(PathToken, refreshForm, map[string]string{
		"DPoP": otherKey.proof(t, dpopOpts{htm: "POST", htu: tokenURL, iat: nowIat(), nonce: freshNonce}),
	})
	if rr.Code != http.StatusUnauthorized || decodeRFCError(t, rr.Body.Bytes()).Code != "SV_OAU206" {
		t.Errorf("refresh with different key: %d %s, want 401 SV_OAU206", rr.Code, rr.Body.String())
	}
	rr = env.doForm(PathToken, refreshForm, map[string]string{
		"DPoP": key.proof(t, dpopOpts{htm: "POST", htu: tokenURL, iat: nowIat(), nonce: freshNonce}),
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("refresh with same key status = %d body=%s", rr.Code, rr.Body.String())
	}
	tok2 := parseTokenResponse(t, rr)
	if tok2.TokenType != "DPoP" {
		t.Errorf("refreshed token_type = %q, want DPoP", tok2.TokenType)
	}

	// 6. Wrong-key proof on a fresh token exchange is rejected with 206.
	code2, _ := env.authCode(clientID, testRedirectURI, "d2", verifier, "", "")
	form2 := url.Values{
		"grant_type": {"authorization_code"}, "code": {code2},
		"redirect_uri": {testRedirectURI}, "code_verifier": {verifier}, "client_id": {clientID},
	}
	badProof := key.proof(t, dpopOpts{htm: "POST", htu: tokenURL, iat: nowIat(), nonce: nextNonce, alg: "ES256", extraJWK: map[string]any{"d": "cHJpdmF0ZQ"}})
	rr = env.doForm(PathToken, form2, map[string]string{"DPoP": badProof})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("dq parameter at /token status = %d, want 401", rr.Code)
	}
	if e := decodeRFCError(t, rr.Body.Bytes()); e.Code != "SV_OAU206" {
		t.Errorf("d parameter error = %+v, want SV_OAU206", e)
	}
}

func TestRevoke(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "revoke-client", "redirect_uris": []string{testRedirectURI},
	})
	clientID := client["client_id"].(string)
	verifier := newVerifier()

	issue := func() tokenJSON {
		code, _ := env.authCode(clientID, testRedirectURI, "rv", verifier, "", "")
		rec := env.exchangeCode(code, testRedirectURI, verifier, clientID, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("token status = %d body=%s", rec.Code, rec.Body)
		}
		return rec.token(t)
	}

	t.Run("revoking a refresh token revokes the family", func(t *testing.T) {
		tok := issue()
		rr := env.doForm(PathRevoke, url.Values{"token": {tok.RefreshToken}, "token_type_hint": {"refresh_token"}, "client_id": {clientID}}, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("revoke status = %d body=%s", rr.Code, rr.Body.String())
		}
		if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{}); aerr == nil || aerr.Code != "SV_OAU202" {
			t.Errorf("AT after family revoke error = %v, want SV_OAU202", aerr)
		}
		rr = env.doForm(PathToken, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {clientID}}, nil)
		if rr.Code != http.StatusBadRequest || decodeRFCError(t, rr.Body.Bytes()).Code != "SV_OAU101" {
			t.Errorf("RT after revoke: %d %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("revoking an access token only revokes that token", func(t *testing.T) {
		tok := issue()
		rr := env.doForm(PathRevoke, url.Values{"token": {tok.AccessToken}, "token_type_hint": {"access_token"}, "client_id": {clientID}}, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("revoke AT status = %d", rr.Code)
		}
		if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{}); aerr == nil || aerr.Code != "SV_OAU202" {
			t.Errorf("revoked AT error = %v, want SV_OAU202", aerr)
		}
		rr = env.doForm(PathToken, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {clientID}}, nil)
		if rr.Code != http.StatusOK {
			t.Errorf("RT should still refresh after AT revoke: %d %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("unknown token is a 200 no-op", func(t *testing.T) {
		rr := env.doForm(PathRevoke, url.Values{"token": {"no-such-token"}, "client_id": {clientID}}, nil)
		if rr.Code != http.StatusOK {
			t.Errorf("unknown token revoke status = %d, want 200", rr.Code)
		}
	})
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestStaticBearerVerification(t *testing.T) {
	raw := randomToken()
	staticAPI := randomToken()
	oauthAccess := randomToken()
	now := int64(1767225600)

	t.Run("disabled by mcp.static_bearer_enabled=false -> SV_AUT204", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.MCP.StaticBearerEnabled = false }, nil)
		_, aerr := env.svc.VerifyStaticBearer(env.ctx, raw)
		if aerr == nil || aerr.Code != "SV_AUT204" || aerr.HTTPStatus != http.StatusForbidden || aerr.Layer != "disabled" {
			t.Fatalf("error = %v, want SV_AUT204 403 layer disabled", aerr)
		}
	})

	t.Run("enabled verifies aud=mcp static bearer only", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.MCP.StaticBearerEnabled = true }, nil)
		if err := env.st.CreateTokenFamilyWithTokens(env.ctx, store.TokenFamily{
			FamilyID: "tf_static", PrincipalID: testOwnerID, Audience: "mcp", CreatedAt: now, AbsoluteExpiresAt: now + 86400,
		}, []store.Token{
			{ID: "tok_static", TokenHash: sha256HexTest(raw), TokenType: store.TokenTypeStaticBearer,
				PrincipalID: testOwnerID, Audience: "mcp", Scope: "mcp.read", IssuedAt: now, ExpiresAt: now + 3600},
			{ID: "tok_static_api", TokenHash: sha256HexTest(staticAPI), TokenType: store.TokenTypeStaticBearer,
				PrincipalID: testOwnerID, Audience: "api", IssuedAt: now, ExpiresAt: now + 3600},
			{ID: "tok_access", TokenHash: sha256HexTest(oauthAccess), TokenType: store.TokenTypeAccess,
				FamilyID: "tf_static", PrincipalID: testOwnerID, Audience: "mcp", IssuedAt: now, ExpiresAt: now + 3600},
		}); err != nil {
			t.Fatalf("seed tokens: %v", err)
		}
		ac, aerr := env.svc.VerifyStaticBearer(env.ctx, raw)
		if aerr != nil {
			t.Fatalf("VerifyStaticBearer: %v", aerr)
		}
		if !ac.Static || ac.Audience != "mcp" || ac.PrincipalID != testOwnerID {
			t.Errorf("AccessContext = %+v", ac)
		}
		if _, aerr := env.svc.VerifyStaticBearer(env.ctx, "wrong"); aerr == nil || aerr.Code != "SV_OAU202" {
			t.Errorf("unknown static bearer error = %v, want SV_OAU202", aerr)
		}
		if _, aerr := env.svc.VerifyStaticBearer(env.ctx, oauthAccess); aerr == nil || aerr.Code != "SV_OAU202" {
			t.Errorf("non-static token error = %v, want SV_OAU202", aerr)
		}
		if _, aerr := env.svc.VerifyStaticBearer(env.ctx, staticAPI); aerr == nil || aerr.Code != "SV_AUT202" {
			t.Errorf("api static bearer error = %v, want SV_AUT202", aerr)
		}
		if _, aerr := env.svc.VerifyStaticBearer(env.ctx, ""); aerr == nil || aerr.Code != "SV_OAU201" {
			t.Errorf("empty bearer error = %v, want SV_OAU201", aerr)
		}
	})
}

func TestEndpointRateLimiting(t *testing.T) {
	limits := DefaultRateLimits()
	limits.RegisterPerMinute = 2
	env := newTestEnvWithLimits(t, nil, nil, limits)
	body, _ := json.Marshal(map[string]any{
		"client_name": "rl-client", "redirect_uris": []string{testRedirectURI},
	})
	for i := 0; i < 2; i++ {
		rec := env.do(http.MethodPost, PathRegister, string(body), "application/json", nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register %d status = %d", i, rec.Code)
		}
	}
	rec := env.do(http.MethodPost, PathRegister, string(body), "application/json", nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited register status = %d body=%s, want 429", rec.Code, rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra == "" {
		t.Errorf("Retry-After header missing on 429")
	}
	if e := decodeRFCError(t, rec.Body.Bytes()); e.Code != "SV_SYS501" {
		t.Errorf("rate-limit code = %s, want SV_SYS501", e.Code)
	}
	// After the window passes the limiter allows again.
	env.clock.Advance(61 * time.Second)
	rec = env.do(http.MethodPost, PathRegister, string(body), "application/json", nil)
	if rec.Code != http.StatusCreated {
		t.Errorf("register after window status = %d, want 201", rec.Code)
	}
}

func TestResourceAudienceMapping(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "aud-client", "redirect_uris": []string{testRedirectURI},
		"scope": "mcp.read api.read board.read",
	})
	clientID := client["client_id"].(string)
	verifier := newVerifier()
	cases := []struct{ resource, wantAud string }{
		{"", "mcp"},
		{"mcp", "mcp"},
		{"https://mcp.example.test/mcp", "mcp"},
		{"api", "api"},
		{"https://mcp.example.test/api/v0", "api"},
		{"board", "board"},
		{"https://mcp.example.test/board/v0", "board"},
	}
	for _, tc := range cases {
		code, _ := env.authCode(clientID, testRedirectURI, "aud", verifier, tc.resource, "")
		rec := env.exchangeCode(code, testRedirectURI, verifier, clientID, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("resource %q: token status = %d body=%s", tc.resource, rec.Code, rec.Body)
		}
		tok := rec.token(t)
		ac, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, tc.wantAud, oauth.DPoPInput{})
		if aerr != nil {
			t.Fatalf("resource %q: VerifyAccessToken(%s) = %v", tc.resource, tc.wantAud, aerr)
		}
		if ac.Audience != tc.wantAud {
			t.Errorf("resource %q: audience = %q, want %q", tc.resource, ac.Audience, tc.wantAud)
		}
		other := "api"
		if tc.wantAud == "api" {
			other = "board"
		}
		if _, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, other, oauth.DPoPInput{}); aerr == nil || aerr.Code != "SV_AUT202" {
			t.Errorf("resource %q: cross-audience verify error = %v, want SV_AUT202", tc.resource, aerr)
		}
	}

	// A resource on a foreign host is rejected at /authorize without a redirect.
	q := authorizeQuery(clientID, testRedirectURI, "bad", verifier, "https://other.example.test/api/v0", "")
	badRec, _, _, _ := env.authorize(q)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("foreign resource status = %d body=%s, want 400", badRec.Code, badRec.Body.String())
	}
	if e := decodeRFCError(t, badRec.Body.Bytes()); e.Code != "SV_REQ102" || e.HTTPStatus != 400 {
		t.Errorf("foreign resource error = %+v, want SV_REQ102 400", e)
	}
	if badRec.Header().Get("Location") != "" {
		t.Errorf("foreign resource must not redirect")
	}
}

// --- DCR unused TTL: last_used_at (PR-D6, M-04) ------------------------------

func (e *testEnv) clientLastUsedAt(clientID string) int64 {
	e.t.Helper()
	row, err := e.st.GetOAuthClient(e.ctx, clientID)
	if err != nil {
		e.t.Fatalf("GetOAuthClient(%s): %v", clientID, err)
	}
	return row.LastUsedAt
}

// TestTokenSuccessUpdatesClientLastUsedAt proves the DCR unused-TTL signal
// (implementation plan §2.4, Q8): a DCR client starts with last_used_at NULL,
// failed /token exchanges leave it untouched, and a successful /token sets it
// to the success time for both the authorization_code and the refresh_token
// grant.
func TestTokenSuccessUpdatesClientLastUsedAt(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "last-used-client", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
	})
	clientID := client["client_id"].(string)
	verifier := newVerifier()

	row, err := env.st.GetOAuthClient(env.ctx, clientID)
	if err != nil {
		t.Fatalf("GetOAuthClient: %v", err)
	}
	if row.RegistrationMethod != store.OAuthMethodDCR || row.RegistrationStatus != store.OAuthStatusApproved {
		t.Fatalf("client method/status = %s/%s, want dcr/approved", row.RegistrationMethod, row.RegistrationStatus)
	}
	if row.ApprovedAt == 0 {
		t.Fatalf("approved DCR client has no approved_at")
	}
	if row.LastUsedAt != 0 {
		t.Fatalf("fresh DCR client last_used_at = %d, want 0 (NULL)", row.LastUsedAt)
	}

	// Failed /token: PKCE verifier mismatch -> 400 SV_OAU102.
	code1, _ := env.authCode(clientID, testRedirectURI, "lu-fail-pkce", verifier, "", "mcp.read")
	rec := env.exchangeCode(code1, testRedirectURI, newVerifier(), clientID, nil)
	if rec.Code != http.StatusBadRequest || rec.rfcError(t).Code != "SV_OAU102" {
		t.Fatalf("PKCE mismatch: %d %s, want 400 SV_OAU102", rec.Code, rec.Body)
	}
	if got := env.clientLastUsedAt(clientID); got != 0 {
		t.Errorf("last_used_at after PKCE failure = %d, want 0 (unchanged)", got)
	}

	// Failed /token: unknown authorization code -> 400 SV_OAU301.
	rec = env.exchangeCode("unknown-code", testRedirectURI, verifier, clientID, nil)
	if rec.Code != http.StatusBadRequest || rec.rfcError(t).Code != "SV_OAU301" {
		t.Fatalf("unknown code: %d %s, want 400 SV_OAU301", rec.Code, rec.Body)
	}
	if got := env.clientLastUsedAt(clientID); got != 0 {
		t.Errorf("last_used_at after unknown-code failure = %d, want 0 (unchanged)", got)
	}

	// Failed /token: client authentication failure (unknown client) must not
	// touch any client row either.
	badClientRec := env.doForm(PathToken, url.Values{
		"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {testRedirectURI},
		"code_verifier": {verifier}, "client_id": {"cli_does_not_exist"},
	}, nil)
	if badClientRec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown client status = %d body=%s, want 401", badClientRec.Code, badClientRec.Body.String())
	}
	if got := env.clientLastUsedAt(clientID); got != 0 {
		t.Errorf("last_used_at after failed client auth = %d, want 0 (unchanged)", got)
	}

	// Successful authorization_code grant: last_used_at = success time.
	env.clock.Advance(60 * time.Second)
	tSuccess := env.clock.Now().Unix()
	code2, _ := env.authCode(clientID, testRedirectURI, "lu-ok", verifier, "", "mcp.read")
	rec = env.exchangeCode(code2, testRedirectURI, verifier, clientID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("token status = %d body=%s", rec.Code, rec.Body)
	}
	tok := rec.token(t)
	if got := env.clientLastUsedAt(clientID); got != tSuccess {
		t.Fatalf("last_used_at after successful code grant = %d, want %d", got, tSuccess)
	}

	// Successful refresh_token grant moves last_used_at to the new time.
	env.clock.Advance(30 * time.Second)
	tRefresh := env.clock.Now().Unix()
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {clientID}}
	rr := env.doForm(PathToken, refreshForm, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body=%s", rr.Code, rr.Body.String())
	}
	if got := env.clientLastUsedAt(clientID); got != tRefresh {
		t.Fatalf("last_used_at after successful refresh = %d, want %d", got, tRefresh)
	}

	// Failed refresh (reuse of the rotated refresh token -> SV_OAU101) leaves
	// last_used_at at the last success time.
	env.clock.Advance(5 * time.Second)
	rr = env.doForm(PathToken, refreshForm, nil)
	if rr.Code != http.StatusBadRequest || decodeRFCError(t, rr.Body.Bytes()).Code != "SV_OAU101" {
		t.Fatalf("refresh reuse: %d %s, want 400 SV_OAU101", rr.Code, rr.Body.String())
	}
	if got := env.clientLastUsedAt(clientID); got != tRefresh {
		t.Fatalf("last_used_at after failed refresh = %d, want %d (unchanged)", got, tRefresh)
	}
}

// TestDCRUnusedSweepHonoursLastUsedAt drives the periodic sweep on a fake
// clock over real DCR registrations: a never-used DCR client past
// oauth_dcr_unused_ttl_sec (30 days) is removed, while a DCR client that
// completed /token once stays even after its created_at / approved_at are far
// past 30 days, because last_used_at is no longer NULL.
func TestDCRUnusedSweepHonoursLastUsedAt(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	unused := env.mustDCR(map[string]any{
		"client_name": "never-used", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
	})["client_id"].(string)
	used := env.mustDCR(map[string]any{
		"client_name": "used-once", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
	})["client_id"].(string)

	// The used client completes one authorization_code exchange at T0.
	verifier := newVerifier()
	code, _ := env.authCode(used, testRedirectURI, "sweep-used", verifier, "", "mcp.read")
	if rec := env.exchangeCode(code, testRedirectURI, verifier, used, nil); rec.Code != http.StatusOK {
		t.Fatalf("token status = %d body=%s", rec.Code, rec.Body)
	}
	tUsed := env.clock.Now().Unix()
	if got := env.clientLastUsedAt(used); got != tUsed {
		t.Fatalf("used client last_used_at = %d, want %d", got, tUsed)
	}

	// 30 days + 1 s later: the unused client is past approved_at + TTL and
	// is swept; the used client (created_at / approved_at also past TTL) stays.
	env.clock.Advance(time.Duration(store.SweepOAuthDCRUnusedTTLSec+1) * time.Second)
	now := env.clock.Now().Unix()
	deleted, derr := env.st.SweepOAuthUnusedClients(env.ctx, now)
	if derr != nil {
		t.Fatalf("SweepOAuthUnusedClients: %v", derr)
	}
	if deleted != 1 {
		t.Fatalf("swept %d clients, want 1 (the never-used DCR client)", deleted)
	}
	if _, err := env.st.GetOAuthClient(env.ctx, unused); !store.IsKind(err, store.KindNotFound) {
		t.Errorf("unused DCR client still present after sweep: err=%v", err)
	}
	if _, err := env.st.GetOAuthClient(env.ctx, used); err != nil {
		t.Errorf("used DCR client was deleted: %v", err)
	}
	if got := env.clientLastUsedAt(used); got != tUsed {
		t.Errorf("last_used_at changed by sweep: %d, want %d", got, tUsed)
	}
}
