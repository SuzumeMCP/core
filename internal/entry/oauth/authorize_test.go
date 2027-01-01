package oauthentry

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/oauth"
)

func authorizeQuery(clientID, redirect, state, verifier, resource, scope string) url.Values {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"code_challenge":        {challengeOf(verifier)},
		"code_challenge_method": {"S256"},
	}
	if state != "" {
		q.Set("state", state)
	}
	if resource != "" {
		q.Set("resource", resource)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	return q
}

func TestAuthorizeValidationErrors(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "client", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
	})
	clientID := client["client_id"].(string)
	verifier := newVerifier()

	cases := []struct {
		name     string
		q        url.Values
		wantHTTP int
		wantCode string
	}{
		{
			name: "PKCE plain rejected",
			q: func() url.Values {
				q := authorizeQuery(clientID, testRedirectURI, "s", verifier, "", "")
				q.Set("code_challenge_method", "plain")
				q.Set("code_challenge", verifier)
				return q
			}(),
			wantHTTP: 400, wantCode: "SV_OAU102",
		},
		{
			name: "PKCE missing rejected",
			q: func() url.Values {
				q := authorizeQuery(clientID, testRedirectURI, "s", verifier, "", "")
				q.Del("code_challenge")
				q.Del("code_challenge_method")
				return q
			}(),
			wantHTTP: 400, wantCode: "SV_OAU102",
		},
		{
			name: "PKCE malformed challenge rejected",
			q: func() url.Values {
				q := authorizeQuery(clientID, testRedirectURI, "s", verifier, "", "")
				q.Set("code_challenge", "too-short")
				return q
			}(),
			wantHTTP: 400, wantCode: "SV_OAU102",
		},
		{
			name:     "redirect_uri mismatch is 400 SV_OAU104 without redirect",
			q:        authorizeQuery(clientID, "https://evil.example.test/cb", "s", verifier, "", ""),
			wantHTTP: 400, wantCode: "SV_OAU104",
		},
		{
			name:     "redirect_uri missing",
			q:        authorizeQuery(clientID, "", "s", verifier, "", ""),
			wantHTTP: 400, wantCode: "SV_OAU104",
		},
		{
			name: "response_type unsupported",
			q: func() url.Values {
				q := authorizeQuery(clientID, testRedirectURI, "s", verifier, "", "")
				q.Set("response_type", "token")
				return q
			}(),
			wantHTTP: 400, wantCode: "SV_OAU105",
		},
		{
			name:     "unknown client",
			q:        authorizeQuery("cli_does_not_exist", testRedirectURI, "s", verifier, "", ""),
			wantHTTP: 401, wantCode: "SV_OAU205",
		},
		{
			name:     "scope outside registered scope",
			q:        authorizeQuery(clientID, testRedirectURI, "s", verifier, "", "mcp.write"),
			wantHTTP: 400, wantCode: "SV_OAU106",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := env.do(http.MethodGet, PathAuthorize+"?"+tc.q.Encode(), "", "", nil)
			if rec.Code != tc.wantHTTP {
				t.Fatalf("status = %d body=%s, want %d", rec.Code, rec.Body.String(), tc.wantHTTP)
			}
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("error response must not redirect, got Location %q", loc)
			}
			e := decodeRFCError(t, rec.Body.Bytes())
			if e.Code != tc.wantCode {
				t.Errorf("code = %s (error=%s), want %s", e.Code, e.Error, tc.wantCode)
			}
			if e.HTTPStatus != tc.wantHTTP {
				t.Errorf("body http_status = %d, want %d", e.HTTPStatus, tc.wantHTTP)
			}
			if e.Error == "" {
				t.Errorf("RFC error field is empty")
			}
		})
	}
}

func TestAuthorizeWaitingPageDisplaysCodeOnceAndNeverLeaksIt(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "client", "redirect_uris": []string{testRedirectURI},
	})
	verifier := newVerifier()
	q := authorizeQuery(client["client_id"].(string), testRedirectURI, `state-<script>alert(1)</script><img src=x onerror=alert(2)>`, verifier, "", "")
	rec, requestID, code, cookie := env.authorize(q)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if requestID == "" || code == "" || cookie == "" {
		t.Fatalf("requestID=%q code=%q cookie=%q, want all present", requestID, code, cookie)
	}
	if !regexp.MustCompile(`^[0-9]{8}$`).MatchString(code) {
		t.Fatalf("code %q is not 8 digits", code)
	}
	html := rec.Body.String()
	if n := strings.Count(html, code); n != 1 {
		t.Errorf("8-digit code appears %d times in the page, want exactly 1", n)
	}
	if strings.Contains(html, "alert(1)") || strings.Contains(html, "<img") || strings.Contains(html, "onerror") {
		t.Errorf("user-supplied state must not be rendered into the waiting page (XSS)")
	}
	if strings.Contains(rec.Header().Get("Location"), code) {
		t.Errorf("code leaked into Location header")
	}
	for k, vals := range rec.Header() {
		for _, v := range vals {
			if strings.Contains(v, code) {
				t.Errorf("code leaked into response header %s", k)
			}
		}
	}

	// Waiting cookie: HttpOnly; Secure; SameSite=Lax; Path=/authorize; Max-Age<=600.
	var waitCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == oauth.WaitCookieName {
			waitCookie = c
		}
	}
	if waitCookie == nil {
		t.Fatalf("waiting cookie %s missing", oauth.WaitCookieName)
	}
	if !waitCookie.HttpOnly || !waitCookie.Secure || waitCookie.SameSite != http.SameSiteLaxMode ||
		waitCookie.Path != "/authorize" || waitCookie.MaxAge <= 0 || waitCookie.MaxAge > 600 {
		t.Errorf("waiting cookie attributes wrong: %+v", waitCookie)
	}
	// Only a SHA-256 hash of the waiting cookie is stored in the database.
	reqRow, err := env.st.GetAuthorizeRequest(env.ctx, requestID)
	if err != nil {
		t.Fatalf("GetAuthorizeRequest: %v", err)
	}
	if reqRow.WaitCookieHash == cookie || len(reqRow.WaitCookieHash) != 64 {
		t.Errorf("stored wait_cookie_hash = %q, want sha256 hex", reqRow.WaitCookieHash)
	}
	// The 8-digit code is stored as HMAC-SHA-256 only, never in plaintext.
	if reqRow.CodeHMAC == code || len(reqRow.CodeHMAC) != 64 {
		t.Errorf("stored code_hmac = %q, want HMAC hex", reqRow.CodeHMAC)
	}
	// The code is not in the request URL.
	if strings.Contains(q.Encode(), code) {
		t.Errorf("code leaked into request URL")
	}
	// The code is not in the captured log output.
	if logs := env.logBuf.String(); strings.Contains(logs, code) {
		t.Errorf("code leaked into logs: %q", logs)
	}

	// Required headers.
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("CSP = %q, want frame-ancestors 'none'", csp)
	}
	if rp := rec.Header().Get("Referrer-Policy"); rp != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", rp)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}

func TestAuthorizeStatusRequiresCookieAndDeliversOnce(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "client", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
	})
	verifier := newVerifier()
	q := authorizeQuery(client["client_id"].(string), testRedirectURI, "xyz", verifier, "", "mcp.read")
	rec, requestID, _, cookie := env.authorize(q)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorize status = %d", rec.Code)
	}

	// Cookie mismatch / missing / unknown request_id are all 404 SV_OAU301.
	for _, tc := range []struct{ name, rid, cookie string }{
		{"missing cookie", requestID, ""},
		{"wrong cookie", requestID, "wrong-cookie-value"},
		{"wrong request id", "oar_doesnotexist", cookie},
		{"missing request id", "", cookie},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := env.status(tc.rid, tc.cookie)
			if r.Code != http.StatusNotFound {
				t.Fatalf("status = %d body=%s, want 404", r.Code, r.Body.String())
			}
			if e := decodeRFCError(t, r.Body.Bytes()); e.Code != "SV_OAU301" {
				t.Errorf("code = %s, want SV_OAU301", e.Code)
			}
		})
	}

	// Pending status with the right cookie.
	r := env.status(requestID, cookie)
	if r.Code != http.StatusOK {
		t.Fatalf("pending status = %d body=%s", r.Code, r.Body.String())
	}
	var st struct {
		Status       string `json:"status"`
		RemainingSec int64  `json:"remaining_sec"`
		Location     string `json:"location"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode pending: %v", err)
	}
	if st.Status != "pending" || st.RemainingSec != 600 || st.Location != "" {
		t.Errorf("pending = %+v, want pending remaining_sec=600", st)
	}

	// Approve, then the first poll delivers the Location exactly once.
	env.approve(requestID)
	r = env.status(requestID, cookie)
	if r.Code != http.StatusOK {
		t.Fatalf("approved status = %d body=%s", r.Code, r.Body.String())
	}
	if err := json.Unmarshal(r.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode approved: %v", err)
	}
	if st.Status != "approved" {
		t.Fatalf("status = %q, want approved", st.Status)
	}
	if loc := r.Header().Get("Location"); loc == "" || loc != st.Location {
		t.Errorf("Location header %q / body %q mismatch or empty", loc, st.Location)
	}
	parsed, err := url.Parse(st.Location)
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if !strings.HasPrefix(st.Location, testRedirectURI+"?") {
		t.Errorf("Location does not target redirect_uri: %q", st.Location)
	}
	qp := parsed.Query()
	if qp.Get("state") != "xyz" {
		t.Errorf("state = %q, want xyz", qp.Get("state"))
	}
	if qp.Get("iss") != testPublicURL {
		t.Errorf("iss = %q, want %q", qp.Get("iss"), testPublicURL)
	}
	if qp.Get("code") == "" {
		t.Errorf("code missing from Location")
	}
	// The waiting cookie is cleared after delivery.
	cleared := false
	for _, c := range r.Result().Cookies() {
		if c.Name == oauth.WaitCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("waiting cookie was not cleared after delivery")
	}

	// Second poll with the same cookie: the session is invalid -> 404.
	r = env.status(requestID, cookie)
	if r.Code != http.StatusNotFound {
		t.Fatalf("second status = %d body=%s, want 404", r.Code, r.Body.String())
	}
	if e := decodeRFCError(t, r.Body.Bytes()); e.Code != "SV_OAU301" {
		t.Errorf("second status code = %s, want SV_OAU301", e.Code)
	}
}

func TestAuthorizeDeniedAndExpired(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	client := env.mustDCR(map[string]any{
		"client_name": "client", "redirect_uris": []string{testRedirectURI},
	})
	verifier := newVerifier()

	t.Run("denied delivers access_denied redirect once", func(t *testing.T) {
		q := authorizeQuery(client["client_id"].(string), testRedirectURI, "st1", verifier, "", "")
		_, requestID, _, cookie := env.authorize(q)
		env.deny(requestID)
		r := env.status(requestID, cookie)
		if r.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", r.Code, r.Body.String())
		}
		var st struct {
			Status   string `json:"status"`
			Location string `json:"location"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &st)
		if st.Status != "denied" {
			t.Fatalf("status = %q, want denied", st.Status)
		}
		u, _ := url.Parse(st.Location)
		if qp := u.Query(); qp.Get("error") != "access_denied" || qp.Get("state") != "st1" || qp.Get("iss") != testPublicURL {
			t.Errorf("denied Location query = %v", qp)
		}
		if r2 := env.status(requestID, cookie); r2.Code != http.StatusNotFound {
			t.Errorf("re-delivery status = %d, want 404", r2.Code)
		}
	})

	t.Run("pending request expires after 600 seconds", func(t *testing.T) {
		q := authorizeQuery(client["client_id"].(string), testRedirectURI, "st2", verifier, "", "")
		_, requestID, _, cookie := env.authorize(q)
		env.clock.Advance(599 * time.Second)
		r := env.status(requestID, cookie)
		var st struct {
			Status       string `json:"status"`
			RemainingSec int64  `json:"remaining_sec"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &st)
		if r.Code != http.StatusOK || st.Status != "pending" || st.RemainingSec != 1 {
			t.Errorf("at 599s: status=%d body=%s", r.Code, r.Body.String())
		}
		env.clock.Advance(2 * time.Second)
		r = env.status(requestID, cookie)
		if r.Code != http.StatusOK {
			t.Fatalf("expired status = %d body=%s", r.Code, r.Body.String())
		}
		_ = json.Unmarshal(r.Body.Bytes(), &st)
		if st.Status != "expired" {
			t.Errorf("status = %q, want expired", st.Status)
		}
		// Approving an expired request is 410 SV_OAU302.
		derr := env.svc.DecideAuthorization(env.ctx, oauth.Decision{RequestID: requestID, Approve: true, DecidedBy: testOwnerID})
		if derr == nil || derr.Code != "SV_OAU302" || derr.HTTPStatus != http.StatusGone {
			t.Errorf("decide expired error = %v, want SV_OAU302 410", derr)
		}
	})

	t.Run("deciding twice is 409 SV_APR401 and unknown is 404 SV_OAU301", func(t *testing.T) {
		q := authorizeQuery(client["client_id"].(string), testRedirectURI, "st3", verifier, "", "")
		_, requestID, _, _ := env.authorize(q)
		env.approve(requestID)
		derr := env.svc.DecideAuthorization(env.ctx, oauth.Decision{RequestID: requestID, Approve: true, DecidedBy: testOwnerID})
		if derr == nil || derr.Code != "SV_APR401" || derr.HTTPStatus != http.StatusConflict {
			t.Errorf("second decide = %v, want SV_APR401 409", derr)
		}
		derr = env.svc.DecideAuthorization(env.ctx, oauth.Decision{RequestID: "oar_missing", Approve: true, DecidedBy: testOwnerID})
		if derr == nil || derr.Code != "SV_OAU301" || derr.HTTPStatus != http.StatusNotFound {
			t.Errorf("missing decide = %v, want SV_OAU301 404", derr)
		}
	})
}
