package oauthentry

import (
	"bytes"
	"html/template"
	"net/http"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
)

// waitPageTemplate is the GET /authorize waiting page. The 8-digit code is
// rendered exactly once (inside #code); every dynamic value goes through
// html/template contextual escaping.
var waitPageTemplate = template.Must(template.New("wait").Parse(`<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>SuzumeMCP 承認コード</title>
<style>
body{margin:0;background:#0f1720;color:#eef3f8;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{max-width:32rem;padding:2rem 1.5rem;text-align:center}
h1{font-size:1.25rem;font-weight:600;margin:0 0 1rem}
p{line-height:1.6;margin:.5rem 0;color:#c4d0dc}
.code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:2.6rem;letter-spacing:.32em;font-weight:700;background:#1a2634;border-radius:.75rem;padding:1rem .5rem 1rem 1rem;margin:1.25rem 0;user-select:all}
#message{color:#ffb3a7;font-weight:600;min-height:1.5em}
</style>
</head>
<body>
<main id="wait" data-request-id="{{.RequestID}}" data-remaining="{{.RemainingSec}}">
<h1>SuzumeMCP の承認</h1>
<p>この 8 桁コードを Console の承認画面で確認し、承認または拒否してください。</p>
<div class="code" id="code">{{.Code}}</div>
<p>残り時間: <span id="remaining">{{.RemainingSec}}</span> 秒</p>
<p id="message" role="status" aria-live="polite"></p>
</main>
<script>
(function () {
  var main = document.getElementById("wait");
  var requestId = main.getAttribute("data-request-id");
  var remaining = parseInt(main.getAttribute("data-remaining"), 10) || 0;
  var remainingEl = document.getElementById("remaining");
  var messageEl = document.getElementById("message");
  var done = false;
  var timer = setInterval(function () {
    remaining = Math.max(0, remaining - 1);
    remainingEl.textContent = String(remaining);
  }, 1000);
  function stop(status, message) {
    done = true;
    clearInterval(timer);
    remainingEl.textContent = "0";
    messageEl.textContent = message;
    if (status) { window.location.replace(status); }
  }
  function poll() {
    if (done) { return; }
    fetch("/authorize/status?request_id=" + encodeURIComponent(requestId), { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { if (!r.ok) { throw new Error("status"); } return r.json(); })
      .then(function (d) {
        if (d.status === "approved" || d.status === "denied") {
          if (d.location) { stop(d.location, ""); } else { stop(null, "結果を取得できませんでした。"); }
        } else if (d.status === "expired") {
          stop(null, "期限切れです。もう一度認可をやり直してください。");
        }
      })
      .catch(function () { /* keep polling until the deadline */ });
  }
  setInterval(poll, 2000);
  poll();
})();
</script>
</body>
</html>
`))

// handleAuthorize serves GET /authorize: validates the request, stores it with
// an 8-digit approval code and shows only that code while waiting. Every
// error is a direct JSON response (never a redirect).
func (h *handler) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if !h.allowRate(w, r, h.limAuth, "authorize") {
		return
	}
	q := r.URL.Query()
	res, aerr := h.svc.BeginAuthorize(r.Context(), oauth.AuthorizeInput{
		ClientID:            q.Get("client_id"),
		RedirectURI:         q.Get("redirect_uri"),
		ResponseType:        q.Get("response_type"),
		Scope:               q.Get("scope"),
		State:               q.Get("state"),
		CodeChallenge:       q.Get("code_challenge"),
		CodeChallengeMethod: q.Get("code_challenge_method"),
		Resource:            q.Get("resource"),
	})
	if aerr != nil {
		writeRFCError(w, aerr, 0)
		return
	}
	maxAge64 := res.ExpiresAt - h.clock.Now().Unix()
	if maxAge64 <= 0 {
		maxAge64 = h.cfg.OAuth.CodeTTLSec
	}
	if maxAge64 > 3600 {
		maxAge64 = 3600
	}
	maxAge := int(maxAge64)
	http.SetCookie(w, &http.Cookie{
		Name:     oauth.WaitCookieName,
		Value:    res.WaitCookie,
		Path:     oauth.WaitCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	page := struct {
		RequestID    string
		Code         string
		RemainingSec int64
	}{RequestID: res.RequestID, Code: res.Code, RemainingSec: int64(maxAge)}
	var buf bytes.Buffer
	if err := waitPageTemplate.Execute(&buf, page); err != nil {
		writeRFCError(w, errors.New("SV_SYS902"), http.StatusInternalServerError)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Pragma", "no-cache")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// clearWaitCookie expires the waiting-session cookie after its result has
// been delivered.
func clearWaitCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oauth.WaitCookieName,
		Value:    "",
		Path:     oauth.WaitCookiePath,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// handleAuthorizeStatus serves GET /authorize/status?request_id=...: the
// status is only available to the waiting session that holds the matching
// suzume_oauth_wait cookie; otherwise 404 SV_OAU301 is returned. An approved
// or denied result (Location) is delivered exactly once and the cookie is
// then invalidated.
func (h *handler) handleAuthorizeStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	waitCookie := ""
	if c, err := r.Cookie(oauth.WaitCookieName); err == nil {
		waitCookie = c.Value
	}
	res, serr := h.svc.AuthorizationStatus(r.Context(), oauth.StatusInput{
		RequestID:  q.Get("request_id"),
		WaitCookie: waitCookie,
		Issuer:     h.issuerBase(r),
	})
	if serr != nil {
		writeRFCError(w, serr, 0)
		return
	}
	switch res.Status {
	case "approved", "denied":
		w.Header().Set("Location", res.Location)
		clearWaitCookie(w)
	case "expired":
		clearWaitCookie(w)
	}
	httpapi.WriteJSON(w, http.StatusOK, res)
}
