package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

func lifecycleTestRouter(reg *LifecycleRegistry, clk platform.Clock) *Router {
	rt := NewRouter(Options{Clock: clk, Lifecycle: reg})
	ok := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
	rt.HandleFunc(http.MethodGet, "/board/v0/threads", ok)
	rt.HandleFunc(http.MethodPost, "/board/v0/threads", ok)
	rt.HandleFunc(http.MethodGet, "/api/v0/meta", ok)
	rt.HandleFunc(http.MethodGet, "/api/v0/other", ok)
	rt.HandleFunc(http.MethodGet, "/.well-known/suzume-mcp", ok)
	return rt
}

func TestLifecycleRecommendedSendsNoHeaders(t *testing.T) {
	clk := platform.NewFakeClock(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	reg := NewLifecycleRegistry(nil)
	rt := lifecycleTestRouter(reg, clk)

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/board/v0/threads", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Deprecation"); got != "" {
		t.Fatalf("Deprecation = %q, want empty", got)
	}
	if got := rec.Header().Get("Sunset"); got != "" {
		t.Fatalf("Sunset = %q, want empty", got)
	}
}

func TestLifecycleDeprecationHeadersAndSunset(t *testing.T) {
	clk := platform.NewFakeClock(time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC))
	reg := NewLifecycleRegistry(nil)
	dep := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) // in the past
	sun := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC) // in the future
	reg.Set(ProfileBoard, LifecycleState{Status: StatusDeprecated, DeprecatedAt: &dep, SunsetAt: &sun})

	rt := lifecycleTestRouter(reg, clk)

	// Every response under the deprecated Profile carries both headers.
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, httptest.NewRequest(method, "/board/v0/threads", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", method, rec.Code)
		}
		if got, want := rec.Header().Get("Deprecation"), "@"+itoa(dep.Unix()); got != want {
			t.Fatalf("%s Deprecation = %q, want %q", method, got, want)
		}
		if got, want := rec.Header().Get("Sunset"), "Sat, 01 Jan 2028 00:00:00 GMT"; got != want {
			t.Fatalf("%s Sunset = %q, want %q", method, got, want)
		}
		// Error responses under the profile carry them too (405 here: GET is
		// the only method on /board/v0/other).
		rec = httptest.NewRecorder()
		rt.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/board/v0/other", nil))
		if got := rec.Header().Get("Deprecation"); got == "" {
			t.Fatalf("405 under deprecated profile lacks Deprecation header")
		}
	}

	// Other Profiles and discovery are unaffected.
	for _, path := range []string{"/api/v0/meta", "/api/v0/other", "/.well-known/suzume-mcp"} {
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Header().Get("Deprecation") != "" || rec.Header().Get("Sunset") != "" {
			t.Fatalf("%s must not carry lifecycle headers: Deprecation=%q Sunset=%q",
				path, rec.Header().Get("Deprecation"), rec.Header().Get("Sunset"))
		}
	}

	// Advancing past sunset_at answers 410 SV_REQ303 with the same headers.
	clk.Set(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC))
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/board/v0/threads", nil))
	if rec.Code != http.StatusGone {
		t.Fatalf("status at sunset = %d, want 410", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode 410 body: %v", err)
	}
	if body["code"] != "SV_REQ303" || body["name"] != "PROFILE_SUNSET" {
		t.Fatalf("body = %v, want SV_REQ303 PROFILE_SUNSET", body)
	}
	if got := rec.Header().Get("Deprecation"); got != "@"+itoa(dep.Unix()) {
		t.Fatalf("410 Deprecation = %q", got)
	}
	if got := rec.Header().Get("Sunset"); got != "Sat, 01 Jan 2028 00:00:00 GMT" {
		t.Fatalf("410 Sunset = %q", got)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("410 response lacks baseline security headers: %v", rec.Header())
	}
	if string(rec.Body.Bytes()) == "ok" {
		t.Fatalf("handler ran despite sunset_at being reached")
	}
}

func TestLifecycleDeprecatedWithoutSunsetSendsOnlyDeprecation(t *testing.T) {
	clk := platform.NewFakeClock(time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC))
	reg := NewLifecycleRegistry(nil)
	dep := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	reg.Set(ProfileAPI, LifecycleState{Status: StatusDeprecated, DeprecatedAt: &dep})
	rt := lifecycleTestRouter(reg, clk)

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/meta", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Deprecation"); got != "@"+itoa(dep.Unix()) {
		t.Fatalf("Deprecation = %q", got)
	}
	if got := rec.Header().Get("Sunset"); got != "" {
		t.Fatalf("Sunset = %q, want empty when sunset_at is unset", got)
	}
}

func TestLifecycleDeprecatedAtInFutureSendsNothing(t *testing.T) {
	clk := platform.NewFakeClock(time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC))
	reg := NewLifecycleRegistry(nil)
	dep := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	sun := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	reg.Set(ProfileBoard, LifecycleState{Status: StatusDeprecated, DeprecatedAt: &dep, SunsetAt: &sun})
	rt := lifecycleTestRouter(reg, clk)

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/board/v0/threads", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Deprecation") != "" || rec.Header().Get("Sunset") != "" {
		t.Fatalf("headers sent before deprecated_at: %v", rec.Header())
	}
}

func TestLifecycleSetCopiesTimesAndReset(t *testing.T) {
	reg := NewLifecycleRegistry(nil)
	dep := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	reg.Set(ProfileMCP, LifecycleState{Status: StatusDeprecated, DeprecatedAt: &dep})
	dep = dep.Add(time.Hour) // mutating the caller's variable must not change the registry
	if got := reg.Get(ProfileMCP).DeprecatedAt; !got.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("registry kept a reference to the caller's time: %v", got)
	}
	got := reg.Get(ProfileMCP)
	*got.DeprecatedAt = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	if again := reg.Get(ProfileMCP); !again.DeprecatedAt.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("Get returned a mutable reference: %v", again.DeprecatedAt)
	}
	reg.Reset(ProfileMCP)
	if st := reg.Get(ProfileMCP); st.Status != StatusRecommended || st.DeprecatedAt != nil {
		t.Fatalf("Reset left state %+v", st)
	}
}

func TestLifecycleHeaderFormats(t *testing.T) {
	tm := time.Date(2027, 1, 1, 9, 0, 0, 0, time.FixedZone("JST", 9*3600))
	if got, want := DeprecationHeaderValue(tm), "@"+itoa(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Unix()); got != want {
		t.Fatalf("DeprecationHeaderValue = %q, want %q", got, want)
	}
	if got, want := SunsetHeaderValue(tm), "Fri, 01 Jan 2027 00:00:00 GMT"; got != want {
		t.Fatalf("SunsetHeaderValue = %q, want %q", got, want)
	}
}

func TestLifecycleWarnsOnSunsetWithHeaders(t *testing.T) {
	// The 410 error goes through errors.WriteHTTP and carries the JSON catalog
	// shape; no secret is present.
	clk := platform.NewFakeClock(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	reg := NewLifecycleRegistry(nil)
	dep := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	sun := clk.Now()
	reg.Set(ProfileConsole, LifecycleState{Status: StatusDeprecated, DeprecatedAt: &dep, SunsetAt: &sun})
	var logBuf bytes.Buffer
	rt := NewRouter(Options{Clock: clk, Lifecycle: reg, Logger: newTestLogger(&logBuf)})
	rt.HandleFunc(http.MethodGet, "/console/v0/auth/me", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("handler must not run after sunset")
	})
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/console/v0/auth/me", nil))
	if rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), "SV_REQ303") {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func itoa(n int64) string {
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
