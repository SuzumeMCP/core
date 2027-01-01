package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SuzumeMCP/server/internal/config"
)

func loadConfigWithExperimental(t *testing.T, master bool, toggles string) *config.Config {
	t.Helper()
	flags := map[string]string{"experimental.enabled": "false"}
	if master {
		flags["experimental.enabled"] = "true"
	}
	if toggles != "" {
		flags["experimental.features"] = toggles
	}
	cfg, err := config.Load(config.Options{
		LookupEnv: func(string) (string, bool) { return "", false },
		Flags:     flags,
	})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	return cfg
}

func TestGateStandardProfilesAlwaysEnabled(t *testing.T) {
	cfg := loadConfigWithExperimental(t, false, "profile.board=true")
	g := NewGate(cfg.FeatureView(), nil)
	for _, p := range AllProfiles() {
		if !g.ProfileEnabled(p) {
			t.Errorf("standard profile %q disabled", p)
		}
	}
	if g.ProfileEnabled(ProfileID("nope")) {
		t.Errorf("unknown profile enabled")
	}
}

func TestGateTwoStageExperimentalProfile(t *testing.T) {
	exp := map[ProfileID]string{ProfileBoard: "profile.board"}

	// Master OFF: stored toggle true has no effect.
	off := loadConfigWithExperimental(t, false, "profile.board=true")
	gOff := NewGate(off.FeatureView(), exp)
	if gOff.ProfileEnabled(ProfileBoard) {
		t.Fatalf("master OFF must keep the experimental profile disabled")
	}
	if !gOff.ProfileEnabled(ProfileMCP) {
		t.Fatalf("standard profile must stay enabled")
	}

	// Master ON, toggle not set: still disabled.
	onNoToggle := loadConfigWithExperimental(t, true, "")
	if NewGate(onNoToggle.FeatureView(), exp).ProfileEnabled(ProfileBoard) {
		t.Fatalf("master ON without the individual toggle must keep it disabled")
	}

	// Master ON and toggle true: enabled.
	on := loadConfigWithExperimental(t, true, "profile.board=true")
	if !NewGate(on.FeatureView(), exp).ProfileEnabled(ProfileBoard) {
		t.Fatalf("master ON + toggle true must enable the profile")
	}

	// Master ON and toggle explicitly false: disabled.
	onFalse := loadConfigWithExperimental(t, true, "profile.board=false")
	if NewGate(onFalse.FeatureView(), exp).ProfileEnabled(ProfileBoard) {
		t.Fatalf("toggle false must keep it disabled")
	}

	// A nil FeatureView behaves as a closed master switch.
	if NewGate(nil, exp).ProfileEnabled(ProfileBoard) {
		t.Fatalf("nil FeatureView must disable experimental profiles")
	}
}

func TestProfileGateMiddleware(t *testing.T) {
	exp := map[ProfileID]string{ProfileBoard: "profile.board"}
	off := loadConfigWithExperimental(t, false, "profile.board=true")
	rt := NewRouter(Options{Config: off, Gate: NewGate(off.FeatureView(), exp)})
	rt.HandleFunc(http.MethodGet, "/board/v0/threads", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	rt.HandleFunc(http.MethodGet, "/api/v0/meta", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/board/v0/threads", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disabled experimental profile status = %d, want 403", rec.Code)
	}
	body := decodeError(t, rec)
	if body["code"] != "SV_AUT204" || body["layer"] != "disabled" {
		t.Fatalf("body = %v, want SV_AUT204 layer disabled", body)
	}

	// Standard profile is not affected.
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/meta", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("standard profile status = %d, want 200", rec.Code)
	}

	// Master ON + toggle true: the handler is reached.
	on := loadConfigWithExperimental(t, true, "profile.board=true")
	rt2 := NewRouter(Options{Config: on, Gate: NewGate(on.FeatureView(), exp)})
	rt2.HandleFunc(http.MethodGet, "/board/v0/threads", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	rec = httptest.NewRecorder()
	rt2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/board/v0/threads", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("enabled experimental profile status = %d, want 200", rec.Code)
	}
}

func TestProfileOfPath(t *testing.T) {
	cases := map[string]ProfileID{
		"/mcp":                       ProfileMCP,
		"/mcp/":                      ProfileMCP,
		"/mcpx":                      "",
		"/console/v0/auth/login":     ProfileConsole,
		"/console/v0":                ProfileConsole,
		"/console/v1/x":              "",
		"/api/v0/meta":               ProfileAPI,
		"/board/v0/threads":          ProfileBoard,
		"/board/v0extra":             "",
		"/.well-known/suzume-mcp":    "",
		"/profiles/api/profile.json": "",
		"/":                          "",
	}
	for path, want := range cases {
		if got := ProfileOfPath(path); got != want {
			t.Errorf("ProfileOfPath(%q) = %q, want %q", path, got, want)
		}
	}
}
