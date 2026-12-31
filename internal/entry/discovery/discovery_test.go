package discovery

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

// fixedNow is the timestamp used by docs/structured/meta.example.json.
var fixedNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

// newTestRouter builds a Router with the full httpapi middleware chain and the
// discovery routes registered. Zero Options fields are filled with defaults and
// the clock defaults to fixedNow.
func newTestRouter(t *testing.T, opts Options) *httpapi.Router {
	t.Helper()
	if opts.Config == nil {
		opts.Config = config.Default()
	}
	if opts.Clock == nil {
		opts.Clock = platform.NewFakeClock(fixedNow)
	}
	if opts.Lifecycle == nil {
		opts.Lifecycle = DefaultLifecycle()
	}
	if opts.Gate == nil {
		opts.Gate = httpapi.NewGate(opts.Config.FeatureView(), nil)
	}
	rt := httpapi.NewRouter(httpapi.Options{
		Config:    opts.Config,
		Clock:     opts.Clock,
		Lifecycle: opts.Lifecycle,
		Gate:      opts.Gate,
	})
	if err := Register(rt, opts); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return rt
}

func doGet(rt http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func doMethod(rt http.Handler, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not a JSON object: %v: %q", err, rec.Body.String())
	}
	return body
}

func assertCatalogError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d (body %q)", rec.Code, status, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != httpapi.ContentTypeJSON {
		t.Fatalf("Content-Type = %q, want %q", ct, httpapi.ContentTypeJSON)
	}
	body := decodeJSON(t, rec)
	if body["code"] != code {
		t.Fatalf("error code = %v, want %s (body %v)", body["code"], code, body)
	}
	if body["http_status"] != float64(status) {
		t.Fatalf("http_status = %v, want %d", body["http_status"], status)
	}
}

// configWith loads a configuration from flags only (no environment/file).
func configWith(t *testing.T, flags map[string]string) *config.Config {
	t.Helper()
	if flags == nil {
		flags = map[string]string{}
	}
	cfg, err := config.Load(config.Options{
		LookupEnv: func(string) (string, bool) { return "", false },
		Flags:     flags,
	})
	if err != nil {
		t.Fatalf("config.Load(%v): %v", flags, err)
	}
	return cfg
}

// docsStructured reads docs/structured/<rel> from the repository.
func docsStructured(t *testing.T, rel string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "..", "docs", "structured", filepath.FromSlash(rel))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read docs golden %s: %v", rel, err)
	}
	return data
}

// jsonEqual compares two JSON documents semantically.
func jsonEqual(t *testing.T, label string, got, want []byte) bool {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("%s: decode got: %v", label, err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("%s: decode want: %v", label, err)
	}
	gb, _ := json.Marshal(g)
	wb, _ := json.Marshal(w)
	if string(gb) != string(wb) {
		return false
	}
	return true
}
