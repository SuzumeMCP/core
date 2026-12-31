package errors

import (
	"encoding/json"
	stderrors "errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvalidConfigTypedError(t *testing.T) {
	err := NewInvalidConfig(`config: unknown key "mystery"`)

	if err.Code != "CO_CFG101" || err.Name != "INVALID_CONFIG" {
		t.Fatalf("code/name = %q/%q, want CO_CFG101/INVALID_CONFIG", err.Code, err.Name)
	}
	if err.Layer != "protocol" {
		t.Errorf("layer = %q, want protocol", err.Layer)
	}
	if err.HTTPStatus != 400 {
		t.Errorf("http_status = %d, want 400", err.HTTPStatus)
	}
	if err.Retryable {
		t.Errorf("retryable = true, want false")
	}
	if !strings.Contains(err.Error(), "CO_CFG101") || !strings.Contains(err.Error(), "INVALID_CONFIG") {
		t.Errorf("Error() = %q, want code and name", err.Error())
	}
	if !strings.Contains(err.Error(), `unknown key "mystery"`) {
		t.Errorf("Error() = %q, want detail", err.Error())
	}
}

func TestWithDetailAndLocationReturnCopies(t *testing.T) {
	base := NewInvalidConfig("base")
	withDetail := base.WithDetail("other")
	withLocation := base.WithLocation("body.config")

	if base.Detail != "base" || base.Location != "" {
		t.Fatalf("base mutated: detail=%q location=%q", base.Detail, base.Location)
	}
	if withDetail.Detail != "other" || withDetail.Code != base.Code {
		t.Fatalf("WithDetail copy wrong: %+v", withDetail)
	}
	if withLocation.Location != "body.config" || withLocation.Detail != "base" {
		t.Fatalf("WithLocation copy wrong: %+v", withLocation)
	}
	var nilErr *Error
	if nilErr.Error() != "<nil>" {
		t.Errorf("nil Error() = %q", nilErr.Error())
	}
	if nilErr.WithDetail("x") != nil || nilErr.WithLocation("x") != nil {
		t.Errorf("nil helpers must return nil")
	}
}

func TestAsAndIsCode(t *testing.T) {
	base := NewInvalidConfig("config: bad")
	wrapped := stderrors.Join(stderrors.New("outer"), base)

	got, ok := As(wrapped)
	if !ok || got != base {
		t.Fatalf("As = %v, %v; want the wrapped CO_CFG101", got, ok)
	}
	if !IsCode(wrapped, CodeInvalidConfig) {
		t.Errorf("IsCode(CO_CFG101) = false, want true")
	}
	if IsCode(wrapped, "SV_REQ301") {
		t.Errorf("IsCode(SV_REQ301) = true, want false")
	}
	if _, ok := As(stderrors.New("plain")); ok {
		t.Errorf("As(plain) returned ok")
	}
	if IsCode(nil, CodeInvalidConfig) {
		t.Errorf("IsCode(nil) = true, want false")
	}
}

func TestErrorJSONShape(t *testing.T) {
	err := NewInvalidConfig("detail").WithLocation("config.public_url")
	b, jerr := json.Marshal(err)
	if jerr != nil {
		t.Fatalf("marshal: %v", jerr)
	}
	var m map[string]any
	if jerr := json.Unmarshal(b, &m); jerr != nil {
		t.Fatalf("unmarshal: %v", jerr)
	}
	for _, key := range []string{"code", "name", "layer", "http_status", "retryable", "detail", "location"} {
		if _, ok := m[key]; !ok {
			t.Errorf("JSON missing %q: %s", key, b)
		}
	}
	if m["code"] != "CO_CFG101" || m["http_status"] != float64(400) || m["retryable"] != false {
		t.Errorf("unexpected JSON values: %s", b)
	}
}

// TestCOCFG101MatchesStructuredCatalog pins the hand-written PR-02 definition
// to docs/structured/errors.json so PR-04's embedded catalog cannot drift.
func TestCOCFG101MatchesStructuredCatalog(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "structured", "errors.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("structured catalog not available in this checkout: %v", err)
	}
	var doc struct {
		Entries []struct {
			Code       string `json:"code"`
			Name       string `json:"name"`
			Layer      string `json:"layer"`
			HTTP       int    `json:"http"`
			Retryable  bool   `json:"retryable"`
			Namespace  string `json:"namespace"`
			Category   string `json:"category"`
			LegacyHTTP int    `json:"http_status"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	found := false
	for _, e := range doc.Entries {
		if e.Code != CodeInvalidConfig {
			continue
		}
		found = true
		got := NewInvalidConfig("")
		if e.Name != got.Name {
			t.Errorf("name = %q, catalog %q", got.Name, e.Name)
		}
		if e.Layer != got.Layer {
			t.Errorf("layer = %q, catalog %q", got.Layer, e.Layer)
		}
		if e.HTTP != got.HTTPStatus {
			t.Errorf("http = %d, catalog %d", got.HTTPStatus, e.HTTP)
		}
		if e.Retryable != got.Retryable {
			t.Errorf("retryable = %v, catalog %v", got.Retryable, e.Retryable)
		}
	}
	if !found {
		t.Fatalf("%s has no CO_CFG101 entry", path)
	}
}
