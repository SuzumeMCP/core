package discovery

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/SuzumeMCP/server/internal/errors"
)

// TestProfileManifestsMatchGoldenDocs verifies the four profile.json documents:
// byte-identical to docs/structured/profiles/{id}.json and semantically equal
// to the profile_manifests entries of docs/suzumemcp-profile-schema-draft.json,
// with mandatory: true, status: "recommended", errors.count and supported_snp.
func TestProfileManifestsMatchGoldenDocs(t *testing.T) {
	rt := newTestRouter(t, Options{})
	draftRaw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "suzumemcp-profile-schema-draft.json"))
	if err != nil {
		t.Fatalf("read schema draft: %v", err)
	}
	var draft struct {
		ProfileManifests map[string]json.RawMessage `json:"profile_manifests"`
	}
	if err := json.Unmarshal(draftRaw, &draft); err != nil {
		t.Fatalf("parse schema draft: %v", err)
	}

	wantCounts := map[string]int{"mcp": 8, "console": 14, "api": 5, "board": 6}
	wantPrefix := map[string]string{"mcp": "MC_", "console": "CO_", "api": "AP_", "board": "BO_"}

	for _, id := range ProfileIDs() {
		rec := doGet(rt, "/profiles/"+id+"/profile.json")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", id, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("%s: Content-Type = %q", id, ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: Cache-Control = %q, want no-store", id, cc)
		}
		golden := docsStructured(t, "profiles/"+id+".json")
		if !bytes.Equal(rec.Body.Bytes(), golden) {
			t.Fatalf("%s: served manifest is not byte-identical to docs/structured/profiles/%s.json", id, id)
		}
		if !jsonEqual(t, id+" vs schema draft", rec.Body.Bytes(), draft.ProfileManifests[id]) {
			t.Fatalf("%s: served manifest differs from docs/suzumemcp-profile-schema-draft.json profile_manifests.%s", id, id)
		}

		body := decodeJSON(t, rec)
		if body["id"] != id {
			t.Errorf("%s: id = %v", id, body["id"])
		}
		if body["mandatory"] != true {
			t.Errorf("%s: mandatory = %v, want true", id, body["mandatory"])
		}
		if body["status"] != "recommended" {
			t.Errorf("%s: status = %v, want recommended", id, body["status"])
		}
		if body["version"] != "0.1.0" {
			t.Errorf("%s: version = %v, want 0.1.0", id, body["version"])
		}
		errs, _ := body["errors"].(map[string]any)
		if errs == nil {
			t.Fatalf("%s: errors missing", id)
		}
		if errs["count"] != float64(wantCounts[id]) {
			t.Errorf("%s: errors.count = %v, want %d", id, errs["count"], wantCounts[id])
		}
		if errs["prefix"] != wantPrefix[id] {
			t.Errorf("%s: errors.prefix = %v, want %s", id, errs["prefix"], wantPrefix[id])
		}
		if errs["url"] != "/profiles/"+id+"/errors.json" {
			t.Errorf("%s: errors.url = %v", id, errs["url"])
		}
		snp, _ := body["supported_snp"].(map[string]any)
		if snp == nil {
			t.Fatalf("%s: supported_snp missing", id)
		}
		if snp["range"] != ">=0.2.0 <1.0.0" || snp["current_contract"] != "0.2.0" {
			t.Errorf("%s: supported_snp = %v", id, snp)
		}
		// errors.count must agree with the served errors.json entry count.
		erec := doGet(rt, "/profiles/"+id+"/errors.json")
		var edoc struct {
			Count  int               `json:"count"`
			Errors []json.RawMessage `json:"errors"`
		}
		if err := json.Unmarshal(erec.Body.Bytes(), &edoc); err != nil {
			t.Fatalf("%s: parse errors.json: %v", id, err)
		}
		if edoc.Count != wantCounts[id] || len(edoc.Errors) != wantCounts[id] {
			t.Errorf("%s: errors.json count=%d len=%d, manifest says %d", id, edoc.Count, len(edoc.Errors), wantCounts[id])
		}
	}
}

// TestErrorsCatalogsAreByteIdenticalToEmbedded verifies
// /profiles/{id}/errors.json, /errors/sv.json and /errors/np.json serve the
// PR-04 embedded public catalogues byte for byte.
func TestErrorsCatalogsAreByteIdenticalToEmbedded(t *testing.T) {
	rt := newTestRouter(t, Options{})
	paths := []struct {
		url        string
		publicPath string
		file       string
	}{
		{"/errors/sv.json", "errors/sv.json", "errors/sv.json"},
		{"/errors/np.json", "errors/np.json", "errors/np.json"},
		{"/profiles/mcp/errors.json", "profiles/mcp/errors.json", "profiles/mcp/errors.json"},
		{"/profiles/console/errors.json", "profiles/console/errors.json", "profiles/console/errors.json"},
		{"/profiles/api/errors.json", "profiles/api/errors.json", "profiles/api/errors.json"},
		{"/profiles/board/errors.json", "profiles/board/errors.json", "profiles/board/errors.json"},
	}
	for _, tc := range paths {
		rec := doGet(rt, tc.url)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", tc.url, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("%s: Content-Type = %q", tc.url, ct)
		}
		embedded, ok := errors.PublicJSON(tc.publicPath)
		if !ok {
			t.Fatalf("%s: errors.PublicJSON(%q) not found", tc.url, tc.publicPath)
		}
		if !bytes.Equal(rec.Body.Bytes(), embedded) {
			t.Fatalf("%s: body is not byte-identical to errors.PublicJSON(%q)", tc.url, tc.publicPath)
		}
		// And the embedded bytes are the committed public file.
		filePath := filepath.Join("..", "..", "errors", "public", filepath.FromSlash(tc.file))
		onDisk, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read %s: %v", filePath, err)
		}
		if !bytes.Equal(rec.Body.Bytes(), onDisk) {
			t.Fatalf("%s: body is not byte-identical to internal/errors/public/%s", tc.url, tc.file)
		}
		if bytes.Contains(rec.Body.Bytes(), []byte(`"message"`)) {
			t.Fatalf("%s: public catalogue must not carry UI message fields", tc.url)
		}
	}

	// Counts: NP 55, SV 58, and the four profile catalogues 8/14/5/6.
	wantCounts := map[string]int{
		"/errors/sv.json":               58,
		"/errors/np.json":               55,
		"/profiles/mcp/errors.json":     8,
		"/profiles/console/errors.json": 14,
		"/profiles/api/errors.json":     5,
		"/profiles/board/errors.json":   6,
	}
	for url, want := range wantCounts {
		var doc struct {
			Count  int               `json:"count"`
			Errors []json.RawMessage `json:"errors"`
		}
		if err := json.Unmarshal(doGet(rt, url).Body.Bytes(), &doc); err != nil {
			t.Fatalf("%s: parse: %v", url, err)
		}
		if doc.Count != want || len(doc.Errors) != want {
			t.Errorf("%s: count=%d len=%d, want %d", url, doc.Count, len(doc.Errors), want)
		}
	}
}

// TestMetaMatchesGoldenExample verifies GET /api/v0/meta against
// docs/structured/meta.example.json for the default configuration at the
// example timestamp.
func TestMetaMatchesGoldenExample(t *testing.T) {
	rt := newTestRouter(t, Options{})
	rec := doGet(rt, "/api/v0/meta")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if etag := rec.Header().Get("ETag"); etag != "" {
		t.Fatalf("meta must not send an ETag, got %q", etag)
	}
	golden := docsStructured(t, "meta.example.json")
	if !jsonEqual(t, "meta vs meta.example.json", rec.Body.Bytes(), golden) {
		t.Fatalf("GET /api/v0/meta differs from docs/structured/meta.example.json\n got: %s\nwant: %s", rec.Body.String(), string(golden))
	}
}
