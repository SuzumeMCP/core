package errors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var codeRe = regexp.MustCompile(`^[A-Z]{2}_[A-Z]{3}[0-9]{3}$`)

func TestCatalogCountsAndDuplicates(t *testing.T) {
	entries := CatalogEntries()
	if len(entries) != 146 {
		t.Fatalf("catalog total = %d, want 146", len(entries))
	}
	counts := map[string]int{}
	seen := map[string]bool{}
	for _, e := range entries {
		counts[e.Namespace]++
		if seen[e.Code] {
			t.Errorf("duplicate code %q", e.Code)
		}
		seen[e.Code] = true
	}
	want := map[string]int{"NP": 55, "SV": 58, "MC": 8, "CO": 14, "AP": 5, "BO": 6}
	for ns, n := range want {
		if counts[ns] != n {
			t.Errorf("%s count = %d, want %d", ns, counts[ns], n)
		}
	}
	if len(counts) != len(want) {
		t.Errorf("namespace set = %v, want %v", counts, want)
	}
}

func TestCatalogCodeFormatAllEntries(t *testing.T) {
	for _, e := range CatalogEntries() {
		if !codeRe.MatchString(e.Code) {
			t.Errorf("code %q does not match ^[A-Z]{2}_[A-Z]{3}[0-9]{3}$", e.Code)
		}
		if !strings.HasPrefix(e.Code, e.Namespace+"_") {
			t.Errorf("code %q does not start with namespace %q", e.Code, e.Namespace)
		}
		if e.Name == "" || !regexp.MustCompile(`^[A-Z0-9_]+$`).MatchString(e.Name) {
			t.Errorf("code %s has invalid name %q", e.Code, e.Name)
		}
		if e.DescriptionEn == "" || e.DescriptionJa == "" {
			t.Errorf("code %s is missing a description (en=%q ja=%q)", e.Code, e.DescriptionEn, e.DescriptionJa)
		}
	}
}

func TestCatalogNamespaces(t *testing.T) {
	doc := CatalogData()
	want := map[string]string{
		"NP": "^NP_[A-Z]{3}[0-9]{3}$",
		"SV": "^SV_[A-Z]{3}[0-9]{3}$",
		"MC": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$",
		"CO": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$",
		"AP": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$",
		"BO": "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$",
	}
	wantURL := map[string]string{
		"NP": "/errors/np.json",
		"SV": "/errors/sv.json",
		"MC": "/profiles/mcp/errors.json",
		"CO": "/profiles/console/errors.json",
		"AP": "/profiles/api/errors.json",
		"BO": "/profiles/board/errors.json",
	}
	if len(doc.Namespaces) != len(want) {
		t.Fatalf("namespaces = %d, want %d", len(doc.Namespaces), len(want))
	}
	for ns, format := range want {
		got, ok := doc.Namespaces[ns]
		if !ok {
			t.Errorf("namespace %s missing", ns)
			continue
		}
		if got.CodeFormat != format {
			t.Errorf("namespace %s code_format = %q, want %q", ns, got.CodeFormat, format)
		}
		if got.URL != wantURL[ns] {
			t.Errorf("namespace %s url = %q, want %q", ns, got.URL, wantURL[ns])
		}
		re := regexp.MustCompile(format)
		for _, e := range doc.Entries {
			if e.Namespace == ns && !re.MatchString(e.Code) {
				t.Errorf("%s code %q does not match namespace code_format %q", ns, e.Code, format)
			}
		}
	}
}

// TestCatalogMatchesStructuredSource pins catalog.json to the repository's
// docs/structured/errors.json (identical to notes/structured/errors.json):
// code, name, layer, http_status, retryable, scope and description_ja must
// match every entry.
func TestCatalogMatchesStructuredSource(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "structured", "errors.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var src struct {
		Total   int            `json:"total"`
		Counts  map[string]int `json:"counts"`
		Entries []struct {
			Code        string `json:"code"`
			Name        string `json:"name"`
			Namespace   string `json:"namespace"`
			Layer       string `json:"layer"`
			HTTP        int    `json:"http"`
			Retryable   bool   `json:"retryable"`
			Description string `json:"description"`
			Scope       string `json:"scope"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &src); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if src.Total != 146 || len(src.Entries) != 146 {
		t.Fatalf("structured source total = %d entries = %d, want 146", src.Total, len(src.Entries))
	}
	byCode := map[string]CatalogEntry{}
	for _, e := range CatalogEntries() {
		byCode[e.Code] = e
	}
	if len(byCode) != len(src.Entries) {
		t.Fatalf("catalog has %d distinct codes, source has %d", len(byCode), len(src.Entries))
	}
	for _, s := range src.Entries {
		got, ok := byCode[s.Code]
		if !ok {
			t.Errorf("catalog missing structured entry %s", s.Code)
			continue
		}
		if got.Name != s.Name {
			t.Errorf("%s name = %q, source %q", s.Code, got.Name, s.Name)
		}
		if got.Namespace != s.Namespace {
			t.Errorf("%s namespace = %q, source %q", s.Code, got.Namespace, s.Namespace)
		}
		if got.Layer != s.Layer {
			t.Errorf("%s layer = %q, source %q", s.Code, got.Layer, s.Layer)
		}
		if got.HTTPStatus != s.HTTP {
			t.Errorf("%s http_status = %d, source %d", s.Code, got.HTTPStatus, s.HTTP)
		}
		if got.Retryable != s.Retryable {
			t.Errorf("%s retryable = %v, source %v", s.Code, got.Retryable, s.Retryable)
		}
		if got.Scope != s.Scope {
			t.Errorf("%s scope = %q, source %q", s.Code, got.Scope, s.Scope)
		}
		if got.DescriptionJa != s.Description {
			t.Errorf("%s description_ja differs from structured description", s.Code)
		}
	}
	// Every catalog code must exist in the structured source ("カタログ外のコード 0 件").
	srcCodes := map[string]bool{}
	for _, s := range src.Entries {
		srcCodes[s.Code] = true
	}
	for _, e := range CatalogEntries() {
		if !srcCodes[e.Code] {
			t.Errorf("catalog code %s is not in the structured source", e.Code)
		}
	}
}

// TestHundredsDigitRule checks the numbering rule for the 91 SV/MC/CO/AP/BO
// codes: the hundreds digit of the last three digits selects the HTTP status
// family, the 6xx-8xx bands stay unused, and SV_REQ402 is the generic 412.
func TestHundredsDigitRule(t *testing.T) {
	allowed := map[int]map[int]bool{
		100: {400: true, 415: true},
		200: {401: true, 403: true, 423: true, 302: true},
		300: {404: true, 405: true, 410: true},
		400: {409: true, 412: true},
		500: {413: true, 429: true, 507: true},
		900: {500: true, 501: true, 503: true, 504: true},
	}
	reserved := map[int]bool{600: true, 700: true, 800: true}

	checked := 0
	reservedCount := 0
	var req402 *CatalogEntry
	for _, e := range CatalogEntries() {
		if e.Namespace == "NP" {
			continue
		}
		checked++
		tail := e.Code[len(e.Code)-3:]
		hundreds := int(tail[0]-'0') * 100
		if reserved[hundreds] {
			reservedCount++
			t.Errorf("code %s falls in reserved band %dxx", e.Code, hundreds/100)
			continue
		}
		statuses, ok := allowed[hundreds]
		if !ok {
			t.Errorf("code %s has unexpected band %dxx", e.Code, hundreds/100)
			continue
		}
		if !statuses[e.HTTPStatus] {
			t.Errorf("code %s (band %dxx) has http_status %d, not in allowed set %v", e.Code, hundreds/100, e.HTTPStatus, keys(statuses))
		}
		if e.Code == "SV_REQ402" {
			cp := e
			req402 = &cp
		}
	}
	if checked != 91 {
		t.Errorf("checked %d SV/MC/CO/AP/BO entries, want 91", checked)
	}
	if reservedCount != 0 {
		t.Errorf("reserved bands 6xx-8xx contain %d codes, want 0", reservedCount)
	}
	if req402 == nil {
		t.Fatal("SV_REQ402 missing from catalog")
	}
	if req402.Name != "PRECONDITION_FAILED" || req402.Layer != "protocol" || req402.HTTPStatus != 412 || req402.Retryable {
		t.Errorf("SV_REQ402 = %+v, want PRECONDITION_FAILED/protocol/412/retryable false", *req402)
	}
}

func keys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCatalogLayers(t *testing.T) {
	valid := map[string]bool{}
	for _, l := range AllLayers() {
		valid[l] = true
	}
	if len(valid) != 10 {
		t.Fatalf("AllLayers has %d distinct values, want 10", len(valid))
	}
	for _, e := range CatalogEntries() {
		if e.Layer == "" {
			t.Errorf("%s has empty layer", e.Code)
			continue
		}
		if strings.Contains(e.Layer, "|") {
			if e.Code != "NP_AUT205" {
				t.Errorf("%s has multi-layer %q but only NP_AUT205 may", e.Code, e.Layer)
			}
			parts := strings.Split(e.Layer, "|")
			if got, want := parts, NPForbiddenLayerOrder(); !equalStrings(got, want) {
				t.Errorf("NP_AUT205 layer candidates = %v, want %v", got, want)
			}
			for _, p := range parts {
				if !valid[p] {
					t.Errorf("NP_AUT205 candidate layer %q is not one of the 10 layers", p)
				}
			}
			continue
		}
		if !valid[e.Layer] {
			t.Errorf("%s layer %q is not one of the 10 layers", e.Code, e.Layer)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestNPScopeCounts(t *testing.T) {
	scopeCounts := map[string]int{}
	for _, e := range CatalogEntries() {
		if e.Namespace != "NP" {
			if e.Scope != "" {
				t.Errorf("non-NP code %s has scope %q", e.Code, e.Scope)
			}
			continue
		}
		switch e.Scope {
		case "http", "both", "result":
			scopeCounts[e.Scope]++
		default:
			t.Errorf("NP code %s has invalid scope %q", e.Code, e.Scope)
		}
	}
	want := map[string]int{"http": 17, "both": 17, "result": 21}
	for scope, n := range want {
		if scopeCounts[scope] != n {
			t.Errorf("NP scope %s count = %d, want %d", scope, scopeCounts[scope], n)
		}
	}
}

// TestNPContractPins pins representative NP entries to the SNP v0.2.0
// contract (code/name/scope/http_status/retryable).
func TestNPContractPins(t *testing.T) {
	type pin struct {
		name      string
		layer     string
		http      int
		retryable bool
		scope     string
	}
	want := map[string]pin{
		"NP_TRN101": {"INVALID_REQUEST", "protocol", 400, false, "both"},
		"NP_AUT201": {"UNAUTHORIZED", "protocol", 401, false, "http"},
		"NP_AUT205": {"FORBIDDEN", "disabled|stop|sign|guardrail|grant", 403, false, "both"},
		"NP_AUT207": {"NODE_STOPPED", "stop", 403, false, "both"},
		"NP_JOB502": {"OPERATION_HASH_MISMATCH", "approval", 409, false, "both"},
		"NP_JOB503": {"RESOURCE_BUSY", "sign", 409, true, "both"},
		"NP_SYS801": {"RATE_LIMITED", "rate_limit", 429, true, "both"},
		"NP_SYS802": {"QUOTA_EXCEEDED", "quota_node", 429, false, "result"},
		"NP_DAT605": {"INSUFFICIENT_STORAGE", "quota_server", 507, false, "http"},
		"NP_OPS718": {"UNSUPPORTED_PARAMETER", "protocol", 400, false, "result"},
	}
	byCode := map[string]CatalogEntry{}
	for _, e := range CatalogEntries() {
		byCode[e.Code] = e
	}
	for code, w := range want {
		e, ok := byCode[code]
		if !ok {
			t.Errorf("%s missing from catalog", code)
			continue
		}
		if e.Name != w.name || e.Layer != w.layer || e.HTTPStatus != w.http || e.Retryable != w.retryable || e.Scope != w.scope {
			t.Errorf("%s = {%s %s %d %v %s}, want {%s %s %d %v %s}",
				code, e.Name, e.Layer, e.HTTPStatus, e.Retryable, e.Scope,
				w.name, w.layer, w.http, w.retryable, w.scope)
		}
	}
	npCount := 0
	for _, e := range CatalogEntries() {
		if e.Namespace == "NP" {
			npCount++
		}
	}
	if npCount != 55 {
		t.Errorf("NP public entries = %d, want 55", npCount)
	}
}

func TestLookupNewAll(t *testing.T) {
	e, ok := Lookup("SV_REQ402")
	if !ok || e == nil {
		t.Fatal("Lookup(SV_REQ402) failed")
	}
	if e.Code != "SV_REQ402" || e.Name != "PRECONDITION_FAILED" || e.Layer != "protocol" || e.HTTPStatus != 412 || e.Retryable {
		t.Errorf("Lookup(SV_REQ402) = %+v", e)
	}
	if e.Detail != "" || e.Location != "" {
		t.Errorf("Lookup must not set detail/location: %+v", e)
	}
	// Copies: mutating one result must not leak into the next lookup.
	e.Detail = "mutated"
	e.HTTPStatus = 999
	e2, _ := Lookup("SV_REQ402")
	if e2.Detail != "" || e2.HTTPStatus != 412 {
		t.Errorf("Lookup returned shared state: %+v", e2)
	}

	if got, ok := Lookup("SV_NOPE999"); ok || got != nil {
		t.Errorf("Lookup(unknown) = %v, %v; want nil, false", got, ok)
	}

	u := New("SV_NOPE999")
	if u == nil {
		t.Fatal("New(unknown) = nil; want non-nil internal fallback")
	}
	if u.Code != "SV_NOPE999" || u.HTTPStatus != 500 || u.Name != "UNKNOWN_CODE" || u.Layer != LayerProtocol || u.Retryable {
		t.Errorf("New(unknown) = %+v", u)
	}

	n := New("NP_AUT205")
	if n.Layer != "disabled|stop|sign|guardrail|grant" {
		t.Errorf("New(NP_AUT205).Layer = %q", n.Layer)
	}
	resolved := n.WithLayer(ResolveNPForbiddenLayer("guardrail", "stop"))
	if resolved.Layer != "stop" || n.Layer != "disabled|stop|sign|guardrail|grant" {
		t.Errorf("WithLayer failed: resolved=%q original=%q", resolved.Layer, n.Layer)
	}

	all := All()
	if len(all) != 146 {
		t.Fatalf("All() = %d, want 146", len(all))
	}
	if all[0].Code != CatalogEntries()[0].Code {
		t.Errorf("All() is not in catalog order: first = %s", all[0].Code)
	}
	all[0].Detail = "mutated"
	if again := All(); again[0].Detail != "" {
		t.Errorf("All() returned shared state")
	}

	// PR-02 compatibility: NewInvalidConfig still builds CO_CFG101.
	ic := NewInvalidConfig("config: bad key")
	if ic.Code != CodeInvalidConfig || ic.Name != NameInvalidConfig || ic.Layer != LayerProtocol || ic.HTTPStatus != 400 || ic.Retryable || ic.Detail != "config: bad key" {
		t.Errorf("NewInvalidConfig = %+v", ic)
	}
}
