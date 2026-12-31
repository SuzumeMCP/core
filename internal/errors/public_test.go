package errors

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
)

func TestPublicPaths(t *testing.T) {
	want := []string{
		"errors/np.json",
		"errors/sv.json",
		"profiles/api/errors.json",
		"profiles/board/errors.json",
		"profiles/console/errors.json",
		"profiles/mcp/errors.json",
	}
	got := PublicPaths()
	if len(got) != len(want) {
		t.Fatalf("PublicPaths() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("PublicPaths()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	for _, p := range append(want, "errors/unknown.json", "../catalog.json", "catalog.json") {
		_, ok := PublicJSON(p)
		wantOK := false
		for _, w := range want {
			if p == w {
				wantOK = true
			}
		}
		if ok != wantOK {
			t.Errorf("PublicJSON(%q) ok = %v, want %v", p, ok, wantOK)
		}
	}
	// Leading slash is accepted.
	data, ok := PublicJSON("/errors/np.json")
	if !ok || len(data) == 0 {
		t.Error("PublicJSON(/errors/np.json) failed")
	}
	// The returned slice is a copy.
	data[0] = 'X'
	again, _ := PublicJSON("errors/np.json")
	if len(again) == 0 || again[0] != '{' {
		t.Error("PublicJSON returned shared bytes")
	}
}

type publicCatalogDoc struct {
	Schema     string `json:"schema"`
	Namespace  string `json:"namespace"`
	CodeFormat string `json:"code_format"`
	Count      int    `json:"count"`
	Errors     []struct {
		Code          string `json:"code"`
		Name          string `json:"name"`
		Layer         string `json:"layer"`
		HTTPStatus    int    `json:"http_status"`
		Retryable     bool   `json:"retryable"`
		Scope         string `json:"scope"`
		DescriptionEn string `json:"description_en"`
		DescriptionJa string `json:"description_ja"`
	} `json:"errors"`
}

func TestPublicCatalogShapeAndCounts(t *testing.T) {
	type fileSpec struct {
		path      string
		namespace string
		count     int
		format    string
	}
	specs := []fileSpec{
		{"errors/np.json", "NP", 55, "^NP_[A-Z]{3}[0-9]{3}$"},
		{"errors/sv.json", "SV", 58, "^SV_[A-Z]{3}[0-9]{3}$"},
		{"profiles/mcp/errors.json", "MC", 8, "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
		{"profiles/console/errors.json", "CO", 14, "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
		{"profiles/api/errors.json", "AP", 5, "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
		{"profiles/board/errors.json", "BO", 6, "^[A-Z]{2}_[A-Z]{3}[0-9]{3}$"},
	}
	catalogByNS := map[string][]CatalogEntry{}
	for _, e := range CatalogEntries() {
		catalogByNS[e.Namespace] = append(catalogByNS[e.Namespace], e)
	}
	for _, spec := range specs {
		raw, ok := PublicJSON(spec.path)
		if !ok {
			t.Fatalf("public file %s missing", spec.path)
		}
		var doc publicCatalogDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", spec.path, err)
		}
		if doc.Schema != "suzumemcp.errors/1" {
			t.Errorf("%s schema = %q", spec.path, doc.Schema)
		}
		if doc.Namespace != spec.namespace {
			t.Errorf("%s namespace = %q, want %q", spec.path, doc.Namespace, spec.namespace)
		}
		if doc.CodeFormat != spec.format {
			t.Errorf("%s code_format = %q, want %q", spec.path, doc.CodeFormat, spec.format)
		}
		if doc.Count != spec.count || len(doc.Errors) != spec.count {
			t.Errorf("%s count = %d len = %d, want %d", spec.path, doc.Count, len(doc.Errors), spec.count)
		}
		entries := catalogByNS[spec.namespace]
		if len(entries) != len(doc.Errors) {
			t.Fatalf("%s entries = %d, catalog %d", spec.path, len(doc.Errors), len(entries))
		}
		for i, got := range doc.Errors {
			want := entries[i]
			if got.Code != want.Code || got.Name != want.Name || got.Layer != want.Layer ||
				got.HTTPStatus != want.HTTPStatus || got.Retryable != want.Retryable || got.Scope != want.Scope ||
				got.DescriptionEn != want.DescriptionEn || got.DescriptionJa != want.DescriptionJa {
				t.Errorf("%s errors[%d] = %+v, want catalog %+v", spec.path, i, got, want)
			}
			if got.Name == "" || got.DescriptionEn == "" || got.DescriptionJa == "" {
				t.Errorf("%s %s missing name/description", spec.path, got.Code)
			}
		}
		// Public catalogs never carry UI text: no object anywhere may have a
		// "message" key.
		var generic any
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatalf("%s generic parse: %v", spec.path, err)
		}
		if keyPath := findJSONKey(generic, "message", "$"); keyPath != "" {
			t.Errorf("%s has forbidden UI field %s", spec.path, keyPath)
		}
	}
}

func findJSONKey(v any, key, path string) string {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if k == key {
				return path + "." + k
			}
			if found := findJSONKey(val, key, path+"."+k); found != "" {
				return found
			}
		}
	case []any:
		for i, val := range x {
			if found := findJSONKey(val, key, path+"["+strconv.Itoa(i)+"]"); found != "" {
				return found
			}
		}
	}
	return ""
}

// TestPublicCatalogsMatchGenerator regenerates the public catalogs with the
// actual `go run ./gen/main.go` command into temporary directories and requires
// the embedded files to be byte-identical to the generator output. Running the
// generator twice must also produce identical bytes (reproducible / idempotent).
func TestPublicCatalogsMatchGenerator(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go toolchain not found in PATH: %v", err)
	}
	runGen := func(dir string) {
		t.Helper()
		cmd := exec.Command(goBin, "run", "./gen/main.go", "-catalog", "catalog.json", "-out", dir)
		cmd.Dir = "."
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go run ./gen/main.go -out %s failed: %v\n%s", dir, err, out)
		}
	}
	collect := func(dir string) map[string][]byte {
		t.Helper()
		files := map[string][]byte{}
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, rerr := filepath.Rel(dir, p)
			if rerr != nil {
				return rerr
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			files[filepath.ToSlash(rel)] = data
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
		return files
	}

	dir1 := t.TempDir()
	dir2 := t.TempDir()
	runGen(dir1)
	runGen(dir2)
	gen1 := collect(dir1)
	gen2 := collect(dir2)

	var names []string
	for name := range gen1 {
		names = append(names, name)
	}
	sort.Strings(names)
	wantNames := PublicPaths()
	if len(names) != len(wantNames) {
		t.Fatalf("generator produced %v, embedded has %v", names, wantNames)
	}
	for i := range names {
		if names[i] != wantNames[i] {
			t.Errorf("generator path[%d] = %q, embedded %q", i, names[i], wantNames[i])
		}
	}
	for _, name := range names {
		embedded, ok := PublicJSON(name)
		if !ok {
			t.Errorf("embedded public file %q missing", name)
			continue
		}
		if !bytes.Equal(gen1[name], gen2[name]) {
			t.Errorf("%s: generator is not reproducible across runs", name)
		}
		if !bytes.Equal(embedded, gen1[name]) {
			t.Errorf("%s: embedded file differs from regenerated output (run go generate ./...)", name)
		}
	}
}
