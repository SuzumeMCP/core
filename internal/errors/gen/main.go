//go:build ignore

// Command gen generates the public error catalogs served by Discovery
// (/errors/np.json, /errors/sv.json, /profiles/{mcp,console,api,board}/errors.json)
// from the single source internal/errors/catalog.json.
//
// It is invoked by `go generate ./...` from internal/errors:
//
//	go run ./gen/main.go [-catalog catalog.json] [-out public]
//
// The output is deterministic: running the generator again produces
// byte-identical files. The public catalogs carry code_format, count, code,
// name, layer, http_status, retryable, optional scope, description_en and
// description_ja. They never carry UI text (a `message` field).
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type catalogNamespace struct {
	CodeFormat string `json:"code_format"`
	URL        string `json:"url"`
}

type catalogEntry struct {
	Code          string `json:"code"`
	Name          string `json:"name"`
	Layer         string `json:"layer"`
	HTTPStatus    int    `json:"http_status"`
	Retryable     bool   `json:"retryable"`
	Scope         string `json:"scope,omitempty"`
	DescriptionEn string `json:"description_en"`
	DescriptionJa string `json:"description_ja"`
	Namespace     string `json:"namespace"`
}

type catalogDoc struct {
	Schema     string                      `json:"schema"`
	Namespaces map[string]catalogNamespace `json:"namespaces"`
	Entries    []catalogEntry              `json:"entries"`
}

// publicError is one error entry in a public catalog. It intentionally has no
// `message` field (UI text is client-side i18n).
type publicError struct {
	Code          string `json:"code"`
	Name          string `json:"name"`
	Layer         string `json:"layer"`
	HTTPStatus    int    `json:"http_status"`
	Retryable     bool   `json:"retryable"`
	Scope         string `json:"scope,omitempty"`
	DescriptionEn string `json:"description_en"`
	DescriptionJa string `json:"description_ja"`
}

type publicCatalog struct {
	Schema     string        `json:"schema"`
	Namespace  string        `json:"namespace"`
	CodeFormat string        `json:"code_format"`
	Count      int           `json:"count"`
	Errors     []publicError `json:"errors"`
}

func main() {
	catalogPath := flag.String("catalog", "catalog.json", "path to the single-source catalog.json")
	outDir := flag.String("out", "public", "directory that receives the generated public JSON files")
	flag.Parse()

	raw, err := os.ReadFile(*catalogPath)
	if err != nil {
		fatalf("read %s: %v", *catalogPath, err)
	}
	var doc catalogDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		fatalf("parse %s: %v", *catalogPath, err)
	}
	if len(doc.Entries) == 0 {
		fatalf("%s has no entries", *catalogPath)
	}

	byNS := make(map[string][]catalogEntry, len(doc.Namespaces))
	seen := make(map[string]struct{}, len(doc.Entries))
	for _, entry := range doc.Entries {
		if _, dup := seen[entry.Code]; dup {
			fatalf("duplicate code %q in %s", entry.Code, *catalogPath)
		}
		seen[entry.Code] = struct{}{}
		if _, ok := doc.Namespaces[entry.Namespace]; !ok {
			fatalf("code %q uses undeclared namespace %q", entry.Code, entry.Namespace)
		}
		byNS[entry.Namespace] = append(byNS[entry.Namespace], entry)
	}

	names := make([]string, 0, len(doc.Namespaces))
	for ns := range doc.Namespaces {
		names = append(names, ns)
	}
	sort.Strings(names)

	written := 0
	for _, ns := range names {
		info := doc.Namespaces[ns]
		rel := strings.TrimPrefix(info.URL, "/")
		rel = filepath.FromSlash(rel)
		if rel == "" || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			fatalf("namespace %s has invalid public url %q", ns, info.URL)
		}
		entries := byNS[ns]
		if len(entries) == 0 {
			fatalf("namespace %s has no entries", ns)
		}
		out := publicCatalog{
			Schema:     doc.Schema,
			Namespace:  ns,
			CodeFormat: info.CodeFormat,
			Count:      len(entries),
			Errors:     make([]publicError, 0, len(entries)),
		}
		for _, e := range entries {
			out.Errors = append(out.Errors, publicError{
				Code:          e.Code,
				Name:          e.Name,
				Layer:         e.Layer,
				HTTPStatus:    e.HTTPStatus,
				Retryable:     e.Retryable,
				Scope:         e.Scope,
				DescriptionEn: e.DescriptionEn,
				DescriptionJa: e.DescriptionJa,
			})
		}
		data, err := marshalPublic(out)
		if err != nil {
			fatalf("marshal %s: %v", ns, err)
		}
		dest := filepath.Join(*outDir, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			fatalf("mkdir %s: %v", filepath.Dir(dest), err)
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			fatalf("write %s: %v", dest, err)
		}
		written++
		fmt.Printf("gen: wrote %s (%d entries)\n", filepath.ToSlash(dest), len(entries))
	}
	fmt.Printf("gen: %d public catalogs, %d errors total\n", written, len(doc.Entries))
}

func marshalPublic(out publicCatalog) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "gen: "+format+"\n", args...)
	os.Exit(1)
}
