package errors

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

// catalogJSON is the embedded single source of truth (146 entries).
//
//go:embed catalog.json
var catalogJSON []byte

// CatalogEntry is one immutable record of catalog.json: the data fields match
// docs/structured/errors.json (code, name, layer, http_status, retryable,
// scope?) and add the bilingual descriptions and namespace.
type CatalogEntry struct {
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

// Namespace describes one error-code namespace and where its public JSON
// catalog is served.
type Namespace struct {
	CodeFormat string `json:"code_format"`
	URL        string `json:"url"`
}

// Catalog is the parsed catalog.json document.
type Catalog struct {
	Schema     string               `json:"schema"`
	Namespaces map[string]Namespace `json:"namespaces"`
	Entries    []CatalogEntry       `json:"entries"`
}

var (
	catalogOnce sync.Once
	catalogDoc  Catalog
	catalogErr  error
	catalogIdx  map[string]CatalogEntry
)

func mustCatalog() {
	catalogOnce.Do(func() {
		var doc Catalog
		if err := json.Unmarshal(catalogJSON, &doc); err != nil {
			catalogErr = fmt.Errorf("errors: parse embedded catalog.json: %w", err)
			return
		}
		idx := make(map[string]CatalogEntry, len(doc.Entries))
		for _, entry := range doc.Entries {
			if _, dup := idx[entry.Code]; dup {
				catalogErr = fmt.Errorf("errors: duplicate catalog code %q", entry.Code)
				return
			}
			idx[entry.Code] = entry
		}
		catalogDoc = doc
		catalogIdx = idx
	})
	if catalogErr != nil {
		panic(catalogErr)
	}
}

// CatalogData returns a copy of the parsed catalog.json document.
func CatalogData() Catalog {
	mustCatalog()
	doc := Catalog{
		Schema:     catalogDoc.Schema,
		Namespaces: make(map[string]Namespace, len(catalogDoc.Namespaces)),
		Entries:    append([]CatalogEntry(nil), catalogDoc.Entries...),
	}
	for k, v := range catalogDoc.Namespaces {
		doc.Namespaces[k] = v
	}
	return doc
}

// CatalogEntries returns the 146 catalog entries in catalog order.
func CatalogEntries() []CatalogEntry {
	mustCatalog()
	return append([]CatalogEntry(nil), catalogDoc.Entries...)
}

// Lookup returns a fresh typed Error for code and whether code is in the
// catalog. The returned value has no Detail or Location.
func Lookup(code string) (*Error, bool) {
	mustCatalog()
	entry, ok := catalogIdx[code]
	if !ok {
		return nil, false
	}
	return &Error{
		Code:       entry.Code,
		Name:       entry.Name,
		Layer:      entry.Layer,
		HTTPStatus: entry.HTTPStatus,
		Retryable:  entry.Retryable,
	}, true
}

// New returns a fresh typed Error for code taken from the catalog. An unknown
// code is a programming error (every code must come from catalog.json); rather
// than panicking on an error path, New returns a non-nil internal-error value
// with HTTP 500 and Name "UNKNOWN_CODE" so the failure is still visible. Use
// Lookup to test whether a code exists.
func New(code string) *Error {
	if e, ok := Lookup(code); ok {
		return e
	}
	return &Error{
		Code:       code,
		Name:       "UNKNOWN_CODE",
		Layer:      LayerProtocol,
		HTTPStatus: 500,
		Retryable:  false,
	}
}

// All returns fresh typed Error values for all 146 catalog entries in catalog
// order.
func All() []*Error {
	mustCatalog()
	out := make([]*Error, 0, len(catalogDoc.Entries))
	for _, entry := range catalogDoc.Entries {
		out = append(out, &Error{
			Code:       entry.Code,
			Name:       entry.Name,
			Layer:      entry.Layer,
			HTTPStatus: entry.HTTPStatus,
			Retryable:  entry.Retryable,
		})
	}
	return out
}
