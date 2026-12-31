// Package share is the L4 entry package for GET/HEAD /f/{token}: the public
// share-link download surface with unified 404 responses and two-layer
// counting.
//
// Allowed internal imports: L0, core, httpapi, internal/files.
// PR-01 registers the package layout only; the implementation lands in PR-15.
package share
