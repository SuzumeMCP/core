// Package share is the L4 entry package for GET/HEAD /f/{token}: the public
// share-link download surface with unified 404 responses (all SV_SHR301..304
// refusals share the same 404 body bytes), the six mandatory response headers
// and two-layer counting (PR-15).
//
// Allowed internal imports: L0, core, httpapi, internal/files.
package share
