// Package discovery is the L4 entry package for the public discovery surface:
// /.well-known/*, /profiles/{id}/profile.json, /profiles/{id}/errors.json,
// /errors/{sv,np}.json and GET /api/v0/meta.
//
// Allowed internal imports: L0, core, httpapi.
//
// Every document is public (no authentication) and is served with the security
// headers of internal/httpapi (Cache-Control: no-store, X-Content-Type-Options:
// nosniff, ...). The error catalogues and Profile manifests are embedded
// golden files served verbatim so they stay byte-identical to docs/structured.
//
// There is no JWKS endpoint: access and refresh tokens are opaque and no
// public-key distribution document exists.
package discovery
