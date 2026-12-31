// Package discovery is the L4 entry package for the public discovery surface:
// /.well-known/*, /profiles/{id}/profile.json, /profiles/{id}/errors.json,
// /errors/{sv,np}.json and GET /api/v0/meta.
//
// Allowed internal imports: L0, core, httpapi.
// PR-01 registers the package layout only; the implementation lands in PR-05.
package discovery
