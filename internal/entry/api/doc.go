// Package apientry is the L4 entry package for the API Profile:
// POST /api/v0/uploads, PUT /api/v0/uploads/{id}/parts/{n},
// POST /api/v0/uploads/{id}/complete and DELETE /api/v0/uploads/{id}
// (multipart uploads, PR-13). GET /api/v0/events lands in PR-14.
//
// Allowed internal imports: L0, core, httpapi.
package apientry
