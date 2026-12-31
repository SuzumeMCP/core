// Package files is the L2 domain for the virtual POSIX tree, CAS with
// versions, quotas, share links with two-layer counting, multipart uploads
// and $suzume_ref resolution.
//
// Dependencies: store, crypto, authz, config (authz is an allow-listed
// same-layer import).
// PR-01 registers the package layout only; the implementation lands in PR-13.
package files
