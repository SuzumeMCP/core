// Package files is the L2 domain for the virtual POSIX tree, CAS with
// versions, quotas, share links with two-layer counting, multipart uploads,
// $suzume_ref resolution and the server-side file processors (search,
// archive, extract, probe), plus the dedicated screenshot area.
//
// Dependencies: store, crypto, authz, config (authz is an allow-listed
// same-layer import).
package files
