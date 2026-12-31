// Package dav is the L4 entry package for read-only WebDAV at /dav/*
// (OPTIONS, PROPFIND, GET, HEAD) with 403 SV_DAV201 minimal disclosure.
//
// Allowed internal imports: L0, core, httpapi, internal/files, internal/authz.
// PR-01 registers the package layout only; the implementation lands in PR-15.
package dav
