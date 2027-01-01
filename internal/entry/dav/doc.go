// Package dav is the L4 entry package for read-only WebDAV at /dav/*
// (OPTIONS, PROPFIND, GET, HEAD) with Basic authentication limited to
// scope-limited DAV app passwords, depth/body/XML hardening and 403 SV_DAV201
// minimal disclosure (PR-15).
//
// Allowed internal imports: L0, core, httpapi, internal/files, internal/authz.
package dav
