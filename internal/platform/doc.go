// Package platform is the L0 foundation shared by every SuzumeMCP package:
// clocks, cryptographically secure random values, prefixed ULID identifiers
// with a reserved-name guard, redacting structured logging, and IP/User-Agent
// hashing with trusted-proxy resolution.
//
// It depends on the standard library only and never imports another internal
// package.
package platform
