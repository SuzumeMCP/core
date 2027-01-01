// Package ratelimit is the L0 rate-limiting arithmetic: sliding-window
// counters, graded (principal_id, IP) backoff and Retry-After calculation.
//
// This package is L0 and therefore must not import internal/store (L1) or any
// other higher layer; persistence of counters and backoff state belongs to
// store and is coordinated by core. PR-08 completes the persistent
// auth_failures lockout on top of the pure arithmetic provided here.
//
// Dependencies: the standard library only.
package ratelimit
