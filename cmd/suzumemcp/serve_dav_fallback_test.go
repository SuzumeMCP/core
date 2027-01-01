package main

import "testing"

// TestE5DAVNodeMountFallbackPolicy checks serve's explicit DAV node-mount
// fallback policy helper (PR-E5 / audit D-10): with no core app or no NodeFS
// bridge the policy is "offline" (spec v0.1 §2.7 offline mounts).
func TestE5DAVNodeMountFallbackPolicy(t *testing.T) {
	if got := davNodeMountsMode(nil); got != "offline" {
		t.Fatalf("davNodeMountsMode(nil) = %q, want offline", got)
	}
}
