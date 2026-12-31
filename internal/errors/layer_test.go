package errors

import (
	"strings"
	"testing"
)

func TestNPForbiddenLayerOrder(t *testing.T) {
	got := NPForbiddenLayerOrder()
	want := []string{"disabled", "stop", "sign", "guardrail", "grant"}
	if !equalStrings(got, want) {
		t.Fatalf("NPForbiddenLayerOrder() = %v, want %v", got, want)
	}
	for _, l := range got {
		if l == LayerApproval {
			t.Fatal("approval must never be an NP_AUT205 layer candidate")
		}
	}
	// The returned slice is a copy.
	got[0] = "mutated"
	if again := NPForbiddenLayerOrder(); again[0] != "disabled" {
		t.Error("NPForbiddenLayerOrder returned shared state")
	}
	// The catalog's NP_AUT205 layer matches the priority order exactly.
	e := New("NP_AUT205")
	if e.Layer != strings.Join(want, "|") {
		t.Errorf("NP_AUT205 catalog layer = %q, want %q", e.Layer, strings.Join(want, "|"))
	}
}

func TestResolveNPForbiddenLayerPriority(t *testing.T) {
	order := NPForbiddenLayerOrder()
	// Every non-empty subset resolves to its highest-priority member; every
	// ordering of the inputs resolves to the same layer.
	for mask := 1; mask < (1 << len(order)); mask++ {
		var causes []string
		want := ""
		for i, l := range order {
			if mask&(1<<i) != 0 {
				causes = append(causes, l)
				if want == "" {
					want = l
				}
			}
		}
		if got := ResolveNPForbiddenLayer(causes...); got != want {
			t.Errorf("ResolveNPForbiddenLayer(%v) = %q, want %q", causes, got, want)
		}
		// Reversed order gives the same result (total order, input-independent).
		rev := make([]string, len(causes))
		for i := range causes {
			rev[len(causes)-1-i] = causes[i]
		}
		if got := ResolveNPForbiddenLayer(rev...); got != want {
			t.Errorf("ResolveNPForbiddenLayer(reversed %v) = %q, want %q", rev, got, want)
		}
	}
	// Explicit spot checks of the priority chain.
	spot := []struct {
		causes []string
		want   string
	}{
		{[]string{"grant"}, "grant"},
		{[]string{"guardrail", "grant"}, "guardrail"},
		{[]string{"sign", "guardrail", "grant"}, "sign"},
		{[]string{"stop", "sign", "guardrail", "grant"}, "stop"},
		{[]string{"disabled", "stop", "sign", "guardrail", "grant"}, "disabled"},
		{[]string{"grant", "guardrail", "sign", "stop", "disabled"}, "disabled"},
	}
	for _, sp := range spot {
		if got := ResolveNPForbiddenLayer(sp.causes...); got != sp.want {
			t.Errorf("ResolveNPForbiddenLayer(%v) = %q, want %q", sp.causes, got, sp.want)
		}
	}
}

func TestResolveNPForbiddenLayerApprovalNeverUsed(t *testing.T) {
	// approval never wins, alone or together with any other cause.
	if got := ResolveNPForbiddenLayer("approval"); got == LayerApproval || got != LayerGrant {
		t.Errorf("ResolveNPForbiddenLayer(approval) = %q, want grant", got)
	}
	if got := ResolveNPForbiddenLayer("approval", "guardrail"); got != "guardrail" {
		t.Errorf("ResolveNPForbiddenLayer(approval, guardrail) = %q, want guardrail", got)
	}
	if got := ResolveNPForbiddenLayer("approval", "grant"); got != "grant" {
		t.Errorf("ResolveNPForbiddenLayer(approval, grant) = %q, want grant", got)
	}
	order := NPForbiddenLayerOrder()
	for mask := 0; mask < (1 << len(order)); mask++ {
		causes := []string{"approval"}
		for i, l := range order {
			if mask&(1<<i) != 0 {
				causes = append(causes, l)
			}
		}
		// Expected is the first layer in order present, else grant.
		want := "grant"
		for _, l := range order {
			if containsCause(causes, l) {
				want = l
				break
			}
		}
		got := ResolveNPForbiddenLayer(causes...)
		if got == LayerApproval {
			t.Errorf("ResolveNPForbiddenLayer(%v) returned approval", causes)
		}
		if got != want {
			t.Errorf("ResolveNPForbiddenLayer(%v) = %q, want %q", causes, got, want)
		}
	}
}

func containsCause(causes []string, want string) bool {
	for _, c := range causes {
		if c == want {
			return true
		}
	}
	return false
}

func TestResolveNPForbiddenLayerUnknownSafe(t *testing.T) {
	// Unknown causes are neither rejected (no panic/error) nor returned as a
	// layer: they count as a denial and resolve to default-deny grant when no
	// known cause applies.
	if got := ResolveNPForbiddenLayer(); got != "grant" {
		t.Errorf("ResolveNPForbiddenLayer() = %q, want grant", got)
	}
	for _, unknown := range []string{"weird", "unknown_layer", "DISABLED", "protocol", "rate_limit", "quota_node", "", "granted"} {
		got := ResolveNPForbiddenLayer(unknown)
		if got != "grant" {
			t.Errorf("ResolveNPForbiddenLayer(%q) = %q, want grant", unknown, got)
		}
		if got := ResolveNPForbiddenLayer(unknown, "disabled"); got != "disabled" {
			t.Errorf("ResolveNPForbiddenLayer(%q, disabled) = %q, want disabled", unknown, got)
		}
		if got := ResolveNPForbiddenLayer(unknown, "sign"); got != "sign" {
			t.Errorf("ResolveNPForbiddenLayer(%q, sign) = %q, want sign", unknown, got)
		}
	}
	// Known lower-priority cause still beats an unknown cause only when the
	// known cause is present; unknown alone stays grant.
	if got := ResolveNPForbiddenLayer("unknown", "grant"); got != "grant" {
		t.Errorf("ResolveNPForbiddenLayer(unknown, grant) = %q, want grant", got)
	}
	if got := ResolveNPForbiddenLayer("unknown", "approval", "stop"); got != "stop" {
		t.Errorf("ResolveNPForbiddenLayer(unknown, approval, stop) = %q, want stop", got)
	}
}
