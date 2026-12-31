package errors

// npForbiddenLayerOrder is the fixed priority order used to resolve the single
// `layer` recorded for NP_AUT205 FORBIDDEN. `approval` is intentionally absent:
// an approval wait is not an error (status "pending") and a denial is
// SV_APR201, never NP_AUT205.
var npForbiddenLayerOrder = [...]string{
	LayerDisabled,
	LayerStop,
	LayerSign,
	LayerGuardrail,
	LayerGrant,
}

// NPForbiddenLayerOrder returns the NP_AUT205 layer priority order:
// disabled → stop → sign → guardrail → grant. The result is a copy.
func NPForbiddenLayerOrder() []string {
	return append([]string(nil), npForbiddenLayerOrder[:]...)
}

// ResolveNPForbiddenLayer resolves the single `layer` to record for NP_AUT205
// FORBIDDEN from the causes that apply to a denial.
//
// The first matching cause in NPForbiddenLayerOrder wins:
// disabled > stop > sign > guardrail > grant.
//
// "approval" is never returned for NP_AUT205 and does not win any slot. Unknown
// causes are handled safely: they are not an error and not dropped — any denial
// is still a denial — so when only unknown causes (or "approval", or no cause
// at all) are given, the result is the default-deny layer, grant.
func ResolveNPForbiddenLayer(causes ...string) string {
	bestRank := len(npForbiddenLayerOrder) // unset
	best := ""
	for _, cause := range causes {
		if cause == LayerApproval {
			continue
		}
		for rank, layer := range npForbiddenLayerOrder {
			if cause == layer && rank < bestRank {
				bestRank = rank
				best = layer
			}
		}
	}
	if best != "" {
		return best
	}
	return LayerGrant
}
