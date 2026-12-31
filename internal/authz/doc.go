// Package authz is the L2 authorization engine and the single authorization
// decision Evaluate(ctx, Request) Decision. Priority:
// disabled / stops / signs > guardrails > grants > default deny. It also
// owns path_mode normalisation, $suzume_ref re-evaluation, delivery-time
// re-evaluation, and the unique NP_AUT205 layer determination.
//
// Dependencies: store, snp, platform (L0-L1).
// PR-01 registers the package layout only; the implementation lands in PR-11.
package authz
