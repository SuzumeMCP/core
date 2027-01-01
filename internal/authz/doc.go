// Package authz is the L2 authorization engine and the single authorization
// decision Evaluate(ctx, Request) Decision. Priority:
// disabled / stops / signs > guardrails (deny_paths, command_rules) > grants
// (deepest pattern first; deny > approve > allow) > default deny. It also
// owns path_mode normalisation, the case_sensitive-driven matching, the
// symlink real-path re-evaluation hook, $suzume_ref resolution re-evaluation,
// the delivery-time re-evaluation API and the unique NP_AUT205 layer
// determination (disabled -> stop -> sign -> guardrail -> grant; approval is
// never a NP_AUT205 layer).
//
// Dependencies: store, snp, platform, errors (L0-L1).
package authz
