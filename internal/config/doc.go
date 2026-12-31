// Package config is the L0 configuration loader: config.toml parsing with
// unknown-key rejection (CO_CFG101), flag > environment > file > default
// precedence, value validation, the experimental.enabled two-stage feature
// gate, and the runtime FeatureView that is the single source of truth for
// whether a feature is enabled.
//
// Dependencies: platform, errors (L0).
// PR-01 registers the package layout only; the implementation lands in PR-02.
package config
