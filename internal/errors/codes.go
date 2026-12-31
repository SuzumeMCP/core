package errors

// The CO_CFG101 INVALID_CONFIG definition introduced in PR-02 is kept as thin
// wrappers over the embedded 146-code catalog.json (PR-04 single source), so the
// signature and the resulting values do not change for internal/config.
const (
	// CodeInvalidConfig is CO_CFG101 INVALID_CONFIG (HTTP 400, layer protocol).
	// Raised by the configuration loader for unknown keys, type mismatches,
	// out-of-range values and every other invalid configuration value.
	CodeInvalidConfig = "CO_CFG101"
	// NameInvalidConfig is the catalog name of CO_CFG101.
	NameInvalidConfig = "INVALID_CONFIG"
)

// NewInvalidConfig builds the CO_CFG101 INVALID_CONFIG error with detail.
// Callers must never pass secret values into detail (only key names, fixed
// reasons and numeric bounds).
func NewInvalidConfig(detail string) *Error {
	return New(CodeInvalidConfig).WithDetail(detail)
}
