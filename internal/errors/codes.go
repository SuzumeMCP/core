package errors

// Minimal catalog entries available from PR-02. PR-04 embeds the full 146-code
// catalog.json as the single source and keeps these constructors as thin
// wrappers over it.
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
	return &Error{
		Code:       CodeInvalidConfig,
		Name:       NameInvalidConfig,
		Layer:      LayerProtocol,
		HTTPStatus: 400,
		Retryable:  false,
		Detail:     detail,
	}
}
