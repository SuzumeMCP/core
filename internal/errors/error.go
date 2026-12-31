// Package errors is the L0 typed error layer shared by every SuzumeMCP layer.
//
// PR-02 introduces the minimal typed foundation needed by the configuration
// loader: the typed Error value (code, name, layer, http_status, retryable,
// detail, location) and the CO_CFG101 INVALID_CONFIG definition. PR-04 replaces
// the hand-written catalog entries with the embedded 146-code single source
// (catalog.json), the HTTP/JSON-RPC converters and the public JSON generator.
//
// Dependencies: standard library only (plan §1.3 rule 5: internal/errors may
// depend on internal/platform and nothing else among internal packages).
package errors

import (
	stderrors "errors"
	"fmt"
)

// Layer values (docs/suzumemcp-errors-draft.md). Only the layers used by the
// minimal PR-02 foundation are declared here; PR-04 completes the set.
const (
	LayerProtocol = "protocol"
	LayerDisabled = "disabled"
)

// Error is the typed error value returned across layers. Its JSON shape is the
// response error object defined by the plan §1.4:
//
//	{code, name, layer, http_status, retryable, detail?, location?}
//
// Mutating helpers return a copy so a package-level sentinel can never be
// changed by a caller.
type Error struct {
	Code       string `json:"code"`
	Name       string `json:"name"`
	Layer      string `json:"layer,omitempty"`
	HTTPStatus int    `json:"http_status"`
	Retryable  bool   `json:"retryable"`
	Detail     string `json:"detail,omitempty"`
	Location   string `json:"location,omitempty"`
}

// Error implements the error interface. The code is part of the text so a
// caller that only logs err.Error() still records which catalog entry failed.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s %s: %s", e.Code, e.Name, e.Detail)
	}
	return fmt.Sprintf("%s %s", e.Code, e.Name)
}

// WithDetail returns a copy of e with Detail replaced.
func (e *Error) WithDetail(detail string) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Detail = detail
	return &cp
}

// WithLocation returns a copy of e with Location replaced.
func (e *Error) WithLocation(location string) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Location = location
	return &cp
}

// As extracts a typed *Error from err's chain.
func As(err error) (*Error, bool) {
	var e *Error
	if stderrors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// IsCode reports whether err's chain carries a typed Error with the given code.
func IsCode(err error, code string) bool {
	e, ok := As(err)
	return ok && e.Code == code
}
