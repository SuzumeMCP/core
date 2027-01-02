// Package errors is the L0 typed error layer shared by every SuzumeMCP layer.
//
// The 146-code catalog (catalog.json, embedded in catalog.go) is the single
// source; Error is the typed value returned across layers and serialized in
// HTTP error responses.
//
// Dependencies: standard library only (plan §1.3 rule 5: internal/errors may
// depend on internal/platform and nothing else among internal packages).
package errors

import (
	stderrors "errors"
	"fmt"
)

// Layer values (docs/suzumemcp-errors-draft.md). Every catalog entry carries
// one of these ten layers; NP_AUT205 lists five candidate layers in priority
// order separated by "|" and is resolved to a single one by
// ResolveNPForbiddenLayer.
const (
	LayerDisabled    = "disabled"
	LayerStop        = "stop"
	LayerGrant       = "grant"
	LayerGuardrail   = "guardrail"
	LayerSign        = "sign"
	LayerApproval    = "approval"
	LayerRateLimit   = "rate_limit"
	LayerQuotaNode   = "quota_node"
	LayerQuotaServer = "quota_server"
	LayerProtocol    = "protocol"
)

// AllLayers returns the ten layer values in the canonical catalog order.
func AllLayers() []string {
	return []string{
		LayerDisabled,
		LayerStop,
		LayerGrant,
		LayerGuardrail,
		LayerSign,
		LayerApproval,
		LayerRateLimit,
		LayerQuotaNode,
		LayerQuotaServer,
		LayerProtocol,
	}
}

// Error is the typed error value returned across layers. Its JSON shape is the
// response error object defined by the plan §1.4:
//
//	{code, name, layer, http_status, retryable, detail?, location?}
//
// Detail and Location must never carry secret values (only key names, fixed
// reasons, numeric bounds and non-secret identifiers).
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
	// ServerTime carries the RFC 3339 UTC server clock on SNP NP_AUT204
	// CLOCK_SKEW responses (SNP v0.2.0 §4: "Out of range returns 401 AUT204
	// (CLOCK_SKEW) with server_time in the error object").
	ServerTime string `json:"server_time,omitempty"`
	// LastSeq carries the Server's last contiguous event seq on NP_JOB501
	// SEQUENCE_GAP responses (SNP v0.2.0 §8: "Error object includes last_seq").
	LastSeq *int64 `json:"last_seq,omitempty"`
	// SupportedVersions carries the SNP wire versions the Server accepts on
	// NP_TRN105 UNSUPPORTED_VERSION responses (SNP v0.2.0 §3/§11: "The error
	// object includes supported_versions[]").
	SupportedVersions []string `json:"supported_versions,omitempty"`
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

// WithServerTime returns a copy of e with ServerTime replaced (NP_AUT204
// CLOCK_SKEW carries the RFC 3339 UTC server clock).
func (e *Error) WithServerTime(rfc3339 string) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.ServerTime = rfc3339
	return &cp
}

// WithLayer returns a copy of e with Layer replaced. It is used with
// ResolveNPForbiddenLayer to record the single resolved layer of NP_AUT205.
func (e *Error) WithLayer(layer string) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Layer = layer
	return &cp
}

// WithLastSeq returns a copy of e carrying last_seq (NP_JOB501).
func (e *Error) WithLastSeq(seq int64) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	v := seq
	cp.LastSeq = &v
	return &cp
}

// WithSupportedVersions returns a copy of e carrying supported_versions
// (NP_TRN105 UNSUPPORTED_VERSION).
func (e *Error) WithSupportedVersions(versions ...string) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.SupportedVersions = append([]string(nil), versions...)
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
