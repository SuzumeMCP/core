package errors

import (
	"encoding/json"
	"strings"
)

// SNP v0.2.0 §11 wire error envelope.
//
// The /node/v0 entry is the SNP boundary: its HTTP error responses carry the
// SNP v0.2.0 §11 error envelope
//
//	{"error":{"code":"AUT204","name":"CLOCK_SKEW","retryable":true,"server_time":"..."}}
//
// with the bare SNP code (no internal "NP_" namespace prefix) and the
// error_object members of protocol.json wire_schemas.$defs.error_object:
// required code, name, retryable plus the optional detail, location,
// server_time, last_seq and supported_versions. The flat Server error object
// (code, name, layer, http_status, retryable, detail, location) stays
// unchanged for every other entry (Console / MCP / API / Board / share / DAV).

// SNPErrorLocation is the optional location object of the SNP v0.2.0 §11
// error envelope (protocol.json $defs/error_object location). All members are
// optional.
type SNPErrorLocation struct {
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
	Field  string `json:"field,omitempty"`
}

// SNPErrorObject is the inner error object of the SNP v0.2.0 §11 envelope
// (protocol.json wire_schemas.$defs.error_object).
type SNPErrorObject struct {
	Code              string            `json:"code"`
	Name              string            `json:"name"`
	Retryable         bool              `json:"retryable"`
	Detail            string            `json:"detail,omitempty"`
	Location          *SNPErrorLocation `json:"location,omitempty"`
	ServerTime        string            `json:"server_time,omitempty"`
	LastSeq           *int64            `json:"last_seq,omitempty"`
	SupportedVersions []string          `json:"supported_versions,omitempty"`
}

// SNPErrorEnvelope is the SNP v0.2.0 §11 wire error envelope
// (protocol.json wire_schemas.$defs.error_envelope).
type SNPErrorEnvelope struct {
	Error SNPErrorObject `json:"error"`
}

// SNPCode returns the SNP wire error code without the internal "NP_" namespace
// prefix ("NP_AUT201" → "AUT201"). Codes of other namespaces are returned
// unchanged.
func SNPCode(code string) string {
	return strings.TrimPrefix(code, "NP_")
}

// SNPEnvelope converts e to the SNP v0.2.0 §11 wire error envelope. A nil e is
// answered with NP_SYS803 INTERNAL_ERROR. The internal layer and http_status
// extension fields are not part of the SNP error object and are omitted.
func SNPEnvelope(e *Error) SNPErrorEnvelope {
	if e == nil {
		e = New("NP_SYS803")
	}
	out := SNPErrorEnvelope{Error: SNPErrorObject{
		Code:              SNPCode(e.Code),
		Name:              e.Name,
		Retryable:         e.Retryable,
		Detail:            e.Detail,
		ServerTime:        e.ServerTime,
		LastSeq:           e.LastSeq,
		SupportedVersions: append([]string(nil), e.SupportedVersions...),
	}}
	if len(out.Error.SupportedVersions) == 0 {
		out.Error.SupportedVersions = nil
	}
	if e.Location != "" {
		out.Error.Location = &SNPErrorLocation{Field: e.Location}
	}
	return out
}

// MarshalSNPEnvelope marshals SNPEnvelope(e) and appends the trailing newline
// used by every JSON response of the server.
func MarshalSNPEnvelope(e *Error) ([]byte, error) {
	b, err := json.Marshal(SNPEnvelope(e))
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
