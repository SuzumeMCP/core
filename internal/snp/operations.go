package snp

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// OfficialOperations is the official operation catalog parsed from the
// embedded operations.json (PR-11, plan §1.5 #1).
//
// operation_hash and manifest_hash are defined by SNP v0.2.0 §14 as
// "sha256:" + lowercase hex(SHA-256(RFC 8785 JCS(exact object as sent))) — no
// default injection and no stripping of unknown fields. The official
// definition hash of an operation is therefore the JCS hash of the exact
// object in operations.json; a manifest operation is auto-approvable only
// when its own JCS hash equals it byte for byte.
type OfficialOperation struct {
	Name   string
	Status string
	Hash   string // "sha256:" + hex(SHA-256(JCS(object)))
	Raw    json.RawMessage
}

type officialOpsFile struct {
	Defs       map[string]json.RawMessage `json:"$defs"`
	Operations []json.RawMessage          `json:"operations"`
}

var (
	officialDefsOnce sync.Once
	officialDefs     map[string]json.RawMessage
)

// OfficialSchemaDefs returns a copy of the operations.json top-level $defs
// (shared schema fragments such as content_ref, manifest_mount, node_limits)
// that official std.* operation schemas reference as #/$defs/<name>. They are
// passed as external definitions to CompileSchemaWithDefs when compiling an
// operation schema.
func OfficialSchemaDefs() map[string]json.RawMessage {
	officialDefsOnce.Do(func() {
		officialDefs = map[string]json.RawMessage{}
		if _, err := LoadOfficialOperations(); err != nil {
			return
		}
		raw, err := bundleFilesFS.ReadFile(dirBundle + fileOperations)
		if err != nil {
			return
		}
		var f struct {
			Defs map[string]json.RawMessage `json:"$defs"`
		}
		if json.Unmarshal(raw, &f) == nil {
			for k, v := range f.Defs {
				officialDefs[k] = append(json.RawMessage(nil), v...)
			}
		}
	})
	out := make(map[string]json.RawMessage, len(officialDefs))
	for k, v := range officialDefs {
		out[k] = v
	}
	return out
}

var (
	officialOpsOnce sync.Once
	officialOps     map[string]OfficialOperation
	officialOpsErr  error
)

// ErrOfficialOperations means the embedded operations.json cannot be read.
var ErrOfficialOperations = errors.New("snp: embedded operations.json is unreadable")

// LoadOfficialOperations parses the embedded operations.json once and returns
// the official operations keyed by name with their JCS definition hashes.
func LoadOfficialOperations() (map[string]OfficialOperation, error) {
	officialOpsOnce.Do(func() {
		officialOps, officialOpsErr = parseOfficialOperations()
	})
	if officialOpsErr != nil {
		return nil, officialOpsErr
	}
	out := make(map[string]OfficialOperation, len(officialOps))
	for k, v := range officialOps {
		out[k] = v
	}
	return out, nil
}

func parseOfficialOperations() (map[string]OfficialOperation, error) {
	raw, err := bundleFilesFS.ReadFile(dirBundle + fileOperations)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOfficialOperations, err)
	}
	var f officialOpsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOfficialOperations, err)
	}
	out := make(map[string]OfficialOperation, len(f.Operations))
	for _, obj := range f.Operations {
		var head struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(obj, &head); err != nil || head.Name == "" {
			return nil, fmt.Errorf("%w: operation entry without a name", ErrOfficialOperations)
		}
		h, herr := JCSHash(obj)
		if herr != nil {
			return nil, fmt.Errorf("%w: %v", ErrOfficialOperations, herr)
		}
		out[head.Name] = OfficialOperation{Name: head.Name, Status: head.Status, Hash: h, Raw: append(json.RawMessage(nil), obj...)}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no operations", ErrOfficialOperations)
	}
	return out, nil
}

// JCSHash returns "sha256:" + lowercase hex(SHA-256(RFC 8785 JCS(raw JSON))).
func JCSHash(raw []byte) (string, error) {
	canonical, err := JCSFromJSON(raw)
	if err != nil {
		return "", err
	}
	return "sha256:" + SHA256Hex(canonical), nil
}
