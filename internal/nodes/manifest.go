package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// Manifest handling (SNP v0.2.0 §7, PR-11): declaration intake with JCS
// manifest_hash / operation_hash, JSON Schema compilation before approval,
// auto-approval of official std.* operations only inside the one-shot window
// opened by the pairing approval, hash-change reset to pending (approved_hash
// cleared) and the execution-time operation_hash check (NP_JOB502).

const (
	// MaxManifestBytes is the largest accepted PUT /node/v0/manifest body.
	MaxManifestBytes   int64 = 1 << 20
	maxManifestOPS           = 512
	maxManifestDocs          = 128
	maxManifestMounts        = 64
	maxManifestTargets       = 128
	maxDocBodyBytes          = 256 * 1024
	maxSchemaJSONBytes       = 64 * 1024
)

var (
	mountPattern    = regexp.MustCompile(`^/(?:[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)*)?$`)
	opNameRe        = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
	docIDRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	sha256HashRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	featureKeyRe    = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
	allowedRisk     = map[string]bool{"read": true, "write": true, "destructive": true}
	allowedPathType = map[string]bool{"windows": true, "posix": true, "virtual_root": true}
	allowedAccess   = map[string]bool{"ro": true, "rw": true}
	allowedDocFmt   = map[string]bool{"markdown": true, "text": true}
	standardResType = map[string]bool{"path": true, "process": true, "screen": true, "input": true, "clipboard": true, "device": true, "model": true, "network": true}
	limitKeys       = map[string]bool{"content_max_bytes": true, "chunk_max_bytes": true, "frame_max_bytes": true, "screenshot_max_bytes": true}
)

func manifestErr(detail string) *errors.Error { return errors.New("NP_TRN101").WithDetail(detail) }

// officialSchemaDefs is the shared $defs of the official operations.json
// (content_ref, manifest_mount, node_limits, ...) that std.* operation
// schemas reference with #/$defs/<name>.
func officialSchemaDefs() map[string]json.RawMessage { return snp.OfficialSchemaDefs() }

// ManifestMount is a validated mounts[] entry.
type ManifestMount struct {
	Mount            string   `json:"mount"`
	PathStyle        string   `json:"path_style"`
	CaseSensitive    bool     `json:"case_sensitive"`
	Access           string   `json:"access"`
	AllowedMime      []string `json:"allowed_mime,omitempty"`
	Backend          string   `json:"backend,omitempty"`
	MaxFileBytes     int64    `json:"max_file_bytes,omitempty"`
	SupportsIfMatch  bool     `json:"supports_if_match"`
	SupportsSymlinks bool     `json:"supports_symlinks"`
}

// ManifestOperation is a validated operations[] entry together with the JCS
// hash of the exact operation object as sent.
type ManifestOperation struct {
	Name             string
	Hash             string
	Risk             string
	Exclusive        string
	Idempotent       *bool
	Cancellable      *bool
	InputSchemaJSON  string
	OutputSchemaJSON string
	OfficialHash     string
}

// ManifestDoc is a validated docs[] entry.
type ManifestDoc struct {
	ID      string
	Title   string
	Format  string
	Content string
	Hash    string
}

// ParsedManifest is a validated manifest declaration.
type ParsedManifest struct {
	ManifestHash string
	Raw          string
	Mounts       []ManifestMount
	Features     map[string]bool
	Limits       map[string]int64
	Operations   []ManifestOperation
	Docs         []ManifestDoc
	Targets      int
}

// ManifestOperationStatus is one operations[] entry of the manifest status
// document returned by GET/PUT /node/v0/manifest.
type ManifestOperationStatus struct {
	Name   string `json:"name"`
	Hash   string `json:"hash"`
	Status string `json:"status"`
}

// ManifestDocStatus is one docs[] entry of the manifest status document.
type ManifestDocStatus struct {
	ID     string `json:"id"`
	Hash   string `json:"hash"`
	Status string `json:"status"`
}

// ManifestStatus is the GET/PUT /node/v0/manifest response.
type ManifestStatus struct {
	ManifestHash string                    `json:"manifest_hash"`
	Operations   []ManifestOperationStatus `json:"operations"`
	Docs         []ManifestDocStatus       `json:"docs"`
}

func derefBool(m map[string]any, key string) (bool, bool, *errors.Error) {
	v, ok := m[key]
	if !ok || v == nil {
		return false, false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, false, manifestErr(key + " must be a boolean")
	}
	return b, true, nil
}

func derefString(m map[string]any, key string) (string, bool, *errors.Error) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, manifestErr(key + " must be a string")
	}
	return s, true, nil
}

// validOperationName checks the SNP §1.5 naming rule: 3 prefixes only,
// lowercase [a-z0-9._-], no empty segments, <= 128 chars, x. needs >= 4
// segments.
func validOperationName(name string) bool {
	if name == "" || len(name) > 128 || !opNameRe.MatchString(name) {
		return false
	}
	parts := strings.Split(name, ".")
	switch parts[0] {
	case "std", "dev":
		return len(parts) >= 3
	case "x":
		return len(parts) >= 4
	}
	return false
}

func validFeatureKey(key string) bool {
	if key == "" || len(key) > 128 || !featureKeyRe.MatchString(key) {
		return false
	}
	parts := strings.Split(key, ".")
	switch parts[0] {
	case "std", "dev":
		return len(parts) >= 3
	case "x":
		return len(parts) >= 4
	}
	return false
}

// ParseManifest validates a PUT /node/v0/manifest body and computes the JCS
// hashes. Schema compilation happens here, before any approval decision.
func ParseManifest(raw []byte) (*ParsedManifest, *errors.Error) {
	if int64(len(raw)) > MaxManifestBytes {
		return nil, errors.New("NP_TRN103").WithDetail("manifest body is too large")
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") || !json.Valid([]byte(trimmed)) {
		return nil, manifestErr("manifest must be a JSON object")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &top); err != nil {
		return nil, manifestErr("manifest must be a JSON object")
	}
	mh, herr := snp.JCSHash([]byte(trimmed))
	if herr != nil {
		return nil, manifestErr("manifest cannot be canonicalized")
	}
	pm := &ParsedManifest{ManifestHash: mh, Raw: trimmed, Features: map[string]bool{}, Limits: map[string]int64{}}

	// ---- mounts
	if mraw, ok := top["mounts"]; ok {
		var arr []json.RawMessage
		if err := json.Unmarshal(mraw, &arr); err != nil {
			return nil, manifestErr("mounts must be an array")
		}
		if len(arr) > maxManifestMounts {
			return nil, manifestErr("too many mounts")
		}
		seen := map[string]bool{}
		for _, e := range arr {
			var m map[string]any
			dec := json.NewDecoder(strings.NewReader(string(e)))
			dec.UseNumber()
			if err := dec.Decode(&m); err != nil {
				return nil, manifestErr("each mount must be an object")
			}
			mount, ok, e2 := derefString(m, "mount")
			if e2 != nil {
				return nil, e2
			}
			if !ok || !mountPattern.MatchString(mount) {
				return nil, manifestErr("mount must match ^/(?:[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)*)?$")
			}
			if seen[mount] {
				return nil, manifestErr("duplicate mount " + mount)
			}
			seen[mount] = true
			style, ok, e2 := derefString(m, "path_style")
			if e2 != nil {
				return nil, e2
			}
			if !ok || !allowedPathType[style] {
				return nil, manifestErr("path_style must be windows, posix or virtual_root")
			}
			cs, hasCS, e2 := derefBool(m, "case_sensitive")
			if e2 != nil {
				return nil, e2
			}
			if !hasCS {
				return nil, manifestErr("case_sensitive is required")
			}
			access, ok, e2 := derefString(m, "access")
			if e2 != nil {
				return nil, e2
			}
			if !ok || !allowedAccess[access] {
				return nil, manifestErr("access must be ro or rw")
			}
			out := ManifestMount{Mount: mount, PathStyle: style, CaseSensitive: cs, Access: access, AllowedMime: []string{"*/*"}, Backend: "local"}
			if am, ok := m["allowed_mime"]; ok {
				var list []string
				b, _ := json.Marshal(am)
				if err := json.Unmarshal(b, &list); err != nil {
					return nil, manifestErr("allowed_mime must be an array of strings")
				}
				if len(list) > 64 {
					return nil, manifestErr("allowed_mime has too many entries")
				}
				for _, s := range list {
					if s == "" || len(s) > 128 || strings.ContainsAny(s, "\\ \"") {
						return nil, manifestErr("allowed_mime entry is invalid")
					}
				}
				if len(list) > 0 {
					out.AllowedMime = list
				}
			}
			if be, ok, e2 := derefString(m, "backend"); e2 != nil {
				return nil, e2
			} else if ok {
				if len(be) > 64 {
					return nil, manifestErr("backend is too long")
				}
				out.Backend = be
			}
			if mfb, ok := m["max_file_bytes"]; ok {
				n, ok := manifestInt(mfb)
				if !ok || n < 0 {
					return nil, manifestErr("max_file_bytes must be an integer >= 0")
				}
				out.MaxFileBytes = n
			}
			sim, _, e2 := derefBool(m, "supports_if_match")
			if e2 != nil {
				return nil, e2
			}
			sym, _, e2 := derefBool(m, "supports_symlinks")
			if e2 != nil {
				return nil, e2
			}
			out.SupportsIfMatch, out.SupportsSymlinks = sim, sym
			pm.Mounts = append(pm.Mounts, out)
		}
	}

	// ---- features
	if fraw, ok := top["features"]; ok {
		var fm map[string]any
		if err := json.Unmarshal(fraw, &fm); err != nil {
			return nil, manifestErr("features must be an object of booleans")
		}
		if len(fm) > 512 {
			return nil, manifestErr("features has too many entries")
		}
		for k, v := range fm {
			if !validFeatureKey(k) {
				return nil, manifestErr("feature key is invalid: " + k)
			}
			b, ok := v.(bool)
			if !ok {
				return nil, manifestErr("feature values must be booleans")
			}
			pm.Features[k] = b
		}
	}

	// ---- limits
	if lraw, ok := top["limits"]; ok {
		var lm map[string]any
		dec := json.NewDecoder(strings.NewReader(string(lraw)))
		dec.UseNumber()
		if err := dec.Decode(&lm); err != nil {
			return nil, manifestErr("limits must be an object of integers")
		}
		if len(lm) > 64 {
			return nil, manifestErr("limits has too many entries")
		}
		for k, v := range lm {
			if !limitKeys[k] && !validFeatureKey(k) {
				return nil, manifestErr("limit key is invalid: " + k)
			}
			n, ok := manifestInt(v)
			if !ok || n < 1 {
				return nil, manifestErr("limit values must be integers >= 1")
			}
			pm.Limits[k] = n
		}
	}

	// ---- targets (structural validation only; execution is PR-12)
	if traw, ok := top["targets"]; ok {
		var arr []json.RawMessage
		if err := json.Unmarshal(traw, &arr); err != nil {
			return nil, manifestErr("targets must be an array")
		}
		if len(arr) > maxManifestTargets {
			return nil, manifestErr("too many targets")
		}
		ids := map[string]bool{}
		mountSet := map[string]bool{}
		for _, m := range pm.Mounts {
			mountSet[m.Mount] = true
		}
		for _, e := range arr {
			var t map[string]any
			dec := json.NewDecoder(strings.NewReader(string(e)))
			dec.UseNumber()
			if err := dec.Decode(&t); err != nil {
				return nil, manifestErr("each target must be an object")
			}
			id, ok, e2 := derefString(t, "id")
			if e2 != nil {
				return nil, e2
			}
			if !ok || id == "" || len(id) > 128 || strings.ContainsAny(id, " \t\r\n") {
				return nil, manifestErr("target id is required")
			}
			if ids[id] {
				return nil, manifestErr("duplicate target id")
			}
			ids[id] = true
			if ops, ok := t["operations"]; ok {
				var list []string
				b, _ := json.Marshal(ops)
				if err := json.Unmarshal(b, &list); err != nil {
					return nil, manifestErr("target operations must be an array of patterns")
				}
				if len(list) > maxManifestOPS {
					return nil, manifestErr("target operations has too many entries")
				}
				for _, pat := range list {
					if pat == "" || len(pat) > 128 {
						return nil, manifestErr("target operation pattern is invalid")
					}
					base := strings.TrimSuffix(pat, "*")
					if strings.ContainsAny(base, "*?") || (base != "" && !strings.HasSuffix(base, ".") && !validOperationName(base)) {
						return nil, manifestErr("target operation pattern is invalid: " + pat)
					}
				}
			}
			if mts, ok := t["mounts"]; ok {
				var list []string
				b, _ := json.Marshal(mts)
				if err := json.Unmarshal(b, &list); err != nil {
					return nil, manifestErr("target mounts must be an array of mount values")
				}
				for _, mv := range list {
					if !mountSet[mv] {
						return nil, manifestErr("target mount is not declared in mounts[]: " + mv)
					}
				}
			}
			pm.Targets++
		}
	}

	// ---- operations
	official, oerr := snp.LoadOfficialOperations()
	if oerr != nil {
		return nil, errors.New("NP_SYS803").WithDetail("official operations catalog is unavailable")
	}
	if oraw, ok := top["operations"]; ok {
		var arr []json.RawMessage
		if err := json.Unmarshal(oraw, &arr); err != nil {
			return nil, manifestErr("operations must be an array")
		}
		if len(arr) > maxManifestOPS {
			return nil, manifestErr("too many operations")
		}
		seen := map[string]bool{}
		for _, e := range arr {
			es := strings.TrimSpace(string(e))
			var obj map[string]any
			dec := json.NewDecoder(strings.NewReader(es))
			dec.UseNumber()
			if err := dec.Decode(&obj); err != nil {
				return nil, manifestErr("each operation must be an object")
			}
			name, ok, e2 := derefString(obj, "name")
			if e2 != nil {
				return nil, e2
			}
			if !ok || !validOperationName(name) {
				return nil, manifestErr("operation name is invalid")
			}
			if seen[name] {
				return nil, manifestErr("duplicate operation " + name)
			}
			seen[name] = true
			op := ManifestOperation{Name: name}
			h, herr := snp.JCSHash([]byte(es))
			if herr != nil {
				return nil, manifestErr("operation cannot be canonicalized")
			}
			op.Hash = h
			if off, exists := official[name]; exists && strings.HasPrefix(name, "std.") {
				op.OfficialHash = off.Hash
			}
			if risk, ok, e2 := derefString(obj, "risk"); e2 != nil {
				return nil, e2
			} else if ok {
				if !allowedRisk[risk] {
					return nil, manifestErr("risk must be read, write or destructive")
				}
				op.Risk = risk
			}
			if excl, ok, e2 := derefString(obj, "exclusive"); e2 != nil {
				return nil, e2
			} else if ok && excl != "" {
				if !validFeatureKey(excl) {
					return nil, manifestErr("exclusive must be a 3-prefix lock group name")
				}
				op.Exclusive = excl
			}
			if b, has, e2 := derefBool(obj, "idempotent"); e2 != nil {
				return nil, e2
			} else if has {
				op.Idempotent = &b
			}
			if b, has, e2 := derefBool(obj, "cancellable"); e2 != nil {
				return nil, e2
			} else if has {
				op.Cancellable = &b
			}
			if inRaw, ok := obj["input_schema"]; ok {
				b, _ := json.Marshal(inRaw)
				if len(b) > maxSchemaJSONBytes {
					return nil, manifestErr("input_schema is too large")
				}
				if _, cerr := snp.CompileSchemaWithDefs(b, officialSchemaDefs()); cerr != nil {
					return nil, manifestErr("input_schema is not a valid JSON Schema: " + cerr.Error())
				}
				op.InputSchemaJSON = string(b)
			} else {
				return nil, manifestErr("input_schema is required")
			}
			if outRaw, ok := obj["output_schema"]; ok {
				b, _ := json.Marshal(outRaw)
				if len(b) > maxSchemaJSONBytes {
					return nil, manifestErr("output_schema is too large")
				}
				if _, cerr := snp.CompileSchemaWithDefs(b, officialSchemaDefs()); cerr != nil {
					return nil, manifestErr("output_schema is not a valid JSON Schema: " + cerr.Error())
				}
				op.OutputSchemaJSON = string(b)
			}
			if resRaw, ok := obj["resources"]; ok {
				var res []map[string]any
				b, _ := json.Marshal(resRaw)
				if err := json.Unmarshal(b, &res); err != nil {
					return nil, manifestErr("resources must be an array of {arg, type}")
				}
				if len(res) > 64 {
					return nil, manifestErr("too many resources")
				}
				for _, r := range res {
					arg, _ := r["arg"].(string)
					typ, _ := r["type"].(string)
					if arg == "" || len(arg) > 128 || typ == "" || len(typ) > 128 {
						return nil, manifestErr("resources entries need arg and type")
					}
					if !standardResType[typ] && !validFeatureKey(typ) {
						return nil, manifestErr("resource type is invalid: " + typ)
					}
				}
			}
			pm.Operations = append(pm.Operations, op)
		}
	}

	// ---- docs
	if draw, ok := top["docs"]; ok {
		var arr []json.RawMessage
		if err := json.Unmarshal(draw, &arr); err != nil {
			return nil, manifestErr("docs must be an array")
		}
		if len(arr) > maxManifestDocs {
			return nil, manifestErr("too many docs")
		}
		seen := map[string]bool{}
		for _, e := range arr {
			var d map[string]any
			dec := json.NewDecoder(strings.NewReader(string(e)))
			dec.UseNumber()
			if err := dec.Decode(&d); err != nil {
				return nil, manifestErr("each doc must be an object")
			}
			id, ok, e2 := derefString(d, "id")
			if e2 != nil {
				return nil, e2
			}
			if !ok || !docIDRe.MatchString(id) {
				return nil, manifestErr("doc id is invalid")
			}
			if seen[id] {
				return nil, manifestErr("duplicate doc id " + id)
			}
			seen[id] = true
			doc := ManifestDoc{ID: id, Format: "markdown"}
			if t, ok, e2 := derefString(d, "title"); e2 != nil {
				return nil, e2
			} else if ok {
				if len(t) > 200 {
					return nil, manifestErr("doc title is too long")
				}
				doc.Title = t
			}
			if f, ok, e2 := derefString(d, "format"); e2 != nil {
				return nil, e2
			} else if ok {
				if !allowedDocFmt[f] {
					return nil, manifestErr("doc format must be markdown or text")
				}
				doc.Format = f
			}
			content, ok, e2 := derefString(d, "content")
			if e2 != nil {
				return nil, e2
			}
			if !ok {
				return nil, manifestErr("doc content is required")
			}
			if len(content) > maxDocBodyBytes {
				return nil, manifestErr("doc content is too large")
			}
			doc.Content = content
			sum := sha256.Sum256([]byte(content))
			computed := "sha256:" + hex.EncodeToString(sum[:])
			doc.Hash = computed
			if h, ok, e2 := derefString(d, "hash"); e2 != nil {
				return nil, e2
			} else if ok {
				if !sha256HashRe.MatchString(h) {
					return nil, manifestErr("doc hash must be sha256:<64 hex>")
				}
				if h != computed {
					return nil, manifestErr("doc hash does not match the UTF-8 content bytes")
				}
			}
			pm.Docs = append(pm.Docs, doc)
		}
	}
	return pm, nil
}

// manifestInt reads an integer-valued JSON number.
func manifestInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		return 0, false
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

func docsJSONOf(docs []ManifestDoc) string {
	type entry struct {
		ID     string `json:"id"`
		Title  string `json:"title,omitempty"`
		Format string `json:"format,omitempty"`
		Hash   string `json:"hash"`
	}
	out := make([]entry, 0, len(docs))
	for _, d := range docs {
		out = append(out, entry{ID: d.ID, Title: d.Title, Format: d.Format, Hash: d.Hash})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// ManifestPut stores a declared manifest atomically and returns the approval
// status document (same shape as GET /node/v0/manifest).
func (s *Service) ManifestPut(ctx context.Context, nodeID string, raw []byte) (*ManifestStatus, *errors.Error) {
	pm, e := ParseManifest(raw)
	if e != nil {
		return nil, e
	}
	params := store.ManifestPutParams{
		NodeID: nodeID, ManifestHash: pm.ManifestHash, RawJSON: pm.Raw, DocsJSON: docsJSONOf(pm.Docs), Now: s.now().Unix(),
	}
	for _, m := range pm.Mounts {
		am, _ := json.Marshal(m.AllowedMime)
		params.Mounts = append(params.Mounts, store.NodeMount{
			Mount: m.Mount, PathStyle: m.PathStyle, CaseSensitive: m.CaseSensitive, Access: m.Access,
			AllowedMime: string(am), Backend: m.Backend, MaxFileBytes: m.MaxFileBytes,
			SupportsIfMatch: m.SupportsIfMatch, SupportsSymlinks: m.SupportsSymlinks,
		})
	}
	for _, op := range pm.Operations {
		params.Operations = append(params.Operations, store.ManifestOperationDecl{
			OpName: op.Name, OperationHash: op.Hash, Risk: op.Risk, ExclusiveGroup: op.Exclusive,
			Idempotent: op.Idempotent, Cancellable: op.Cancellable,
			InputSchemaJSON: op.InputSchemaJSON, OutputSchemaJSON: op.OutputSchemaJSON, OfficialHash: op.OfficialHash,
		})
	}
	for _, d := range pm.Docs {
		params.Docs = append(params.Docs, store.ManifestDocDecl{DocID: d.ID, Hash: d.Hash, Title: d.Title, Body: d.Content})
	}
	if err := s.st.NodeManifestPut(ctx, params); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, npErr("NP_AUT201", "node is not available")
		}
		return nil, npErr("NP_SYS803", "manifest persistence failed")
	}
	return s.ManifestStatus(ctx, nodeID)
}

// ManifestStatus returns the approval status document of the stored manifest.
func (s *Service) ManifestStatus(ctx context.Context, nodeID string) (*ManifestStatus, *errors.Error) {
	man, err := s.st.NodeManifestGet(ctx, nodeID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, npErr("NP_TRN106", "manifest has not been declared")
		}
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	ops, err := s.st.NodeOperationList(ctx, nodeID)
	if err != nil {
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	out := &ManifestStatus{ManifestHash: man.ManifestHash, Operations: []ManifestOperationStatus{}, Docs: []ManifestDocStatus{}}
	for _, o := range ops {
		out.Operations = append(out.Operations, ManifestOperationStatus{Name: o.OpName, Hash: o.OperationHash, Status: o.ApprovalStatus})
	}
	docs, err := s.st.NodeDocList(ctx, nodeID)
	if err != nil {
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	// Report the current declared hash per doc id with the status of that
	// exact (doc_id, hash) row.
	declared := map[string]string{}
	var declaredOrder []string
	if strings.TrimSpace(man.DocsJSON) != "" {
		var list []struct {
			ID   string `json:"id"`
			Hash string `json:"hash"`
		}
		if jerr := json.Unmarshal([]byte(man.DocsJSON), &list); jerr == nil {
			for _, d := range list {
				if _, ok := declared[d.ID]; !ok {
					declaredOrder = append(declaredOrder, d.ID)
				}
				declared[d.ID] = d.Hash
			}
		}
	}
	status := map[string]string{}
	for _, d := range docs {
		status[d.DocID+"\x00"+d.Hash] = d.ApprovalStatus
	}
	for _, id := range declaredOrder {
		h := declared[id]
		st := status[id+"\x00"+h]
		if st == "" {
			st = store.NodeOpPending
		}
		out.Docs = append(out.Docs, ManifestDocStatus{ID: id, Hash: h, Status: st})
	}
	return out, nil
}

// ManifestOperationView is one operations[] entry of the Console manifest
// view.
type ManifestOperationView struct {
	Name         string          `json:"name"`
	Hash         string          `json:"hash"`
	ApprovedHash string          `json:"approved_hash,omitempty"`
	Status       string          `json:"status"`
	Risk         string          `json:"risk,omitempty"`
	Exclusive    string          `json:"exclusive,omitempty"`
	Idempotent   *bool           `json:"idempotent,omitempty"`
	Cancellable  *bool           `json:"cancellable,omitempty"`
	InputSchema  json.RawMessage `json:"input_schema,omitempty"`
	ApprovedAt   int64           `json:"approved_at,omitempty"`
	ApprovedBy   string          `json:"approved_by,omitempty"`
	RejectedAt   int64           `json:"rejected_at,omitempty"`
	UpdatedAt    int64           `json:"updated_at"`
}

// rawInputSchema converts the stored input_schema_json into a JSON value for
// ManifestOperationView (nil when the stored text is not valid JSON).
func rawInputSchema(s string) json.RawMessage {
	if strings.TrimSpace(s) == "" || !json.Valid([]byte(s)) {
		return nil
	}
	return json.RawMessage(s)
}

// OperationCatalog returns the node's declared operations including their
// input_schema (used by the MCP node_ops tool). It answers CO_RES301 when the
// node does not exist.
func (s *Service) OperationCatalog(ctx context.Context, nodeID string) ([]ManifestOperationView, *errors.Error) {
	if _, err := s.st.NodeGet(ctx, nodeID); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node does not exist")
		}
		return nil, npErr("NP_SYS803", "node lookup failed")
	}
	ops, err := s.st.NodeOperationList(ctx, nodeID)
	if err != nil {
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	out := make([]ManifestOperationView, 0, len(ops))
	for _, o := range ops {
		out = append(out, ManifestOperationView{
			Name: o.OpName, Hash: o.OperationHash, ApprovedHash: o.ApprovedHash, Status: o.ApprovalStatus,
			Risk: o.Risk, Exclusive: o.ExclusiveGroup, Idempotent: o.Idempotent, Cancellable: o.Cancellable,
			InputSchema: rawInputSchema(o.InputSchemaJSON),
			ApprovedAt:  o.ApprovedAt, ApprovedBy: o.ApprovedBy, RejectedAt: o.RejectedAt, UpdatedAt: o.UpdatedAt,
		})
	}
	return out, nil
}

// ManifestDocView is one docs[] entry of the Console manifest view.
type ManifestDocView struct {
	DocID      string `json:"doc_id"`
	Hash       string `json:"hash"`
	Title      string `json:"title,omitempty"`
	Body       string `json:"body,omitempty"`
	Status     string `json:"status"`
	ApprovedAt int64  `json:"approved_at,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	UpdatedAt  int64  `json:"updated_at"`
}

// NodeManifestView is GET /console/v0/nodes/{id}/manifest.
type NodeManifestView struct {
	NodeID       string                  `json:"node_id"`
	ManifestHash string                  `json:"manifest_hash"`
	Manifest     json.RawMessage         `json:"manifest,omitempty"`
	Mounts       []ManifestMount         `json:"mounts"`
	Operations   []ManifestOperationView `json:"operations"`
	Docs         []ManifestDocView       `json:"docs"`
	UpdatedAt    int64                   `json:"updated_at"`
}

// ManifestView returns the declared manifest, its operations with approval
// status and the quarantined node docs.
func (s *Service) ManifestView(ctx context.Context, nodeID string) (*NodeManifestView, *errors.Error) {
	if _, err := s.st.NodeGet(ctx, nodeID); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node does not exist")
		}
		return nil, npErr("NP_SYS803", "node lookup failed")
	}
	man, err := s.st.NodeManifestGet(ctx, nodeID)
	if err != nil && !store.IsKind(err, store.KindNotFound) {
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	ops, err := s.st.NodeOperationList(ctx, nodeID)
	if err != nil {
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	docs, err := s.st.NodeDocList(ctx, nodeID)
	if err != nil {
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	mounts, err := s.st.NodeMountsList(ctx, nodeID)
	if err != nil {
		return nil, npErr("NP_SYS803", "manifest lookup failed")
	}
	v := &NodeManifestView{NodeID: nodeID, ManifestHash: man.ManifestHash, UpdatedAt: man.UpdatedAt, Operations: []ManifestOperationView{}, Docs: []ManifestDocView{}, Mounts: []ManifestMount{}}
	if strings.TrimSpace(man.RawJSON) != "" && json.Valid([]byte(man.RawJSON)) {
		v.Manifest = json.RawMessage(man.RawJSON)
	}
	for _, o := range ops {
		v.Operations = append(v.Operations, ManifestOperationView{
			Name: o.OpName, Hash: o.OperationHash, ApprovedHash: o.ApprovedHash, Status: o.ApprovalStatus,
			Risk: o.Risk, Exclusive: o.ExclusiveGroup, Idempotent: o.Idempotent, Cancellable: o.Cancellable,
			InputSchema: rawInputSchema(o.InputSchemaJSON),
			ApprovedAt:  o.ApprovedAt, ApprovedBy: o.ApprovedBy, RejectedAt: o.RejectedAt, UpdatedAt: o.UpdatedAt,
		})
	}
	for _, d := range docs {
		v.Docs = append(v.Docs, ManifestDocView{DocID: d.DocID, Hash: d.Hash, Title: d.Title, Body: d.Body, Status: d.ApprovalStatus, ApprovedAt: d.ApprovedAt, ApprovedBy: d.ApprovedBy, UpdatedAt: d.UpdatedAt})
	}
	for _, m := range mounts {
		var am []string
		if strings.TrimSpace(m.AllowedMime) != "" {
			_ = json.Unmarshal([]byte(m.AllowedMime), &am)
		}
		v.Mounts = append(v.Mounts, ManifestMount{Mount: m.Mount, PathStyle: m.PathStyle, CaseSensitive: m.CaseSensitive, Access: m.Access, AllowedMime: am, Backend: m.Backend, MaxFileBytes: m.MaxFileBytes, SupportsIfMatch: m.SupportsIfMatch, SupportsSymlinks: m.SupportsSymlinks})
	}
	return v, nil
}

// ApproveOperation records the human decision on a declared operation. Only
// approve=true binds approved_hash = operation_hash; anything else clears it.
// This is the only path (besides the pairing-approval window and a manifest
// PUT that changes the declaration) that writes node_operations approval
// state — startup never does.
func (s *Service) ApproveOperation(ctx context.Context, nodeID, opName, by string, approve bool, reason string) (*ManifestOperationView, *errors.Error) {
	if strings.TrimSpace(opName) == "" {
		return nil, errors.New("SV_REQ102").WithDetail("op is required")
	}
	o, err := s.st.NodeOperationDecide(ctx, nodeID, opName, by, approve, reason, s.now().Unix())
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("operation is not declared by the node")
		}
		return nil, npErr("NP_SYS803", "operation decision failed")
	}
	return &ManifestOperationView{
		Name: o.OpName, Hash: o.OperationHash, ApprovedHash: o.ApprovedHash, Status: o.ApprovalStatus,
		Risk: o.Risk, Exclusive: o.ExclusiveGroup, Idempotent: o.Idempotent, Cancellable: o.Cancellable,
		ApprovedAt: o.ApprovedAt, ApprovedBy: o.ApprovedBy, RejectedAt: o.RejectedAt, UpdatedAt: o.UpdatedAt,
	}, nil
}

// ApproveDoc records the human decision on one quarantined node doc version.
// The returned doc is the decided row (the caller promotes an approved doc
// into guides).
func (s *Service) ApproveDoc(ctx context.Context, nodeID, docID, hash, by string, approve bool) (*store.NodeDoc, *errors.Error) {
	if strings.TrimSpace(docID) == "" {
		return nil, errors.New("SV_REQ102").WithDetail("doc id is required")
	}
	d, err := s.st.NodeDocDecide(ctx, nodeID, docID, hash, by, approve, s.now().Unix())
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node doc is not declared by the node")
		}
		return nil, npErr("NP_SYS803", "doc decision failed")
	}
	return &d, nil
}

// CheckOperationExecution is the execution-time approval check (used by job
// delivery in PR-12 and the delivery-time authorization engine): the operation
// must be declared, approved, and the operation_hash the caller is about to
// run must equal the approved_hash of the declared manifest.
//
// A missing or unapproved operation is NP_AUT205 (layer grant). A caller hash
// that no longer matches the declaration — for example the old approved_hash
// carried by a job after the Node changed the definition and the approval
// fell back to pending — is NP_JOB502 (layer approval).
func (s *Service) CheckOperationExecution(ctx context.Context, nodeID, opName, operationHash string) *errors.Error {
	op, err := s.st.NodeOperationGet(ctx, nodeID, opName)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return errors.New("NP_AUT205").WithLayer(errors.LayerGrant).WithDetail("operation is not declared in the node manifest")
		}
		return npErr("NP_SYS803", "operation lookup failed")
	}
	staleHash := func() *errors.Error {
		return errors.New("NP_JOB502").WithLayer(errors.LayerApproval).WithDetail("operation_hash does not match the approved_hash of the declared manifest")
	}
	if operationHash != "" && operationHash != op.OperationHash {
		// The caller was created from an older declaration (including the old
		// approved_hash): the definition has changed since.
		return staleHash()
	}
	if op.ApprovalStatus != store.NodeOpApproved || op.ApprovedHash == "" {
		return errors.New("NP_AUT205").WithLayer(errors.LayerGrant).WithDetail("operation is not approved")
	}
	if op.ApprovedHash != op.OperationHash || (operationHash != "" && operationHash != op.ApprovedHash) {
		return staleHash()
	}
	return nil
}
