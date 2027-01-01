package files

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Ref scheme prefixes allowed in a $suzume_ref value. Every other scheme
// (http://, https://, file://, ftp://, data:, ...) is rejected.
const (
	RefSchemeCAS  = "cas"
	RefSchemeNode = "node"
)

// RefResolveInput is the input of ResolveRefs.
type RefResolveInput struct {
	PrincipalID string
	// Operation is the calling operation (e.g. file_write, std.fs.read).
	Operation string
	// Refs are the $suzume_ref values to resolve.
	Refs []string
	// MaxTotalBytes caps the summed size of resolved CAS blobs (0 = default
	// storage_max_bytes).
	MaxTotalBytes int64
}

// ResolvedRef is a resolved $suzume_ref.
type ResolvedRef struct {
	Ref      string `json:"$suzume_ref"`
	Scheme   string `json:"scheme"`
	SHA256   string `json:"sha256,omitempty"`
	Size     int64  `json:"size,omitempty"`
	NodeID   string `json:"node_id,omitempty"`
	Path     string `json:"path,omitempty"`
	FullPath string `json:"full_path,omitempty"`
	PathMode string `json:"path_mode,omitempty"`
}

// maxRefDepth bounds nested $suzume_ref objects.
const maxRefDepth = 8

// IsStringExpansionOperation reports whether op is a string-expansion tool
// (command_run and the shell/proc operations): $suzume_ref expansion is
// refused for them because the referenced bytes would be spliced into a
// command string.
func IsStringExpansionOperation(op string) bool {
	o := strings.ToLower(strings.TrimSpace(op))
	if o == "" {
		return false
	}
	if strings.Contains(o, "command") || strings.Contains(o, "shell") || strings.Contains(o, ".proc.") {
		return true
	}
	switch o {
	case "command_run", "std.shell.exec", "std.proc.run", "std.proc.spawn", "node_call":
		return true
	}
	return false
}

// ResolveRefs resolves $suzume_ref values for the calling principal.
//
// Only cas:<sha256> and node://<node_id>/... are allowed. Resolution
// re-evaluates the caller's grants / guardrails / stops through the single
// authorization engine (authz.Engine.Evaluate), so a stop, a deny_path
// guardrail or a missing grant rejects the reference even if the caller was
// previously allowed. Cross-node node:// references therefore need an explicit
// allow grant for the target path. command_run (and other string-expansion
// operations) never expand $suzume_ref.
func (s *Service) ResolveRefs(ctx context.Context, in RefResolveInput) ([]ResolvedRef, *errors.Error) {
	if len(in.Refs) == 0 {
		return []ResolvedRef{}, nil
	}
	if len(in.Refs) > 64 {
		return nil, errCode("SV_REQ102", "too many $suzume_ref values")
	}
	if IsStringExpansionOperation(in.Operation) {
		return nil, errCode("SV_REQ102", "$suzume_ref cannot be expanded for command_run or string-expansion operations")
	}
	return s.resolveList(ctx, in)
}

// ResolveRefJSON resolves every $suzume_ref object nested inside a JSON
// document. It rejects string-expansion operations, nesting deeper than
// maxRefDepth and cyclic references (the same ref re-entered on one nesting
// path).
func (s *Service) ResolveRefJSON(ctx context.Context, principalID, operation string, raw json.RawMessage, maxTotalBytes int64) ([]ResolvedRef, *errors.Error) {
	if IsStringExpansionOperation(operation) && bytes.Contains(raw, []byte("$suzume_ref")) {
		return nil, errCode("SV_REQ102", "$suzume_ref cannot be expanded for command_run or string-expansion operations")
	}
	var refs []string
	stack := map[string]bool{}
	var walk func(v any, depth int) *errors.Error
	walk = func(v any, depth int) *errors.Error {
		if depth > maxRefDepth {
			return errCode("SV_REQ102", "$suzume_ref nesting depth exceeded")
		}
		switch x := v.(type) {
		case map[string]any:
			if rv, ok := x["$suzume_ref"]; ok {
				ref, ok := rv.(string)
				if !ok || strings.TrimSpace(ref) == "" {
					return errCode("SV_REQ102", "$suzume_ref must be a non-empty string")
				}
				if stack[ref] {
					return errCode("SV_REQ102", "cyclic $suzume_ref detected")
				}
				stack[ref] = true
				refs = append(refs, ref)
				// Also walk sibling values for nested references.
				for k, sv := range x {
					if k == "$suzume_ref" {
						continue
					}
					if e := walk(sv, depth+1); e != nil {
						delete(stack, ref)
						return e
					}
				}
				delete(stack, ref)
				return nil
			}
			for _, sv := range x {
				if e := walk(sv, depth+1); e != nil {
					return e
				}
			}
		case []any:
			for _, sv := range x {
				if e := walk(sv, depth+1); e != nil {
					return e
				}
			}
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, errCode("SV_REQ102", "arguments are not valid JSON")
	}
	if e := walk(doc, 0); e != nil {
		return nil, e
	}
	if len(refs) == 0 {
		return []ResolvedRef{}, nil
	}
	return s.resolveList(ctx, RefResolveInput{
		PrincipalID: principalID, Operation: operation, Refs: refs, MaxTotalBytes: maxTotalBytes,
	})
}

func (s *Service) resolveList(ctx context.Context, in RefResolveInput) ([]ResolvedRef, *errors.Error) {
	sett := s.settings(ctx)
	maxTotal := in.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = sett.StorageMaxBytes
	}
	out := make([]ResolvedRef, 0, len(in.Refs))
	var total int64
	for _, raw := range in.Refs {
		ref, e := s.resolveOne(ctx, in.PrincipalID, in.Operation, raw)
		if e != nil {
			return nil, e
		}
		if ref.Scheme == RefSchemeCAS {
			if ref.Size < 0 || total > maxTotal-ref.Size {
				return nil, errCode("SV_REQ102", "$suzume_ref total size exceeds the limit")
			}
			total += ref.Size
		}
		out = append(out, ref)
	}
	return out, nil
}

func (s *Service) resolveOne(ctx context.Context, principalID, operation, raw string) (ResolvedRef, *errors.Error) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return ResolvedRef{}, errCode("SV_REQ102", "$suzume_ref is empty")
	}
	if len(ref) > maxPathBytes {
		return ResolvedRef{}, errCode("SV_REQ102", "$suzume_ref is too long")
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f {
			return ResolvedRef{}, errCode("SV_REQ102", "$suzume_ref contains a control character")
		}
	}
	op := strings.TrimSpace(operation)
	if op == "" {
		op = "std.fs.read"
	}
	switch {
	case strings.HasPrefix(ref, RefSchemeCAS+":"):
		sha := strings.TrimPrefix(ref, RefSchemeCAS+":")
		if !validSHA256Hex(sha) {
			return ResolvedRef{}, errCode("SV_REQ102", "cas: $suzume_ref requires a 64-character lowercase hex sha256")
		}
		// Re-evaluate the caller's policy for the referenced CAS blob.
		dec := s.authz.Evaluate(ctx, authz.Request{
			Surface:     authz.SurfaceServer,
			PrincipalID: principalID,
			Operation:   op,
			Resource:    "server_file.read",
			Path:        "/server/cas/" + sha,
			PathMode:    authz.PathModePOSIX,
		})
		if !dec.Allowed {
			return ResolvedRef{}, refDenied(dec)
		}
		var size int64
		foundBlob := false
		txe := s.withTx(ctx, func(tx *store.DomainTx) error {
			b, found, err := txBlobGet(ctx, tx, sha)
			if err != nil {
				return internalErr("files: blob lookup failed")
			}
			if found {
				size = b.Size
				foundBlob = true
			}
			return nil
		})
		if txe != nil {
			return ResolvedRef{}, txe
		}
		if !foundBlob {
			return ResolvedRef{}, errCode("SV_FIL301", "referenced blob does not exist")
		}
		return ResolvedRef{Ref: ref, Scheme: RefSchemeCAS, SHA256: sha, Size: size}, nil
	case strings.HasPrefix(ref, RefSchemeNode+"://"):
		rest := strings.TrimPrefix(ref, RefSchemeNode+"://")
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 {
			return ResolvedRef{}, errCode("SV_REQ102", "node:// $suzume_ref requires node://<node_id>/<path>")
		}
		nodeID := rest[:slash]
		nodePathRaw := rest[slash:]
		if !validNodeRefID(nodeID) {
			return ResolvedRef{}, errCode("SV_REQ102", "node:// $suzume_ref has an invalid node_id")
		}
		norm, pe := ValidatePath(nodePathRaw, PathInput{Mode: authz.PathModePOSIX, CaseSensitive: true})
		if pe != nil {
			return ResolvedRef{}, pe
		}
		if _, nerr := s.st.NodeGet(ctx, nodeID); nerr != nil {
			return ResolvedRef{}, errCode("SV_FIL301", "referenced node does not exist")
		}
		full := "/nodes/" + nodeID + norm
		// Re-evaluate the caller's grants / guardrails / stops for the target
		// node path. Cross-node transfer needs an explicit allow grant, which
		// this evaluation enforces (default deny).
		dec := s.authz.Evaluate(ctx, authz.Request{
			Surface:     authz.SurfaceServer,
			PrincipalID: principalID,
			NodeID:      nodeID,
			Operation:   op,
			Resource:    "node_file.read",
			Path:        full,
			PathMode:    authz.PathModePOSIX,
		})
		if !dec.Allowed {
			return ResolvedRef{}, refDenied(dec)
		}
		return ResolvedRef{
			Ref: ref, Scheme: RefSchemeNode, NodeID: nodeID, Path: norm,
			FullPath: full, PathMode: authz.PathModePOSIX,
		}, nil
	default:
		scheme := ref
		if i := strings.IndexAny(ref, ":/"); i >= 0 {
			scheme = ref[:i]
		}
		return ResolvedRef{}, errCode("SV_REQ102", "disallowed $suzume_ref scheme "+scheme+": only cas: and node:// are allowed")
	}
}

func refDenied(dec authz.Decision) *errors.Error {
	if dec.Err != nil {
		return dec.Err
	}
	if dec.ApprovalRequired {
		return errCode("SV_AUT201", "referenced resource requires approval and is not allowed for $suzume_ref resolution")
	}
	return errCode("SV_AUT201", "referenced resource is not allowed by the caller's grants, guardrails or stops")
}

func validNodeRefID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}
