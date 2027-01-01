package core

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/jobs"
)

// PR-E5: Node-path write pre-flight and typed enqueue helpers.
//
// Every MCP write on /nodes/<node_id>/... is validated against the declared
// node_mounts (read-only NP_OPS715, supports_if_match NP_OPS718, allowed_mime
// SV_FIL104) and the node_file.write grant filter (default deny, per-node path
// patterns) before the std.fs.write / std.fs.move / ... job is enqueued.

// mcpEnqueueNodeOpResult is mcpEnqueueNodeOp returning the typed
// *jobs.EnqueueResult and carrying an optional Server → Node upload payload
// (PR-E5). The upload bytes are staged by jobs.Enqueue as the job's /content
// payload for std.fs.write.
func (a *App) mcpEnqueueNodeOpResult(ctx context.Context, principalID, tool, nodeID, op string, opArgs map[string]any, idemKey string, timeoutMs int64, live bool, fps, maxFrames *int, upload *[]byte) (*jobs.EnqueueResult, *errors.Error) {
	if e := a.requireJobs(); e != nil {
		return nil, e
	}
	raw, err := json.Marshal(opArgs)
	if err != nil {
		return nil, errors.New("MC_TOL101").WithDetail("arguments cannot be encoded")
	}
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	res, e := a.EnqueueJob(ctx, actor, jobs.EnqueueInput{
		PrincipalID:    principalID,
		NodeID:         nodeID,
		Operation:      op,
		Args:           raw,
		TimeoutSec:     mcpTimeoutSec(timeoutMs),
		Live:           live,
		FPS:            fps,
		MaxFrames:      maxFrames,
		IdempotencyKey: strings.TrimSpace(idemKey),
		Endpoint:       "mcp:" + tool,
		ApprovalKind:   "node_call",
		UploadContent:  upload,
	})
	if e != nil {
		return nil, e
	}
	return res, nil
}

// nodeWritePathCheck validates one Node-path write target:
//   - path syntax (SV_FIL101 / SV_FIL102);
//   - the declared mount: read-only is NP_OPS715, an if_match request on a
//     mount with supports_if_match=false is NP_OPS718;
//   - the mount allowed_mime list (SV_FIL104) when mime is known;
//   - the node_file.write grant filter over the canonical /nodes/<node>/...
//     path (default deny, other-node grants do not cover this node).
func (a *App) nodeWritePathCheck(ctx context.Context, principalID string, t mcpFileTarget, mime string, needIfMatch bool) *errors.Error {
	if a.files == nil {
		return notWired("files service")
	}
	if a.authz == nil {
		return notWired("authz engine")
	}
	mode := t.Mode
	if mode == "" {
		mode = authz.PathModePOSIX
	}
	var norm string
	if mode == authz.PathModePOSIX {
		n, e := files.ValidatePath(t.Raw, files.PathInput{Mode: authz.PathModePOSIX, CaseSensitive: true})
		if e != nil {
			return e
		}
		norm = n
		res, me := a.files.ResolveMount(ctx, norm)
		if me != nil {
			return me
		}
		if res.ReadOnly {
			return errors.New("NP_OPS715").WithDetail("mount is read-only")
		}
		if needIfMatch && !res.Mount.SupportsIfMatch {
			return errors.New("NP_OPS718").WithDetail("if_match is not supported on this mount")
		}
		if mime != "" {
			if ce := files.CheckMountMime(res, mime); ce != nil {
				return ce
			}
		}
	} else {
		n, e := files.ValidatePath(t.Path, files.PathInput{Mode: authz.PathModeNative, NodeID: t.NodeID})
		if e != nil {
			return e
		}
		norm = n
	}
	req := authz.Request{
		Surface:     authz.SurfaceServer,
		PrincipalID: principalID,
		NodeID:      t.NodeID,
		Resource:    "node_file.write",
		Path:        norm,
		PathMode:    mode,
		Operation:   "std.fs.write",
	}
	if a.st != nil {
		if p, err := a.st.GetPrincipal(ctx, principalID); err == nil {
			req.PrincipalStatus = p.Status
		}
	}
	dec := a.authz.Evaluate(ctx, req)
	if dec.ApprovalRequired {
		return errors.New("MC_TOL401").WithDetail("approval is required for this file operation")
	}
	if dec.Err != nil {
		return dec.Err
	}
	if !dec.Allowed {
		return errors.New("SV_AUT201").WithDetail("request is not authorized")
	}
	return nil
}

// startNodeFileOp enqueues the first stage (std.fs.stat) of a Node file_edit
// or append continuation and registers the pending op against that job.
func (a *App) startNodeFileOp(ctx context.Context, principalID string, t mcpFileTarget, kind, oldStr, newStr string, enc files.ContentEncoding, appendData []byte, ifDigest, idemKey, tool string) (*NodeFileEditPhase, *errors.Error) {
	res, e := a.mcpEnqueueNodeOpResult(ctx, principalID, tool, t.NodeID, "std.fs.stat", t.pathRef(), idemKey, 0, false, nil, nil, nil)
	if e != nil {
		return nil, e
	}
	if nodeReadJobTerminal(res.Job) {
		// A retry with the same idempotency_key replayed a metadata job that
		// already reached a terminal state: the result hook cannot fire again,
		// so do not leave a zombie continuation behind (NG-1).
		return &NodeFileEditPhase{
			Status: res.Status, Job: res.Job, Approval: res.Approval, Phase: nodeFileStageStat,
			FollowUp: "the metadata job already finished; the pending continuation was not registered again",
		}, nil
	}
	a.registerNodeFileEdit(res.Job.ID, pendingNodeFileOp{
		PrincipalID: principalID, NodeID: t.NodeID, Kind: kind, Stage: nodeFileStageStat,
		OldString: oldStr, NewString: newStr, Encoding: enc, IfMatch: ifDigest,
		AppendData: appendData, Endpoint: "mcp:" + tool,
	})
	follow := "the Server reads the file after the metadata result, applies the change and enqueues std.fs.write with if_match"
	if kind == nodeFileOpAppend {
		follow = "the Server reads the file after the metadata result, merges the appended content and enqueues std.fs.write with if_match"
	}
	return &NodeFileEditPhase{
		Status: res.Status, Job: res.Job, Approval: res.Approval, Phase: nodeFileStageStat, FollowUp: follow,
	}, nil
}
