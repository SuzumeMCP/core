package core

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/board"
	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/guides"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-16 MCP Profile use cases. The entry package internal/entry/mcp owns the
// JSON-RPC / protocol layer (versions, headers, JSON-RPC error mapping, tool
// registry and input schemas); every tool execution lands here so it passes
// through the same core -> jobs.Enqueue / authz.Evaluate paths as the Console
// and API entries. No MCP-specific authorization exists.

// MCPIdentity is the verified identity of an MCP Profile bearer credential.
type MCPIdentity struct {
	PrincipalID string
	TokenID     string
	Audience    string
	Scope       string
	Static      bool
}

// AuthenticateMCP verifies an MCP Profile credential: an OAuth access token
// with aud=mcp (DPoP enforced for sender-constrained tokens) or a static
// bearer principal token with aud=mcp. When mcp.static_bearer_enabled is false
// a static bearer is refused with SV_AUT204; any other audience is refused
// with SV_AUT202. Disabled principals are refused with SV_AUT203.
func (a *App) AuthenticateMCP(ctx context.Context, bearer, dpopProof, method, requestURL string) (MCPIdentity, *errors.Error) {
	if a.oauth == nil {
		return MCPIdentity{}, notWired("oauth service")
	}
	if strings.TrimSpace(bearer) == "" {
		return MCPIdentity{}, errors.New("SV_OAU201").WithDetail("access token is missing")
	}
	ac, e := a.oauth.VerifyMCPToken(ctx, bearer, oauth.DPoPInput{Proof: dpopProof, Method: method, URL: requestURL})
	if e != nil {
		return MCPIdentity{}, e
	}
	if a.st != nil && ac.PrincipalID != "" {
		p, err := a.st.GetPrincipal(ctx, ac.PrincipalID)
		if err != nil {
			return MCPIdentity{}, errors.New("SV_OAU202").WithDetail("token principal does not exist")
		}
		if p.Status == "disabled" {
			return MCPIdentity{}, errors.New("SV_AUT203").WithDetail("principal is disabled")
		}
	}
	return MCPIdentity{
		PrincipalID: ac.PrincipalID, TokenID: ac.TokenID, Audience: ac.Audience,
		Scope: ac.Scope, Static: ac.Static,
	}, nil
}

// MCPRuntimeFeatures reports the runtime mcp.* feature flags from the Console
// features document (the mutable source that enables/disables the optional
// ai_* tools without a restart). A missing document yields the zero value.
func (a *App) MCPRuntimeFeatures(ctx context.Context) (aiToolsEnabled bool) {
	if a.guardrails == nil {
		return false
	}
	v, e := a.guardrails.GetFeatures(ctx)
	if e != nil || v == nil {
		return false
	}
	return v.Features.MCP.AIToolsEnabled
}

// MCPCallTool executes one MCP tool call for principalID. Args have already
// been validated against the tool's input schema by the entry package. Every
// execution is audited (arguments redacted). Errors are returned as typed
// *errors.Error values: the entry normalizes every execution failure to
// result.isError: true (never a JSON-RPC error).
func (a *App) MCPCallTool(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error) {
	if args == nil {
		args = map[string]any{}
	}
	out, e := a.mcpDispatch(ctx, principalID, tool, args)
	a.auditMCPToolCall(ctx, principalID, tool, args, e)
	return out, e
}

func (a *App) auditMCPToolCall(ctx context.Context, principalID, tool string, args map[string]any, e *errors.Error) {
	if a.auditor == nil || a.consoleauth == nil {
		return
	}
	outcome := audit.OutcomeSuccess
	detail := map[string]any{
		"tool":        tool,
		"arguments":   redactMCPArgs(args),
		"args_sha256": mcpArgsHash(tool, args),
	}
	if e != nil {
		outcome = audit.OutcomeFailure
		detail["error_code"] = e.Code
		switch e.Code {
		case "SV_AUT201", "SV_AUT202", "SV_AUT203", "SV_AUT204", "SV_GRD201", "SV_GRD202", "SV_GRD203",
			"NP_AUT205", "NP_AUT207", "SV_APR201", "BO_AUT201", "SV_FIL402", "MC_TOL401":
			outcome = audit.OutcomeDenied
		}
	}
	a.recordAudit(ctx, Actor{Type: audit.ActorAI, ID: principalID}, audit.ActionMCPToolCalled, "mcp_tool", tool, outcome, detail)
}

// auditPlainKeys lists argument keys whose short scalar values stay readable
// in audit_logs (identifiers, paths and control fields). Every other string
// value is reduced to its byte length and SHA-256, so file contents, mail
// bodies, subjects, prompts and commands never land in audit_logs in
// plaintext.
var auditPlainKeys = map[string]bool{
	"node_id": true, "path": true, "op": true, "job_id": true, "file_id": true,
	"share_id": true, "mail_id": true, "thread_id": true, "proposal_id": true,
	"approval_id": true, "guide_id": true, "state": true, "mode": true,
	"path_mode": true, "resource": true, "operation": true, "screen": true,
	"window_id": true, "cursor": true, "limit": true, "offset": true, "length": true,
	"after": true, "stream_epoch": true, "status": true, "idempotency_key": true,
	"model": true, "urgency": true, "folder": true, "sha256": true,
	"ttl_sec": true, "max_hits": true, "command_category": true,
	"line_start": true, "line_count": true, "encoding": true, "charset_hint": true, "mime_type": true,
}

// redactMCPArgs prepares tool arguments for the audit detail: secret-looking
// keys are replaced, allowlisted identifier/control fields stay readable when
// short, and every other string value is reduced to its digest.
func redactMCPArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		if platform.IsSensitiveKey(k) {
			out[k] = platform.Redacted
			continue
		}
		if s, isStr := v.(string); isStr && auditPlainKeys[k] && len(s) <= 128 {
			out[k] = s
			continue
		}
		out[k] = redactMCPValue(k, v)
	}
	return out
}

func redactMCPValue(key string, v any) any {
	switch t := v.(type) {
	case string:
		if auditPlainKeys[key] && len(t) <= 128 {
			return t
		}
		return digestValue(t)
	case map[string]any:
		return redactMCPArgs(t)
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = redactMCPValue("", x)
		}
		return out
	case []string:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = redactMCPValue("", x)
		}
		return out
	case []byte:
		return platform.Redacted
	default:
		return v
	}
}

func digestValue(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return platform.Redacted
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("[bytes=%d sha256=%s]", len(b), hex.EncodeToString(sum[:8]))
}

var mcpIdemKeyRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func mcpArgsHash(tool string, args map[string]any) string {
	payload, err := json.Marshal(map[string]any{"tool": tool, "arguments": args})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func (a *App) mcpDispatch(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error) {
	switch tool {
	// ---- common / status / extension -----------------------------------
	case "whoami":
		return a.mcpWhoAmI(ctx, principalID)
	case "briefing":
		return a.mcpBriefing(ctx, principalID, args)
	case "check_access":
		return a.mcpCheckAccess(ctx, principalID, args)
	case "directory_list":
		return a.mcpDirectoryList(ctx)
	case "node_sign_set":
		return a.mcpNodeSignSet(ctx, principalID, args)
	case "jobs_list":
		return a.mcpJobsList(ctx, principalID, args)
	case "job_get":
		return a.mcpJobGet(ctx, principalID, args)
	case "job_cancel":
		return a.mcpJobCancel(ctx, principalID, args)
	case "approvals_list":
		return a.mcpApprovalsList(ctx, principalID, args)
	case "approval_get":
		return a.mcpApprovalGet(ctx, principalID, args)
	case "guides_list":
		return a.mcpGuidesList(ctx)
	case "guide_get":
		return a.mcpGuideGet(ctx, args)
	case "guide_propose":
		return a.mcpGuidePropose(ctx, principalID, args)
	case "guide_proposals_list":
		return a.mcpGuideProposalsList(ctx, principalID, args)
	case "guide_proposal_get":
		return a.mcpGuideProposalGet(ctx, principalID, args)
	case "node_ops":
		return a.mcpNodeOps(ctx, args)
	case "node_call":
		return a.mcpNodeCall(ctx, principalID, args)

	// ---- communication --------------------------------------------------
	case "mail_list":
		return a.mcpMailList(ctx, principalID, args)
	case "mail_get":
		return a.mcpMailGet(ctx, principalID, args)
	case "mail_send":
		return a.mcpMailSend(ctx, principalID, args)
	case "board_threads_list":
		return a.mcpBoardThreadsList(ctx, principalID, args)
	case "board_thread_get":
		return a.mcpBoardThreadGet(ctx, principalID, args)
	case "board_thread_create":
		return a.mcpBoardThreadCreate(ctx, principalID, args)
	case "board_post_create":
		return a.mcpBoardPostCreate(ctx, principalID, args)

	// ---- files ----------------------------------------------------------
	case "file_list":
		return a.mcpFileList(ctx, principalID, args)
	case "file_stat":
		return a.mcpFileStat(ctx, principalID, args)
	case "file_read":
		return a.mcpFileRead(ctx, principalID, args)
	case "file_write":
		return a.mcpFileWrite(ctx, principalID, args)
	case "file_edit":
		return a.mcpFileEdit(ctx, principalID, args)
	case "file_mkdir":
		return a.mcpFileMkdir(ctx, principalID, args)
	case "file_copy":
		return a.mcpFileCopy(ctx, principalID, args)
	case "file_move":
		return a.mcpFileMove(ctx, principalID, args)
	case "file_delete":
		return a.mcpFileDelete(ctx, principalID, args)
	case "file_search":
		return a.mcpFileSearch(ctx, principalID, args)
	case "file_archive":
		return a.mcpFileArchive(ctx, principalID, args)
	case "file_extract":
		return a.mcpFileExtract(ctx, principalID, args)
	case "file_probe":
		return a.mcpFileProbe(ctx, principalID, args)
	case "file_versions":
		return a.mcpFileVersions(ctx, principalID, args)
	case "file_restore":
		return a.mcpFileRestore(ctx, principalID, args)
	case "file_share_create":
		return a.mcpFileShareCreate(ctx, principalID, args)
	case "file_share_list":
		return a.mcpFileShareList(ctx, principalID)
	case "file_share_revoke":
		return a.mcpFileShareRevoke(ctx, principalID, args)
	case "file_stats":
		return a.mcpFileStats(ctx)

	// ---- desktop / std.* mapping ---------------------------------------
	case "command_run":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.shell.exec", args, true)
	case "monitors_list":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.desktop.monitors", args, false)
	case "windows_list":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.desktop.windows", args, false)
	case "window_elements":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.desktop.elements", args, false)
	case "screenshot":
		return a.mcpScreenshot(ctx, principalID, args)
	case "window_state":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.desktop.window", args, false)
	case "window_input":
		return a.mcpWindowInput(ctx, principalID, args)
	case "clipboard_get":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.clipboard.get", args, false)
	case "clipboard_set":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.clipboard.set", args, false)
	case "kvm_power":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.kvm.power", args, false)
	case "model_list":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.model.list", args, false)
	case "model_generate":
		return a.mcpNodeMapped(ctx, principalID, tool, "std.model.generate", args, false)

	// ---- optional ai_* tools -------------------------------------------
	case "ai_models_list":
		return map[string]any{"models": []any{}}, nil
	case "ai_task":
		return nil, errors.New("SV_SYS901").WithDetail("ai provider integration is not available in this release")
	case "ai_tasks_list":
		return map[string]any{"tasks": []any{}}, nil
	case "ai_result":
		return nil, errors.New("SV_SYS901").WithDetail("ai provider integration is not available in this release")
	default:
		if strings.HasPrefix(tool, "dev_") {
			if op, ok := args["_op"].(string); ok && strings.TrimSpace(op) != "" {
				rest := make(map[string]any, len(args))
				for k, v := range args {
					if k != "_op" {
						rest[k] = v
					}
				}
				rest["op"] = op
				return a.mcpNodeCall(ctx, principalID, rest)
			}
		}
		if al, ok := a.mcpAliasFor(ctx, tool); ok {
			return a.mcpAliasCall(ctx, principalID, al, args)
		}
		return nil, errors.New("MC_TOL301").WithDetail("unknown tool")
	}
}

// MCPExperimentalFeatures returns the enabled experimental operation names
// (keys starting with "dev.") from the runtime features document, sorted.
// The MCP registry exposes each as a dev_ tool while it is true.
func (a *App) MCPExperimentalFeatures(ctx context.Context) []string {
	if a.guardrails == nil {
		return nil
	}
	v, e := a.guardrails.GetFeatures(ctx)
	if e != nil || v == nil {
		return nil
	}
	out := make([]string, 0, len(v.Features.ExperimentalFeatures))
	for k, on := range v.Features.ExperimentalFeatures {
		if on && strings.HasPrefix(k, "dev.") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// MCPAliases returns the registered x.* MCP aliases (the mcp_aliases
// document), sorted by alias name so tools/list is deterministic. A missing
// guardrails service or an unreadable document yields no aliases.
func (a *App) MCPAliases(ctx context.Context) []MCPAliasView {
	if a.guardrails == nil {
		return nil
	}
	v, e := a.guardrails.GetMCPAliases(ctx)
	if e != nil || v == nil || len(v.Aliases) == 0 {
		return nil
	}
	out := make([]MCPAliasView, len(v.Aliases))
	copy(out, v.Aliases)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out
}

// mcpAliasFor returns the registered alias exposed under the given tool name.
// The dev_ prefix is reserved for experimental operations and is never an
// alias name.
func (a *App) mcpAliasFor(ctx context.Context, name string) (MCPAliasView, bool) {
	if name == "" || strings.HasPrefix(name, "dev_") {
		return MCPAliasView{}, false
	}
	for _, al := range a.MCPAliases(ctx) {
		if al.Alias == name {
			return al, true
		}
	}
	return MCPAliasView{}, false
}

// mcpAliasCall delegates an alias tool call to node_call semantics: the alias
// supplies the operation (and node_id when it names one), and the call
// arguments supply node_id (when the alias has none), args, timeout_ms and
// idempotency_key. mcpNodeCall goes through EnqueueJob -> jobs.Enqueue, which
// runs authz.Evaluate, so an alias never bypasses authorization.
func (a *App) mcpAliasCall(ctx context.Context, principalID string, al MCPAliasView, args map[string]any) (any, *errors.Error) {
	fixedNode := strings.TrimSpace(al.NodeID)
	argNode := strings.TrimSpace(mcpStr(args, "node_id"))
	nodeID := fixedNode
	if nodeID == "" {
		nodeID = argNode
	} else if argNode != "" && argNode != fixedNode {
		return nil, errors.New("MC_TOL101").WithDetail("node_id is fixed by this alias")
	}
	callArgs := map[string]any{"node_id": nodeID, "op": strings.TrimSpace(al.Operation)}
	for _, k := range []string{"args", "timeout_ms", "idempotency_key"} {
		if v, ok := args[k]; ok && v != nil {
			callArgs[k] = v
		}
	}
	return a.mcpNodeCall(ctx, principalID, callArgs)
}

// MCPRefResult stores a large tool output in the CAS as a /server/mcp-results
// file and returns the $suzume_ref envelope (cas:<sha256>). It returns
// (nil, nil) when the files service is not wired so the caller falls back to
// an inline result.
func (a *App) MCPRefResult(ctx context.Context, principalID, tool string, payload []byte) (any, *errors.Error) {
	if a.files == nil || len(payload) == 0 {
		return nil, nil
	}
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	safeTool := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, tool)
	path := "/server/mcp-results/" + safeTool + "-" + sha[:16] + ".json"
	if _, found, _ := a.files.LatestByPath(ctx, path); !found {
		if _, e := a.files.WriteFile(ctx, files.WriteInput{
			PrincipalID: principalID, Path: path, Content: payload, MimeType: "application/json",
			Mode: authz.PathModePOSIX, CaseSensitive: true,
		}); e != nil {
			return nil, e
		}
	}
	return map[string]any{
		"$suzume_ref": "cas:" + sha,
		"sha256":      sha,
		"size":        len(payload),
		"path":        path,
	}, nil
}

// ---------------------------------------------------------------- arg helpers

func mcpStr(m map[string]any, k string) string {
	if v, ok := m[k]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func mcpInt(m map[string]any, k string) (int64, bool) {
	v, ok := m[k]
	if !ok || v == nil {
		return 0, false
	}
	switch t := v.(type) {
	case float64:
		return int64(t), true
	case int:
		return int64(t), true
	case int64:
		return t, true
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	}
	return 0, false
}

func mcpBool(m map[string]any, k string) bool {
	if v, ok := m[k]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func mcpStrings(m map[string]any, k string) []string {
	var out []string
	switch t := m[k].(type) {
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = append(out, t...)
	}
	return out
}

func mcpRaw(m map[string]any, k string) json.RawMessage {
	v, ok := m[k]
	if !ok || v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// ---------------------------------------------------------------- common tools

func (a *App) mcpWhoAmI(ctx context.Context, principalID string) (any, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	p, err := a.st.GetPrincipal(ctx, principalID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("SV_AUT201").WithDetail("principal does not exist")
		}
		return nil, errors.New("SV_SYS902").WithDetail("principal lookup failed")
	}
	var grants []authz.GrantRule
	if g, gerr := a.st.GetPrincipalGrants(ctx, principalID); gerr == nil && strings.TrimSpace(g.RulesJSON) != "" {
		_ = json.Unmarshal([]byte(g.RulesJSON), &grants)
	}
	if grants == nil {
		grants = []authz.GrantRule{}
	}
	return map[string]any{
		"id":                p.ID,
		"name":              p.Name,
		"display_name":      p.DisplayName,
		"kind":              p.Kind,
		"status":            p.Status,
		"wake_policy":       p.WakePolicy,
		"is_console_admin":  p.IsConsoleAdmin,
		"grants":            grants,
		"audience":          "mcp",
		"principal_status":  p.Status,
		"created_at":        p.CreatedAt,
		"updated_at":        p.UpdatedAt,
		"display_name_note": "",
	}, nil
}

func (a *App) mcpBriefing(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	after, hasAfter := mcpInt(args, "after")
	streamEpoch := mcpStr(args, "stream_epoch")
	limit, hasLimit := mcpInt(args, "limit")
	if hasAfter || streamEpoch != "" {
		in := EventsParams{PrincipalID: principalID, After: after, StreamEpoch: streamEpoch}
		if hasLimit {
			in.Limit = int(limit)
		}
		return a.EventsPage(ctx, in)
	}
	snap := map[string]any{
		"server_time": a.clock.Now().UTC().Format(time.RFC3339),
	}
	if st, e := a.EventsState(ctx); e == nil && st != nil {
		snap["latest_seq"] = st.LastSeq
		snap["stream_epoch"] = st.StreamEpoch
		snap["min_retained_seq"] = st.MinRetainedSeq
	}
	nodesOut := make([]any, 0)
	if a.nodes != nil {
		ns, e := a.nodes.ListNodes(ctx, "", false)
		if e != nil {
			return nil, e
		}
		for _, n := range ns {
			m := map[string]any{
				"node_id": n.NodeID, "name": n.Name, "platform": n.Platform,
				"status": n.Status, "connection_state": n.ConnectionState, "sign": n.Sign,
			}
			if ops, oe := a.nodes.OperationCatalog(ctx, n.NodeID); oe == nil {
				caps := make([]string, 0, len(ops))
				for _, o := range ops {
					caps = append(caps, o.Name)
				}
				m["capabilities"] = caps
			}
			nodesOut = append(nodesOut, m)
		}
		if signs, se := a.nodes.ListSigns(ctx); se == nil && signs != nil {
			snap["signs"] = signs
		} else {
			snap["signs"] = []any{}
		}
	} else {
		snap["signs"] = []any{}
	}
	snap["nodes"] = nodesOut
	guidesOut := make([]any, 0)
	if a.guides != nil {
		if gs, ge := a.guides.ListApproved(ctx); ge == nil {
			for _, g := range gs {
				guidesOut = append(guidesOut, map[string]any{"id": g.ID, "title": g.Title})
			}
		}
	}
	snap["guides"] = guidesOut
	unread := map[string]any{"mail": 0, "board": 0}
	if a.board != nil {
		if msgs, me := a.board.ListMail(ctx, principalID, 200); me == nil {
			// mail_messages has no read flag in this release: report the
			// number of currently visible messages.
			unread["mail"] = len(msgs)
		}
	}
	snap["unread"] = unread
	return snap, nil
}

func (a *App) mcpCheckAccess(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if a.authz == nil {
		return nil, notWired("authz engine")
	}
	req := authz.Request{
		Surface:     authz.SurfaceServer,
		PrincipalID: principalID,
		Resource:    mcpStr(args, "resource"),
		Operation:   mcpStr(args, "operation"),
		NodeID:      mcpStr(args, "node_id"),
		Command:     mcpStr(args, "command"),
		Path:        mcpStr(args, "path"),
		PathMode:    mcpStr(args, "path_mode"),
	}
	if req.PathMode == "" {
		req.PathMode = authz.PathModePOSIX
	}
	if req.Path == "" {
		req.PathMode = ""
	}
	if a.st != nil {
		if p, err := a.st.GetPrincipal(ctx, principalID); err == nil {
			req.PrincipalStatus = p.Status
		}
	}
	dec := a.authz.Evaluate(ctx, req)
	out := map[string]any{
		"allowed":           dec.Allowed,
		"effect":            dec.Effect,
		"approval_required": dec.ApprovalRequired,
	}
	if dec.Code != "" {
		out["code"] = dec.Code
	}
	if dec.Layer != "" {
		out["layer"] = dec.Layer
	}
	if dec.Reason != "" {
		out["reason"] = dec.Reason
	}
	if len(dec.Causes) > 0 {
		out["causes"] = dec.Causes
	}
	return out, nil
}

func (a *App) mcpDirectoryList(ctx context.Context) (any, *errors.Error) {
	owners := make([]any, 0)
	ais := make([]any, 0)
	if a.st == nil {
		return nil, notWired("store")
	}
	list, err := a.st.ListPrincipals(ctx, "", "")
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("principal listing failed")
	}
	for _, p := range list {
		item := map[string]any{"id": p.ID, "name": p.Name, "display_name": p.DisplayName, "kind": p.Kind, "status": p.Status}
		if p.Kind == "ai" {
			ais = append(ais, item)
		} else {
			owners = append(owners, item)
		}
	}
	nodesOut := make([]any, 0)
	if a.nodes != nil {
		ns, e := a.nodes.ListNodes(ctx, "", false)
		if e != nil {
			return nil, e
		}
		for _, n := range ns {
			nodesOut = append(nodesOut, map[string]any{
				"id": n.NodeID, "node_id": n.NodeID, "name": n.Name, "kind": "node",
				"platform": n.Platform, "status": n.Status, "connection_state": n.ConnectionState, "sign": n.Sign,
			})
		}
	}
	return map[string]any{"owner": owners, "ai": ais, "node": nodesOut}, nil
}

func (a *App) mcpNodeSignSet(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	nodeID := strings.TrimSpace(mcpStr(args, "node_id"))
	state := strings.TrimSpace(mcpStr(args, "state"))
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	switch state {
	case "free":
		return a.ClearSign(ctx, actor, nodeID)
	case "in_use", "forbidden":
		exp, _ := mcpInt(args, "expires_at")
		return a.SetSign(ctx, actor, nodeID, SignInput{State: state, ExpiresAt: exp})
	default:
		return nil, errors.New("MC_TOL101").WithDetail("state must be one of free, in_use, forbidden")
	}
}

func (a *App) mcpJobsList(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	limit := int64(50)
	if v, ok := mcpInt(args, "limit"); ok {
		limit = v
	}
	list, e := a.ListJobs(ctx, mcpStr(args, "state"), mcpStr(args, "node_id"), principalID, int(limit))
	if e != nil {
		return nil, e
	}
	if list == nil {
		list = []jobs.JobView{}
	}
	return map[string]any{"jobs": list}, nil
}

func (a *App) mcpJobGet(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	id := strings.TrimSpace(mcpStr(args, "job_id"))
	v, e := a.GetJob(ctx, id)
	if e != nil {
		return nil, e
	}
	if v.PrincipalID != principalID {
		return nil, errors.New("SV_AUT201").WithDetail("job belongs to another principal")
	}
	return v, nil
}

func (a *App) mcpJobCancel(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	id := strings.TrimSpace(mcpStr(args, "job_id"))
	v, e := a.GetJob(ctx, id)
	if e != nil {
		return nil, e
	}
	if v.PrincipalID != principalID {
		return nil, errors.New("SV_AUT201").WithDetail("job belongs to another principal")
	}
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	return a.CancelJob(ctx, actor, id, mcpStr(args, "reason"))
}

func (a *App) mcpApprovalsList(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	list, e := a.ListApprovals(ctx, mcpStr(args, "status"))
	if e != nil {
		return nil, e
	}
	out := make([]ApprovalView, 0, len(list))
	for _, v := range list {
		if v.PrincipalID == principalID {
			out = append(out, v)
		}
	}
	return map[string]any{"approvals": out}, nil
}

func (a *App) mcpApprovalGet(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	v, e := a.GetApproval(ctx, strings.TrimSpace(mcpStr(args, "approval_id")))
	if e != nil {
		return nil, e
	}
	if v.PrincipalID != principalID {
		return nil, errors.New("SV_AUT201").WithDetail("approval belongs to another principal")
	}
	return v, nil
}

func (a *App) mcpGuidesList(ctx context.Context) (any, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	list, e := a.guides.ListApproved(ctx)
	if e != nil {
		return nil, e
	}
	if list == nil {
		list = []guides.GuideView{}
	}
	return map[string]any{"guides": list}, nil
}

func (a *App) mcpGuideGet(ctx context.Context, args map[string]any) (any, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	v, e := a.guides.Get(ctx, strings.TrimSpace(mcpStr(args, "guide_id")))
	if e != nil {
		return nil, e
	}
	if v.Status != store.GuideStatusApproved {
		return nil, errors.New("MC_TOL301").WithDetail("guide does not exist")
	}
	return v, nil
}

func (a *App) mcpGuidePropose(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	return a.guides.CreateProposal(ctx, principalID, guides.ProposalInput{
		GuideID: strings.TrimSpace(mcpStr(args, "guide_id")),
		Title:   mcpStr(args, "title"),
		Body:    mcpStr(args, "body"),
	})
}

func (a *App) mcpGuideProposalsList(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	list, e := a.guides.ListProposals(ctx, mcpStr(args, "status"))
	if e != nil {
		return nil, e
	}
	out := make([]guides.ProposalView, 0, len(list))
	for _, p := range list {
		if p.ProposedBy == principalID {
			out = append(out, p)
		}
	}
	return map[string]any{"proposals": out}, nil
}

func (a *App) mcpGuideProposalGet(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	v, e := a.guides.GetProposal(ctx, strings.TrimSpace(mcpStr(args, "proposal_id")))
	if e != nil {
		return nil, e
	}
	if v.ProposedBy != principalID {
		return nil, errors.New("SV_AUT201").WithDetail("proposal belongs to another principal")
	}
	return v, nil
}

func (a *App) mcpNodeOps(ctx context.Context, args map[string]any) (any, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	nodeID := strings.TrimSpace(mcpStr(args, "node_id"))
	ops, e := a.nodes.OperationCatalog(ctx, nodeID)
	if e != nil {
		return nil, e
	}
	if ops == nil {
		ops = []nodes.ManifestOperationView{}
	}
	return map[string]any{"node_id": nodeID, "operations": ops}, nil
}

func (a *App) mcpNodeCall(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	nodeID := strings.TrimSpace(mcpStr(args, "node_id"))
	op := strings.TrimSpace(mcpStr(args, "op"))
	if nodeID == "" || op == "" {
		return nil, errors.New("MC_TOL101").WithDetail("node_id and op are required")
	}
	opArgs := map[string]any{}
	if v, ok := args["args"]; ok && v != nil {
		if m, ok := v.(map[string]any); ok {
			opArgs = m
		}
	}
	raw, err := json.Marshal(opArgs)
	if err != nil {
		return nil, errors.New("MC_TOL101").WithDetail("args must be a JSON object")
	}
	timeoutMs, _ := mcpInt(args, "timeout_ms")
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	res, e := a.EnqueueJob(ctx, actor, jobs.EnqueueInput{
		PrincipalID:    principalID,
		NodeID:         nodeID,
		Operation:      op,
		Args:           raw,
		TimeoutSec:     mcpTimeoutSec(timeoutMs),
		IdempotencyKey: strings.TrimSpace(mcpStr(args, "idempotency_key")),
		Endpoint:       "mcp:node_call",
		ApprovalKind:   "node_call",
	})
	if e != nil {
		return nil, e
	}
	return res, nil
}

func mcpTimeoutSec(timeoutMs int64) int {
	if timeoutMs <= 0 {
		return 60
	}
	sec := int((timeoutMs + 999) / 1000)
	if sec < 1 {
		sec = 1
	}
	if sec > 86400 {
		sec = 86400
	}
	return sec
}

// ---------------------------------------------------------------- communication

func (a *App) mcpMailList(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	limit := 50
	if v, ok := mcpInt(args, "limit"); ok {
		limit = int(v)
	}
	msgs, e := a.board.ListMail(ctx, principalID, limit)
	if e != nil {
		return nil, e
	}
	if msgs == nil {
		msgs = []board.Mail{}
	}
	return map[string]any{"messages": msgs}, nil
}

func (a *App) mcpMailGet(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.GetMail(ctx, principalID, strings.TrimSpace(mcpStr(args, "mail_id")))
}

func (a *App) mcpMailSend(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.mcpWithIdem(ctx, principalID, "mail_send", args, func() (any, *errors.Error) {
		in := board.SendMailInput{
			To:            mcpStrings(args, "to"),
			Subject:       mcpStr(args, "subject"),
			Body:          mcpStr(args, "body"),
			Urgency:       mcpStr(args, "urgency"),
			Notify:        mcpRaw(args, "notify"),
			Refs:          mcpRaw(args, "refs"),
			AttachmentIDs: mcpStrings(args, "attachment_ids"),
		}
		if tid := strings.TrimSpace(mcpStr(args, "thread_id")); tid != "" {
			in.ThreadID = &tid
		}
		return a.board.SendMail(ctx, principalID, in)
	})
}

func (a *App) mcpBoardThreadsList(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	limit := 50
	if v, ok := mcpInt(args, "limit"); ok {
		limit = int(v)
	}
	list, e := a.board.ListThreads(ctx, principalID, limit)
	if e != nil {
		return nil, e
	}
	if list == nil {
		list = []board.Thread{}
	}
	return map[string]any{"threads": list}, nil
}

func (a *App) mcpBoardThreadGet(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.GetThread(ctx, principalID, strings.TrimSpace(mcpStr(args, "thread_id")))
}

func (a *App) mcpBoardThreadCreate(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.mcpWithIdem(ctx, principalID, "board_thread_create", args, func() (any, *errors.Error) {
		return a.board.CreateThread(ctx, principalID, board.CreateThreadInput{Title: mcpStr(args, "title"), Body: mcpStr(args, "body")})
	})
}

func (a *App) mcpBoardPostCreate(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	threadID := strings.TrimSpace(mcpStr(args, "thread_id"))
	return a.mcpWithIdem(ctx, principalID, "board_post_create", args, func() (any, *errors.Error) {
		return a.board.CreatePost(ctx, principalID, threadID, board.CreatePostInput{Body: mcpStr(args, "body")})
	})
}

// ---------------------------------------------------------------- idempotency

// mcpIdemEndpoint is the idempotency_keys.endpoint value for a non-job MCP
// change tool (plan §2.3.6 "冪等の統一", Q6 A).
func mcpIdemEndpoint(tool string) string { return "mcp:" + tool }

// mcpIdemAAD binds a sealed idempotent response to its row
// (idempotency_keys.response_json_enc, AES-256-GCM under the KEK).
func mcpIdemAAD(principalID, key, endpoint string) string {
	return "idempotency_keys|" + principalID + "|" + key + "|" + endpoint
}

// mcpWithIdem wraps a non-job MCP change tool with the shared idempotency_keys
// table (migration 0007, plan §2.3.6, Q6 A): endpoint='mcp:<tool>',
// key=idempotency_key, and the replayable response sealed with AES-256-GCM
// under the KEK in response_json_enc (never plaintext). The same principal and
// key share one namespace with jobs.Enqueue, so a key already used by a job
// (or by a different MCP tool/request) collides with 409 SV_REQ401. Job-
// creating tools use the jobs.Enqueue idempotency path instead.
func (a *App) mcpWithIdem(ctx context.Context, principalID, tool string, args map[string]any, run func() (any, *errors.Error)) (any, *errors.Error) {
	key := strings.TrimSpace(mcpStr(args, "idempotency_key"))
	if key == "" {
		return run()
	}
	if !mcpIdemKeyRe.MatchString(key) {
		return nil, errors.New("MC_TOL101").WithDetail("idempotency_key must be 1..128 characters of [A-Za-z0-9._:-]")
	}
	endpoint := mcpIdemEndpoint(tool)
	hash := mcpArgsHash(tool, args)
	now := a.clock.Now().Unix()
	aad := mcpIdemAAD(principalID, key, endpoint)
	sameRequest := func(rec store.IdempotencyRecord) bool {
		return rec.Endpoint == endpoint && rec.RequestHash == hash
	}
	decodeStored := func(rec store.IdempotencyRecord) (any, *errors.Error) {
		if a.kek == nil || len(rec.ResponseJSONEnc) == 0 {
			return nil, errors.New("SV_SYS902").WithDetail("idempotent response is unreadable")
		}
		plain, oerr := svcrypto.Open(a.kek, aad, rec.ResponseJSONEnc)
		if oerr != nil {
			return nil, errors.New("SV_SYS902").WithDetail("idempotent response is unreadable")
		}
		var prev any
		if json.Unmarshal(plain, &prev) != nil {
			return nil, errors.New("SV_SYS902").WithDetail("idempotent response is unreadable")
		}
		return prev, nil
	}
	if a.st != nil {
		rec, found, err := a.st.IdempotencyGet(ctx, principalID, key, now)
		if err != nil {
			return nil, errors.New("SV_SYS902").WithDetail("idempotency lookup failed")
		}
		if found {
			if !sameRequest(rec) {
				return nil, errors.New("SV_REQ401").WithDetail("idempotency_key was already used with a different request")
			}
			return decodeStored(rec)
		}
	}
	if a.kek == nil && a.st != nil {
		return nil, errors.New("SV_SYS902").WithDetail("idempotency encryption key is unavailable")
	}
	out, e := run()
	if e != nil {
		// Failures are not cached so a retry after fixing the precondition runs.
		return nil, e
	}
	encoded, merr := json.Marshal(out)
	if merr != nil {
		return out, nil
	}
	if a.st != nil {
		enc, serr := svcrypto.Seal(a.kek, aad, encoded)
		if serr != nil {
			return out, nil
		}
		perr := a.st.IdempotencyPut(ctx, store.IdempotencyRecord{
			PrincipalID: principalID, Key: key, Endpoint: endpoint, RequestHash: hash,
			ResponseStatus: 200, ResponseJSONEnc: enc, CreatedAt: now, ExpiresAt: now + jobs.IdempotencyTTLSeconds,
		})
		if perr != nil {
			if store.IsKind(perr, store.KindConstraint) {
				rec, found, gerr := a.st.IdempotencyGet(ctx, principalID, key, now)
				if gerr == nil && found && sameRequest(rec) {
					return decodeStored(rec)
				}
				return nil, errors.New("SV_REQ401").WithDetail("idempotency_key was already used with a different request")
			}
			return nil, errors.New("SV_SYS902").WithDetail("idempotency store failed")
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- files / path targeting

type mcpFileTarget struct {
	Node   bool
	NodeID string
	Mode   string
	Mount  string
	Path   string // posix: path under Mount (starts with "/"); native: raw path
	Raw    string // server virtual path
}

func mcpSplitTarget(args map[string]any) (mcpFileTarget, *errors.Error) {
	raw := strings.TrimSpace(mcpStr(args, "path"))
	nodeID := strings.TrimSpace(mcpStr(args, "node_id"))
	mode := strings.TrimSpace(mcpStr(args, "path_mode"))
	if mode == "" {
		mode = authz.PathModePOSIX
	}
	if mode != authz.PathModePOSIX && mode != authz.PathModeNative {
		return mcpFileTarget{}, errors.New("MC_TOL101").WithDetail("path_mode must be posix or native")
	}
	if mode == authz.PathModeNative {
		if nodeID == "" || raw == "" {
			return mcpFileTarget{}, errors.New("MC_TOL101").WithDetail("native path_mode requires node_id and path")
		}
		return mcpFileTarget{Node: true, NodeID: nodeID, Mode: mode, Path: raw, Raw: raw}, nil
	}
	if strings.HasPrefix(raw, "/nodes/") {
		rest := strings.TrimPrefix(raw, "/nodes/")
		i := strings.IndexByte(rest, '/')
		if i <= 0 {
			return mcpFileTarget{}, errors.New("MC_TOL101").WithDetail("node path must be /nodes/<node_id>/<mount>/...")
		}
		nid := rest[:i]
		if nodeID != "" && nodeID != nid {
			return mcpFileTarget{}, errors.New("MC_TOL101").WithDetail("node_id does not match the path")
		}
		tail := strings.TrimPrefix(rest[i:], "/")
		j := strings.IndexByte(tail, '/')
		mount := "/" + tail
		inner := "/"
		if j >= 0 {
			mount = "/" + tail[:j]
			inner = "/" + tail[j+1:]
		}
		if mount == "/" {
			return mcpFileTarget{}, errors.New("MC_TOL101").WithDetail("node path must name a mount")
		}
		return mcpFileTarget{Node: true, NodeID: nid, Mode: authz.PathModePOSIX, Mount: mount, Path: inner, Raw: raw}, nil
	}
	if nodeID != "" {
		return mcpFileTarget{}, errors.New("MC_TOL101").WithDetail("posix node paths must use /nodes/<node_id>/<mount>/...")
	}
	if raw == "" {
		raw = "/server"
	}
	return mcpFileTarget{Node: false, Raw: raw}, nil
}

func (t mcpFileTarget) pathRef() map[string]any {
	ref := map[string]any{"path_mode": t.Mode, "path": t.Path}
	if t.Mode == authz.PathModePOSIX {
		ref["mount"] = t.Mount
	}
	return ref
}

func (a *App) mcpServerFileAuth(ctx context.Context, principalID, resource, rawPath, op string) *errors.Error {
	if a.authz == nil {
		return notWired("authz engine")
	}
	if rawPath == "" {
		rawPath = "/server"
	}
	req := authz.Request{
		Surface:     authz.SurfaceServer,
		PrincipalID: principalID,
		Resource:    resource,
		Path:        rawPath,
		PathMode:    authz.PathModePOSIX,
		Operation:   op,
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

func (a *App) mcpEnqueueNodeOp(ctx context.Context, principalID, tool, nodeID, op string, opArgs map[string]any, idemKey string, timeoutMs int64, live bool, fps, maxFrames *int) (any, *errors.Error) {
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
	})
	if e != nil {
		return nil, e
	}
	return res, nil
}

func (a *App) mcpFileList(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	t, e := mcpSplitTarget(args)
	if e != nil {
		return nil, e
	}
	if t.Node {
		opArgs := t.pathRef()
		if c := strings.TrimSpace(mcpStr(args, "cursor")); c != "" {
			opArgs["cursor"] = c
		}
		return a.mcpEnqueueNodeOp(ctx, principalID, "file_list", t.NodeID, "std.fs.list", opArgs, "", 0, false, nil, nil)
	}
	if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", t.Raw, "std.fs.list"); e != nil {
		return nil, e
	}
	limit := 100
	if v, ok := mcpInt(args, "limit"); ok {
		limit = int(v)
	}
	list, e := a.files.ListFiles(ctx, files.ListFilter{Folder: t.Raw, Limit: limit})
	if e != nil {
		return nil, e
	}
	if list == nil {
		list = []files.File{}
	}
	return map[string]any{"files": list}, nil
}

func (a *App) mcpFileStat(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	t, e := mcpSplitTarget(args)
	if e != nil {
		return nil, e
	}
	if t.Node {
		return a.mcpEnqueueNodeOp(ctx, principalID, "file_stat", t.NodeID, "std.fs.stat", t.pathRef(), "", 0, false, nil, nil)
	}
	if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", t.Raw, "std.fs.stat"); e != nil {
		return nil, e
	}
	norm, ne := files.ValidatePath(t.Raw, files.PathInput{Mode: authz.PathModePOSIX, CaseSensitive: true})
	if ne != nil {
		return nil, ne
	}
	entry, exists, de := a.files.DAVStat(ctx, norm)
	if de != nil {
		return nil, de
	}
	if !exists {
		return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
	}
	return entry, nil
}

func (a *App) mcpFileRead(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	t, e := mcpSplitTarget(args)
	if e != nil {
		return nil, e
	}
	offset, hasOff := mcpInt(args, "offset")
	length, hasLen := mcpInt(args, "length")
	lineStart, hasLineStart := mcpInt(args, "line_start")
	lineCount, hasLineCount := mcpInt(args, "line_count")
	lineMode := hasLineStart || hasLineCount
	enc, ee := files.ParseContentEncoding(mcpStr(args, "encoding"))
	if ee != nil {
		return nil, ee
	}
	// Argument validation (PR-D1): line ranges and byte ranges are mutually
	// exclusive and every boundary is rejected with SV_REQ102, never clamped.
	if hasOff && offset < 0 {
		return nil, errors.New("SV_REQ102").WithDetail("offset must be >= 0")
	}
	if hasLen && length < 1 {
		return nil, errors.New("SV_REQ102").WithDetail("length must be >= 1")
	}
	if lineMode && (hasOff || hasLen) {
		return nil, errors.New("SV_REQ102").WithDetail("line_start/line_count cannot be combined with offset/length")
	}
	if hasLineStart && lineStart < 1 {
		return nil, errors.New("SV_REQ102").WithDetail("line_start must be >= 1")
	}
	if hasLineCount && lineCount < 1 {
		return nil, errors.New("SV_REQ102").WithDetail("line_count must be >= 1")
	}
	if lineMode && enc == files.EncodingBase64 {
		return nil, errors.New("SV_REQ102").WithDetail("line_start/line_count cannot be combined with encoding=base64")
	}
	if t.Node {
		// Node paths keep the existing job contract (std.fs.read via
		// jobs.Enqueue -> {status, job}). The Server can only slice lines or
		// transcode after the Node delivers /content, which this release does
		// not await synchronously, so those arguments are refused explicitly
		// instead of being silently ignored. encoding=base64 is raw byte
		// passthrough and needs no Server-side conversion.
		if lineMode || enc.IsText() {
			return nil, errors.New("SV_REQ102").WithDetail("line_start/line_count and text encodings are not available for Node paths in this release; use offset/length or encoding=base64")
		}
		opArgs := t.pathRef()
		if hasOff {
			opArgs["offset"] = offset
		}
		if hasLen {
			opArgs["length"] = length
		}
		return a.mcpEnqueueNodeOp(ctx, principalID, "file_read", t.NodeID, "std.fs.read", opArgs, "", 0, false, nil, nil)
	}
	if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", t.Raw, "std.fs.read"); e != nil {
		return nil, e
	}
	// PR-E4: the read-only screenshot area (/server/screenshots/<node_id>/...)
	// lives outside the CAS files table and is served from the screenshot
	// store after the same server_file.read authz check (default deny).
	if norm, ne := files.ValidatePath(t.Raw, files.PathInput{Mode: authz.PathModePOSIX, CaseSensitive: true}); ne != nil {
		return nil, ne
	} else if files.IsScreenshotAreaPath(norm) {
		return a.mcpFileReadScreenshot(ctx, norm, offset, length, hasOff, hasLen, lineMode)
	}
	latest, found, le := a.files.LatestByPath(ctx, t.Raw)
	if le != nil {
		return nil, le
	}
	if !found {
		return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
	}
	if lineMode {
		return a.mcpFileReadLines(ctx, latest, lineStart, hasLineStart, lineCount, hasLineCount, enc)
	}
	const maxReadWindow int64 = 8 << 20
	window := int64(1 << 20)
	if hasLen {
		window = length
	}
	if offset > latest.Size {
		offset = latest.Size
	}
	// Clamp the window before doing any arithmetic: offset+window can wrap
	// around int64 for a huge length (e.g. offset=2000,
	// length=9223372036854774784) and slip past the 8 MiB read limit (NG-2).
	if window > maxReadWindow {
		window = maxReadWindow
	}
	if offset >= maxReadWindow {
		window = 0
	} else if window > maxReadWindow-offset {
		window = maxReadWindow - offset
	}
	var slice []byte
	if window > 0 {
		var re *errors.Error
		slice, _, re = a.files.ReadRange(ctx, latest.ID, offset, window)
		if re != nil {
			return nil, re
		}
	}
	out := map[string]any{
		"path": latest.Path, "file_id": latest.ID, "size": latest.Size, "mime_type": latest.MimeType,
		"sha256": latest.BlobSHA256, "offset": offset, "length": len(slice),
		"eof": offset+int64(len(slice)) >= latest.Size,
	}
	switch {
	case enc == files.EncodingDefault:
		if utf8.Valid(slice) {
			out["content"] = string(slice)
		} else {
			out["content_base64"] = base64.StdEncoding.EncodeToString(slice)
		}
	case enc == files.EncodingBase64:
		// Raw byte passthrough: no conversion.
		out["encoding"] = string(files.EncodingBase64)
		out["content_base64"] = base64.StdEncoding.EncodeToString(slice)
	default:
		text, de := files.DecodeContentToText(slice, enc)
		if de != nil {
			return nil, de
		}
		out["encoding"] = string(enc)
		out["content"] = string(text)
	}
	return out, nil
}

// mcpFileReadLines implements the line-range form of file_read on a /server
// file: the whole file is strictly decoded into UTF-8 text (explicit encoding
// or charset detection) and lines [line_start, line_start+line_count) are
// returned. Each line keeps its terminating newline exactly as stored.
func (a *App) mcpFileReadLines(ctx context.Context, latest files.File, lineStart int64, hasLineStart bool,
	lineCount int64, hasLineCount bool, enc files.ContentEncoding) (any, *errors.Error) {
	const maxLineReadBytes int64 = 8 << 20
	if latest.Size > maxLineReadBytes {
		return nil, errors.New("SV_REQ501").WithDetail("file is too large for a line-based read (8 MiB limit); use offset/length")
	}
	data, _, re := a.files.ReadFile(ctx, latest.ID, latest.Size)
	if re != nil {
		return nil, re
	}
	if enc == files.EncodingDefault {
		detected, ok := files.ContentEncodingOf(files.DetectCharset(data))
		if !ok {
			return nil, errors.New("NP_ENC402").WithDetail("content is not decodable text; use encoding=base64 for raw bytes")
		}
		enc = detected
	}
	text, de := files.DecodeContentToText(data, enc)
	if de != nil {
		return nil, de
	}
	start := 1
	if hasLineStart {
		start = int(lineStart)
	}
	ls := files.SliceLines(text, start, int(lineCount), hasLineCount)
	return map[string]any{
		"path": latest.Path, "file_id": latest.ID, "size": latest.Size, "mime_type": latest.MimeType,
		"sha256": latest.BlobSHA256, "encoding": string(enc),
		"line_start": start, "line_count": ls.LineCount, "total_lines": ls.Total, "eof": ls.EOF,
		"content": string(ls.Content),
	}, nil
}

func (a *App) mcpFileWrite(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	t, e := mcpSplitTarget(args)
	if e != nil {
		return nil, e
	}
	content := mcpStr(args, "content")
	mode := strings.TrimSpace(mcpStr(args, "mode"))
	if mode == "" {
		mode = "overwrite"
	}
	enc, ee := files.ParseContentEncoding(mcpStr(args, "encoding"))
	if ee != nil {
		return nil, ee
	}
	if mode == "append" && enc != files.EncodingDefault {
		// Append keeps the existing file's charset (CRLF and BOM included);
		// an explicit encoding would double-encode it.
		return nil, errors.New("SV_REQ102").WithDetail("encoding cannot be combined with mode=append")
	}
	if t.Node {
		// The stored bytes depend on the encoding: base64 content is decoded
		// to raw bytes, text encodings are encoded into the charset (strict:
		// NP_ENC402 on an unrepresentable rune).
		payload, pe := files.DecodeContentBytes(content, enc)
		if pe != nil {
			return nil, pe
		}
		switch mode {
		case "create", "overwrite", "append":
		default:
			return nil, errors.New("MC_TOL101").WithDetail("mode must be create, overwrite or append")
		}
		sum := sha256.Sum256(payload)
		mime := strings.TrimSpace(mcpStr(args, "mime_type"))
		if mime == "" {
			if enc.IsText() {
				mime = "text/plain; charset=" + enc.IANA()
			} else {
				mime = "application/octet-stream"
			}
		}
		imRaw := strings.TrimSpace(mcpStr(args, "if_match"))
		// PR-E5: mount access (ro NP_OPS715, supports_if_match NP_OPS718),
		// allowed_mime (SV_FIL104) and the node_file.write grant on the
		// canonical path are checked before any job is enqueued.
		if e := a.nodeWritePathCheck(ctx, principalID, t, mime, imRaw != "" || mode == "append"); e != nil {
			return nil, e
		}
		var digest string
		if imRaw != "" {
			d, ok := normalizeNodeDigest(imRaw)
			if !ok {
				// Node files have no Server-side version number: "0" / "*" /
				// any non SHA-256 value can never match (NP_DAT603).
				return nil, errors.New("NP_DAT603").WithDetail("if_match must be the SHA-256 of the Node file content")
			}
			digest = d
		}
		idemKey := strings.TrimSpace(mcpStr(args, "idempotency_key"))
		if mode == "append" {
			// SNP std.fs.write has no append mode: read -> Server-side merge ->
			// write + if_match (spec v0.1 §3.5).
			return a.startNodeFileOp(ctx, principalID, t, nodeFileOpAppend, "", "", enc, payload, digest, idemKey, "file_write")
		}
		opArgs := t.pathRef()
		if mode == "create" {
			opArgs["if_mode"] = "create_only"
		} else {
			opArgs["if_mode"] = "overwrite"
		}
		if digest != "" {
			opArgs["if_mode"] = "if_match"
			opArgs["if_match"] = "sha256:" + digest
		}
		opArgs["content"] = map[string]any{
			"direction": "upload", "size": len(payload),
			"sha256": "sha256:" + hex.EncodeToString(sum[:]), "mime_type": mime,
		}
		if enc.IsText() {
			opArgs["charset_hint"] = enc.IANA()
		}
		res, re := a.mcpEnqueueNodeOpResult(ctx, principalID, "file_write", t.NodeID, "std.fs.write", opArgs, idemKey, 0, false, nil, nil, &payload)
		if re != nil {
			return nil, re
		}
		return res, nil
	}
	return a.mcpWithIdem(ctx, principalID, "file_write", args, func() (any, *errors.Error) {
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.write", t.Raw, "std.fs.write"); e != nil {
			return nil, e
		}
		norm, ne := files.ValidatePath(t.Raw, files.PathInput{Mode: authz.PathModePOSIX, CaseSensitive: true})
		if ne != nil {
			return nil, ne
		}
		if _, exists, le := a.files.LatestByPath(ctx, t.Raw); le != nil {
			return nil, le
		} else if exists && mode == "create" {
			return nil, errors.New("SV_FIL401").WithDetail("file already exists")
		}
		switch mode {
		case "create", "overwrite", "append":
		default:
			return nil, errors.New("MC_TOL101").WithDetail("mode must be create, overwrite or append")
		}
		payload, pe := files.DecodeContentBytes(content, enc)
		if pe != nil {
			return nil, pe
		}
		mime := strings.TrimSpace(mcpStr(args, "mime_type"))
		if mime == "" && enc.IsText() {
			mime = "text/plain; charset=" + enc.IANA()
		}
		in := files.WriteInput{
			PrincipalID: principalID, Path: norm, Content: payload,
			IfMatch: strings.TrimSpace(mcpStr(args, "if_match")), MimeType: mime,
			Append: mode == "append", Mode: authz.PathModePOSIX, CaseSensitive: true,
		}
		return a.files.WriteFile(ctx, in)
	})
}

func (a *App) mcpFileEdit(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	t, e := mcpSplitTarget(args)
	if e != nil {
		return nil, e
	}
	oldStr := mcpStr(args, "old_string")
	newStr := mcpStr(args, "new_string")
	if oldStr == "" {
		return nil, errors.New("MC_TOL101").WithDetail("old_string must not be empty")
	}
	enc, ee := files.ParseContentEncoding(mcpStr(args, "encoding"))
	if ee != nil {
		return nil, ee
	}
	if t.Node {
		// PR-D1/PR-E5: Node file_edit follows std.fs.stat -> std.fs.read
		// (schema-valid download descriptor) -> Server-side diff ->
		// std.fs.write + if_match. Phase 1 enqueues the std.fs.stat job; the
		// jobs result hook resumes the continuation (advanceNodeFileOpFromStat
		// then applyNodeFileEdit).
		if e := a.nodeWritePathCheck(ctx, principalID, t, "", true); e != nil {
			return nil, e
		}
		imRaw := strings.TrimSpace(mcpStr(args, "if_match"))
		var digest string
		if imRaw != "" {
			d, ok := normalizeNodeDigest(imRaw)
			if !ok {
				return nil, errors.New("NP_DAT603").WithDetail("if_match must be the SHA-256 of the Node file content")
			}
			digest = d
		}
		return a.startNodeFileOp(ctx, principalID, t, nodeFileOpEdit, oldStr, newStr, enc, nil, digest, strings.TrimSpace(mcpStr(args, "idempotency_key")), "file_edit")
	}
	return a.mcpWithIdem(ctx, principalID, "file_edit", args, func() (any, *errors.Error) {
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.write", t.Raw, "std.fs.write"); e != nil {
			return nil, e
		}
		norm, ne := files.ValidatePath(t.Raw, files.PathInput{Mode: authz.PathModePOSIX, CaseSensitive: true})
		if ne != nil {
			return nil, ne
		}
		latest, found, le := a.files.LatestByPath(ctx, t.Raw)
		if le != nil {
			return nil, le
		}
		if !found {
			return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
		}
		if im := strings.TrimSpace(mcpStr(args, "if_match")); im != "" && !files.MatchIfMatch(im, latest.BlobSHA256, latest.Version) {
			return nil, errors.New("SV_FIL402").WithDetail("if_match does not match the current file version")
		}
		if latest.Size > 1<<20 {
			return nil, errors.New("MC_TOL401").WithDetail("file is too large for an inline edit")
		}
		data, _, re := a.files.ReadFile(ctx, latest.ID, int64(latest.Size)+1)
		if re != nil {
			return nil, re
		}
		updated, ae := applyFileEdit(data, oldStr, newStr, enc)
		if ae != nil {
			return nil, ae
		}
		return a.files.WriteFile(ctx, files.WriteInput{
			PrincipalID: principalID, Path: norm, Content: updated,
			IfMatch: latest.BlobSHA256, MimeType: latest.MimeType,
			Mode: authz.PathModePOSIX, CaseSensitive: true,
		})
	})
}

func (a *App) mcpFileMkdir(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	t, e := mcpSplitTarget(args)
	if e != nil {
		return nil, e
	}
	parents := mcpBool(args, "parents")
	if t.Node {
		if e := a.nodeWritePathCheck(ctx, principalID, t, "", false); e != nil {
			return nil, e
		}
		opArgs := t.pathRef()
		if parents {
			opArgs["parents"] = true
		}
		return a.mcpEnqueueNodeOp(ctx, principalID, "file_mkdir", t.NodeID, "std.fs.mkdir", opArgs, "", 0, false, nil, nil)
	}
	if e := a.mcpServerFileAuth(ctx, principalID, "server_file.write", t.Raw, "std.fs.mkdir"); e != nil {
		return nil, e
	}
	norm, me := a.files.Mkdir(ctx, principalID, t.Raw, parents)
	if me != nil {
		return nil, me
	}
	return map[string]any{"path": norm, "created": true}, nil
}

func (a *App) mcpFileCopy(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	src, dst := mcpStr(args, "src"), mcpStr(args, "dst")
	if strings.HasPrefix(src, "/nodes/") || strings.HasPrefix(dst, "/nodes/") {
		return nil, errors.New("MC_TOL401").WithDetail("cross-prefix node copies are not supported; use file_read + file_write")
	}
	overwrite := mcpBool(args, "overwrite")
	return a.mcpWithIdem(ctx, principalID, "file_copy", args, func() (any, *errors.Error) {
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", src, "file_copy"); e != nil {
			return nil, e
		}
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.write", dst, "file_copy"); e != nil {
			return nil, e
		}
		return a.mcpCopyServerFile(ctx, principalID, src, dst, overwrite)
	})
}

func (a *App) mcpCopyServerFile(ctx context.Context, principalID, src, dst string, overwrite bool) (any, *errors.Error) {
	from, found, fe := a.files.LatestByPath(ctx, src)
	if fe != nil {
		return nil, fe
	}
	if !found {
		return nil, errors.New("SV_FIL301").WithDetail("source file does not exist")
	}
	to, exists, te := a.files.LatestByPath(ctx, dst)
	if te != nil {
		return nil, te
	}
	if exists && !overwrite {
		return nil, errors.New("SV_FIL401").WithDetail("destination file already exists")
	}
	if from.Size > 8<<20 {
		return nil, errors.New("MC_TOL401").WithDetail("source file is too large for an inline copy")
	}
	data, _, re := a.files.ReadFile(ctx, from.ID, from.Size+1)
	if re != nil {
		return nil, re
	}
	normDst, ne := files.ValidatePath(dst, files.PathInput{Mode: authz.PathModePOSIX, CaseSensitive: true})
	if ne != nil {
		return nil, ne
	}
	in := files.WriteInput{PrincipalID: principalID, Path: normDst, Content: data, MimeType: from.MimeType, Mode: authz.PathModePOSIX, CaseSensitive: true}
	if exists {
		in.IfMatch = to.BlobSHA256
	}
	return a.files.WriteFile(ctx, in)
}

func (a *App) mcpFileMove(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	srcRaw, dstRaw := mcpStr(args, "src"), mcpStr(args, "dst")
	if strings.HasPrefix(srcRaw, "/nodes/") || strings.HasPrefix(dstRaw, "/nodes/") {
		// Node-side move maps to std.fs.move on the same node.
		srcArgs := map[string]any{"path": srcRaw}
		dstArgs := map[string]any{"path": dstRaw}
		st, se := mcpSplitTarget(srcArgs)
		if se != nil {
			return nil, se
		}
		dt, de := mcpSplitTarget(dstArgs)
		if de != nil {
			return nil, de
		}
		if !st.Node || !dt.Node || st.NodeID != dt.NodeID {
			return nil, errors.New("MC_TOL101").WithDetail("src and dst must be on the same node")
		}
		if e := a.nodeWritePathCheck(ctx, principalID, st, "", false); e != nil {
			return nil, e
		}
		if e := a.nodeWritePathCheck(ctx, principalID, dt, "", false); e != nil {
			return nil, e
		}
		opArgs := map[string]any{"src": st.pathRef(), "dst": dt.pathRef()}
		if mcpBool(args, "overwrite") {
			opArgs["if_mode"] = "overwrite"
		} else {
			opArgs["if_mode"] = "create_only"
		}
		return a.mcpEnqueueNodeOp(ctx, principalID, "file_move", st.NodeID, "std.fs.move", opArgs, mcpStr(args, "idempotency_key"), 0, false, nil, nil)
	}
	overwrite := mcpBool(args, "overwrite")
	return a.mcpWithIdem(ctx, principalID, "file_move", args, func() (any, *errors.Error) {
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", srcRaw, "file_move"); e != nil {
			return nil, e
		}
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.write", dstRaw, "file_move"); e != nil {
			return nil, e
		}
		from, found, fe := a.files.LatestByPath(ctx, srcRaw)
		if fe != nil {
			return nil, fe
		}
		if !found {
			return nil, errors.New("SV_FIL301").WithDetail("source file does not exist")
		}
		moved, me := a.mcpCopyServerFile(ctx, principalID, srcRaw, dstRaw, overwrite)
		if me != nil {
			return nil, me
		}
		if de := a.files.DeleteFile(ctx, from.ID); de != nil {
			return nil, de
		}
		return map[string]any{"moved": true, "from": srcRaw, "to": dstRaw, "file": moved}, nil
	})
}

func (a *App) mcpFileDelete(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	t, e := mcpSplitTarget(args)
	if e != nil {
		return nil, e
	}
	if t.Node {
		if e := a.nodeWritePathCheck(ctx, principalID, t, "", false); e != nil {
			return nil, e
		}
		return a.mcpEnqueueNodeOp(ctx, principalID, "file_delete", t.NodeID, "std.fs.delete", t.pathRef(), mcpStr(args, "idempotency_key"), 0, false, nil, nil)
	}
	return a.mcpWithIdem(ctx, principalID, "file_delete", args, func() (any, *errors.Error) {
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.delete", t.Raw, "std.fs.delete"); e != nil {
			return nil, e
		}
		latest, found, le := a.files.LatestByPath(ctx, t.Raw)
		if le != nil {
			return nil, le
		}
		if !found {
			return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
		}
		if de := a.files.DeleteFile(ctx, latest.ID); de != nil {
			return nil, de
		}
		return map[string]any{"deleted": true, "file_id": latest.ID, "path": latest.Path}, nil
	})
}

func (a *App) mcpFileSearch(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	folder := strings.TrimSpace(mcpStr(args, "folder"))
	if folder == "" {
		folder = "/server"
	}
	if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", folder, "file_search"); e != nil {
		return nil, e
	}
	limit := 50
	if v, ok := mcpInt(args, "limit"); ok {
		limit = int(v)
	}
	res, e := a.files.Search(ctx, files.SearchInput{Folder: folder, Query: mcpStr(args, "query"), Limit: limit})
	if e != nil {
		return nil, e
	}
	if res == nil {
		res = []files.File{}
	}
	return map[string]any{"files": res}, nil
}

func (a *App) mcpFileArchive(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	paths := mcpStrings(args, "paths")
	if len(paths) == 0 {
		return nil, errors.New("MC_TOL101").WithDetail("paths must contain at least one /server path")
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/nodes/") {
			return nil, errors.New("MC_TOL101").WithDetail("file_archive only accepts /server paths")
		}
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", p, "file_archive"); e != nil {
			return nil, e
		}
	}
	return a.files.Archive(ctx, files.ArchiveInput{PrincipalID: principalID, Paths: paths})
}

func (a *App) mcpFileExtract(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	sha := strings.ToLower(strings.TrimSpace(mcpStr(args, "sha256")))
	folder := strings.TrimSpace(mcpStr(args, "folder"))
	if folder == "" {
		folder = "/server/extracted"
	}
	if e := a.mcpServerFileAuth(ctx, principalID, "server_file.write", folder, "file_extract"); e != nil {
		return nil, e
	}
	return a.files.Extract(ctx, files.ExtractInput{PrincipalID: principalID, SHA256: sha, Folder: folder})
}

func (a *App) mcpFileProbe(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	sha := strings.ToLower(strings.TrimSpace(mcpStr(args, "sha256")))
	if sha == "" {
		raw := strings.TrimSpace(mcpStr(args, "path"))
		if raw == "" {
			return nil, errors.New("MC_TOL101").WithDetail("sha256 or path is required")
		}
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", raw, "file_probe"); e != nil {
			return nil, e
		}
		latest, found, le := a.files.LatestByPath(ctx, raw)
		if le != nil {
			return nil, le
		}
		if !found {
			return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
		}
		sha = latest.BlobSHA256
	}
	return a.files.Probe(ctx, sha)
}

func (a *App) mcpFileVersions(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	id := strings.TrimSpace(mcpStr(args, "file_id"))
	raw := strings.TrimSpace(mcpStr(args, "path"))
	if id == "" {
		if raw == "" {
			return nil, errors.New("MC_TOL101").WithDetail("file_id or path is required")
		}
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", raw, "file_versions"); e != nil {
			return nil, e
		}
		latest, found, le := a.files.LatestByPath(ctx, raw)
		if le != nil {
			return nil, le
		}
		if !found {
			return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
		}
		id = latest.ID
	} else {
		f, ge := a.files.GetFile(ctx, id)
		if ge != nil {
			return nil, ge
		}
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.read", f.Path, "file_versions"); e != nil {
			return nil, e
		}
	}
	vs, e := a.files.Versions(ctx, id)
	if e != nil {
		return nil, e
	}
	if vs == nil {
		vs = []files.VersionView{}
	}
	return map[string]any{"versions": vs}, nil
}

func (a *App) mcpFileRestore(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	id := strings.TrimSpace(mcpStr(args, "file_id"))
	f, ge := a.files.GetFile(ctx, id)
	if ge != nil {
		return nil, ge
	}
	if e := a.mcpServerFileAuth(ctx, principalID, "server_file.write", f.Path, "file_restore"); e != nil {
		return nil, e
	}
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	return a.RestoreFile(ctx, actor, id)
}

func (a *App) mcpFileShareCreate(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	return a.mcpWithIdem(ctx, principalID, "file_share_create", args, func() (any, *errors.Error) {
		var target files.File
		if id := strings.TrimSpace(mcpStr(args, "file_id")); id != "" {
			f, ge := a.files.GetFile(ctx, id)
			if ge != nil {
				return nil, ge
			}
			target = f
		} else if raw := strings.TrimSpace(mcpStr(args, "path")); raw != "" {
			f, found, le := a.files.LatestByPath(ctx, raw)
			if le != nil {
				return nil, le
			}
			if !found {
				return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
			}
			target = f
		} else {
			return nil, errors.New("MC_TOL101").WithDetail("file_id or path is required")
		}
		if e := a.mcpServerFileAuth(ctx, principalID, "server_file.share", target.Path, "file_share_create"); e != nil {
			return nil, e
		}
		if !a.ShareEnabled(ctx) {
			return nil, errors.New("SV_AUT204").WithDetail("file sharing is disabled")
		}
		in := files.ShareCreateInput{FileID: target.ID, CreatedBy: principalID}
		if v, ok := mcpInt(args, "ttl_sec"); ok {
			in.TTLSec = v
		}
		if v, ok := mcpInt(args, "max_hits"); ok {
			in.MaxHits = int(v)
		}
		return a.files.CreateShare(ctx, in)
	})
}

func (a *App) mcpFileShareList(ctx context.Context, principalID string) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	all, e := a.files.ListShares(ctx)
	if e != nil {
		return nil, e
	}
	out := make([]files.ShareView, 0, len(all))
	for _, s := range all {
		if s.CreatedBy == principalID {
			// List responses never carry the plaintext token.
			s.Token = ""
			out = append(out, s)
		}
	}
	return map[string]any{"shares": out}, nil
}

func (a *App) mcpFileShareRevoke(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	id := strings.TrimSpace(mcpStr(args, "share_id"))
	sh, e := a.files.GetShare(ctx, id)
	if e != nil {
		return nil, e
	}
	if sh.CreatedBy != principalID {
		return nil, errors.New("SV_AUT201").WithDetail("share belongs to another principal")
	}
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	return a.RevokeShare(ctx, actor, id)
}

func (a *App) mcpFileStats(ctx context.Context) (any, *errors.Error) {
	if e := a.requireFiles(); e != nil {
		return nil, e
	}
	return a.files.Stats(ctx)
}

// ---------------------------------------------------------------- std.* node mapping

// mcpNodeOpArgs copies the tool arguments for a Node operation, removing the
// MCP-only control fields (node_id, timeout_ms, idempotency_key, async and the
// live ffps controls handled separately).
func mcpNodeOpArgs(args map[string]any, strip ...string) map[string]any {
	skip := map[string]bool{"node_id": true, "timeout_ms": true, "idempotency_key": true, "async": true}
	for _, s := range strip {
		skip[s] = true
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if skip[k] {
			continue
		}
		out[k] = v
	}
	return out
}

// mcpNodeMapped executes a std.* operation through jobs.Enqueue on node_id.
// The operation name is the SNP std.* name; all authorization (stops, signs,
// guardrails, grants, operation approval) happens inside jobs.Enqueue, so an
// MCP call and a Console job enqueue are denied with the same code.
func (a *App) mcpNodeMapped(ctx context.Context, principalID, tool, op string, args map[string]any, shellExec bool) (any, *errors.Error) {
	nodeID := strings.TrimSpace(mcpStr(args, "node_id"))
	if nodeID == "" {
		return nil, errors.New("MC_TOL101").WithDetail("node_id is required")
	}
	opArgs := mcpNodeOpArgs(args)
	timeoutMs, _ := mcpInt(args, "timeout_ms")
	approvalKind := "node_call"
	if shellExec {
		approvalKind = "command_run"
	}
	if e := a.requireJobs(); e != nil {
		return nil, e
	}
	raw, err := json.Marshal(opArgs)
	if err != nil {
		return nil, errors.New("MC_TOL101").WithDetail("arguments cannot be encoded")
	}
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	res, e := a.EnqueueJob(ctx, actor, jobs.EnqueueInput{
		PrincipalID: principalID, NodeID: nodeID, Operation: op, Args: raw,
		TimeoutSec:     mcpTimeoutSec(timeoutMs),
		IdempotencyKey: strings.TrimSpace(mcpStr(args, "idempotency_key")),
		Endpoint:       "mcp:" + tool, ApprovalKind: approvalKind,
	})
	if e != nil {
		return nil, e
	}
	return res, nil
}

func (a *App) mcpScreenshot(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	nodeID := strings.TrimSpace(mcpStr(args, "node_id"))
	if nodeID == "" {
		return nil, errors.New("MC_TOL101").WithDetail("node_id is required")
	}
	opArgs := mcpNodeOpArgs(args, "fps", "max_frames")
	live := mcpBool(args, "live")
	if v, ok := opArgs["live"]; ok {
		if b, ok2 := v.(bool); ok2 && b {
			live = true
		}
	}
	var fpsPtr, maxPtr *int
	if v, ok := mcpInt(args, "fps"); ok {
		if v < 1 || v > jobs.MaxFPS {
			return nil, errors.New("MC_TOL101").WithDetail("fps must be an integer in 1..10")
		}
		f := int(v)
		fpsPtr = &f
	}
	if v, ok := mcpInt(args, "max_frames"); ok {
		m := int(v)
		maxPtr = &m
	}
	timeoutMs, _ := mcpInt(args, "timeout_ms")
	// The screenshot tool returns the job (and, once delivered, the stored
	// /server/screenshots/<node_id>/... path). It never auto-generates URLs.
	return a.mcpEnqueueNodeOp(ctx, principalID, "screenshot", nodeID, "std.desktop.screenshot", opArgs,
		mcpStr(args, "idempotency_key"), timeoutMs, live, fpsPtr, maxPtr)
}

func (a *App) mcpWindowInput(ctx context.Context, principalID string, args map[string]any) (any, *errors.Error) {
	nodeID := strings.TrimSpace(mcpStr(args, "node_id"))
	if nodeID == "" {
		return nil, errors.New("MC_TOL101").WithDetail("node_id is required")
	}
	windowID := mcpStr(args, "window_id")
	screen := mcpStr(args, "screen")
	opArgs := mcpNodeOpArgs(args)
	timeoutMs, _ := mcpInt(args, "timeout_ms")
	idem := mcpStr(args, "idempotency_key")
	// An empty window_id MUST NOT fall back to "screen": window-target input
	// (std.input.send) and screen-target input (std.input.send_screen) are
	// separate operations with separate grants and approvals.
	if strings.TrimSpace(windowID) != "" {
		return a.mcpEnqueueNodeOp(ctx, principalID, "window_input", nodeID, "std.input.send", opArgs, idem, timeoutMs, false, nil, nil)
	}
	if strings.TrimSpace(screen) != "" {
		delete(opArgs, "window_id")
		return a.mcpEnqueueNodeOp(ctx, principalID, "window_input", nodeID, "std.input.send_screen", opArgs, idem, timeoutMs, false, nil, nil)
	}
	return nil, errors.New("MC_TOL101").WithDetail("window_input requires a non-empty window_id or an explicit screen target (screen, screen:all or monitor:<n>)")
}
