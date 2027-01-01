package mcpentry

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/store"
)

// testAliasOp is an x.* operation with the four segments that
// guardrails.CreateMCPAlias requires (x.<reverse-domain>.<group>.<action>).
const testAliasOp = "x.acme.tools.probe"

// declareApprovedXOp declares and approves testAliasOp on the test node so
// jobs.Enqueue accepts it for a principal with the node.operation grant.
func declareApprovedXOp(t *testing.T, e *mcpEnv) {
	t.Helper()
	ops, err := e.st.NodeOperationList(e.ctx, e.nodeID)
	if err != nil {
		t.Fatalf("NodeOperationList: %v", err)
	}
	decls := make([]store.ManifestOperationDecl, 0, len(ops)+1)
	for _, o := range ops {
		if o.OpName == testAliasOp {
			continue
		}
		decls = append(decls, store.ManifestOperationDecl{
			OpName: o.OpName, OperationHash: o.OperationHash, Risk: o.Risk,
			ExclusiveGroup: o.ExclusiveGroup, Idempotent: o.Idempotent, Cancellable: o.Cancellable,
			InputSchemaJSON: o.InputSchemaJSON, OutputSchemaJSON: o.OutputSchemaJSON,
		})
	}
	decls = append(decls, store.ManifestOperationDecl{OpName: testAliasOp, OperationHash: "sha256:" + testAliasOp})
	if err := e.st.NodeManifestPut(e.ctx, store.ManifestPutParams{
		NodeID: e.nodeID, ManifestHash: "sha256:test", RawJSON: "{}", DocsJSON: "{}",
		Now: e.clock.Now().Unix(), Operations: decls,
	}); err != nil {
		t.Fatalf("NodeManifestPut: %v", err)
	}
	if _, ae := e.core.Nodes().ApproveOperation(e.ctx, e.nodeID, testAliasOp, "owner_1", true, "test"); ae != nil {
		t.Fatalf("ApproveOperation(%s): %v", testAliasOp, ae)
	}
}

// PR-D3 (M-03): registered x.* MCP aliases are promoted into tools/list under
// their short alias name and tools/call delegates them to node_call semantics
// through jobs.Enqueue (authz.Evaluate included). With no aliases registered
// the golden tools/list bytes stay unchanged.
func TestMCPAliasPromotionCallAndDelete(t *testing.T) {
	e := newMCPEnv(t)
	declareApprovedXOp(t, e)

	// Baseline: no aliases registered -> 55-tool golden, byte-identical.
	_, env := e.modernToolsList("ai_1")
	baseline := string(env.Result)
	compareGolden(t, "tools_list_default.golden.json", env.Result)

	// Register a fixed-node alias for an approved x.* operation.
	al, ee := e.core.CreateMCPAlias(e.ctx, coreActor("owner_1"), core.MCPAliasInput{
		Alias: "probe", Operation: testAliasOp, NodeID: e.nodeID, Description: "Probe node health",
	})
	if ee != nil {
		t.Fatalf("CreateMCPAlias(probe): %v", ee)
	}
	if !strings.HasPrefix(al.ID, "al_") {
		t.Fatalf("alias id = %q, want al_ prefix", al.ID)
	}

	// tools/list exposes the alias as a 56th tool with node_call-shaped args.
	rec, env := e.modernToolsList("ai_1")
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("tools/list with alias = %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Tools []WireTool `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &list); err != nil {
		t.Fatalf("tools/list result: %v", err)
	}
	if len(list.Tools) != 56 {
		t.Fatalf("tools/list with one alias = %d tools, want 56", len(list.Tools))
	}
	var aliasTool *WireTool
	counts := map[string]int{}
	for i := range list.Tools {
		counts[list.Tools[i].Name]++
		if list.Tools[i].Name == "probe" {
			aliasTool = &list.Tools[i]
		}
	}
	if counts["probe"] != 1 || aliasTool == nil {
		t.Fatalf("alias tool probe count = %d, want 1", counts["probe"])
	}
	if !strings.Contains(aliasTool.Description, testAliasOp) || !strings.Contains(aliasTool.Description, "Probe node health") {
		t.Fatalf("alias description = %q, want operation and registered description", aliasTool.Description)
	}
	props, _ := aliasTool.InputSchema["properties"].(map[string]any)
	if props == nil {
		t.Fatalf("alias inputSchema has no properties: %v", aliasTool.InputSchema)
	}
	if _, hasNodeID := props["node_id"]; hasNodeID {
		t.Fatalf("fixed-node alias must not accept a node_id argument: %v", props)
	}
	for _, k := range []string{"args", "timeout_ms", "async", "idempotency_key"} {
		if _, ok := props[k]; !ok {
			t.Errorf("alias inputSchema missing property %q: %v", k, props)
		}
	}

	// tools/call with the alias name queues a job for the alias operation via
	// node_call -> jobs.Enqueue.
	var queued struct {
		Status string `json:"status"`
		Job    struct {
			ID             string         `json:"id"`
			NodeID         string         `json:"node_id"`
			Operation      string         `json:"operation"`
			Args           map[string]any `json:"args"`
			IdempotencyKey string         `json:"idempotency_key"`
		} `json:"job"`
	}
	rec, env = e.modernCall("ai_1", "probe", map[string]any{
		"args":            map[string]any{"a": 1},
		"idempotency_key": "alias-key-1",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("alias tools/call = %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &queued)
	if queued.Status != "queued" || queued.Job.ID == "" {
		t.Fatalf("alias call result = %+v", queued)
	}
	if queued.Job.Operation != testAliasOp || queued.Job.NodeID != e.nodeID {
		t.Fatalf("alias call job = op %q node %q, want x.acme.probe on %s", queued.Job.Operation, queued.Job.NodeID, e.nodeID)
	}
	if got, ok := queued.Job.Args["a"]; !ok || got != float64(1) {
		t.Fatalf("alias call job args = %v, want {\"a\":1}", queued.Job.Args)
	}
	if queued.Job.IdempotencyKey != "alias-key-1" {
		t.Fatalf("alias call idempotency_key = %q, want alias-key-1", queued.Job.IdempotencyKey)
	}

	// The same idempotency_key replays the job through jobs.Enqueue.
	_, replayEnv := e.modernCall("ai_1", "probe", map[string]any{
		"args":            map[string]any{"a": 1},
		"idempotency_key": "alias-key-1",
	}, nil)
	var replay struct {
		Status string `json:"status"`
		Job    struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	parseToolJSON(t, replayEnv, &replay)
	if replay.Status != "replayed" || replay.Job.ID != queued.Job.ID {
		t.Fatalf("alias idempotent retry = %+v, want replayed job %s", replay, queued.Job.ID)
	}

	// The audit log records the alias name as the MCP tool.
	sawAliasAudit := false
	for _, row := range e.auditLogs() {
		if row.Action == "mcp.tool.called" && row.TargetID == "probe" {
			sawAliasAudit = true
			if row.ActorID != "ai_1" {
				t.Errorf("alias audit actor = %s, want ai_1", row.ActorID)
			}
		}
	}
	if !sawAliasAudit {
		t.Fatal("no mcp.tool.called audit row for alias probe")
	}

	// Authorization is not bypassed: a principal without a grant is denied
	// with the same code as a direct jobs.Enqueue.
	_, noEnv := e.modernCall("ai_no", "probe", map[string]any{"args": map[string]any{}}, nil)
	noCode := toolErrorCode(t, noEnv)
	_, jerr := e.jobs.Enqueue(e.ctx, jobs.EnqueueInput{
		PrincipalID: "ai_no", NodeID: e.nodeID, Operation: testAliasOp, Args: json.RawMessage(`{}`),
	})
	if jerr == nil {
		t.Fatal("direct jobs.Enqueue unexpectedly allowed ai_no")
	}
	if noCode != jerr.Code {
		t.Fatalf("alias denial code = %s, want same code as jobs.Enqueue (%s)", noCode, jerr.Code)
	}

	// A fixed-node alias refuses an overriding node_id (schema violation).
	rec, over := e.modernCall("ai_1", "probe", map[string]any{"node_id": "node_other", "args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || over.Error == nil || over.Error.Data["suzume_code"] != "MC_TOL101" {
		t.Fatalf("fixed-node alias with node_id = %d %s, want MC_TOL101", rec.Code, rec.Body.String())
	}

	// A second alias without node_id: node_id is required in the arguments and
	// is forwarded to jobs.Enqueue when supplied.
	anyAlias, ee := e.core.CreateMCPAlias(e.ctx, coreActor("owner_1"), core.MCPAliasInput{
		Alias: "probe_any", Operation: testAliasOp,
	})
	if ee != nil {
		t.Fatalf("CreateMCPAlias(probe_any): %v", ee)
	}
	_, names := e.toolsListNames("ai_1")
	if len(names) != 57 || !containsString(names, "probe_any") {
		t.Fatalf("tools/list with two aliases = %d tools (%v), want 57 including probe_any", len(names), names)
	}
	rec, noNode := e.modernCall("ai_1", "probe_any", map[string]any{"args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || noNode.Error == nil || noNode.Error.Data["suzume_code"] != "MC_TOL101" {
		t.Fatalf("node-less alias without node_id = %d %s, want MC_TOL101", rec.Code, rec.Body.String())
	}
	rec, withNode := e.modernCall("ai_1", "probe_any", map[string]any{"node_id": e.nodeID, "args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || withNode.Error != nil {
		t.Fatalf("node-less alias with node_id = %d %s", rec.Code, rec.Body.String())
	}
	var queued2 struct {
		Status string `json:"status"`
		Job    struct {
			NodeID    string `json:"node_id"`
			Operation string `json:"operation"`
		} `json:"job"`
	}
	parseToolJSON(t, withNode, &queued2)
	if queued2.Status != "queued" || queued2.Job.Operation != testAliasOp || queued2.Job.NodeID != e.nodeID {
		t.Fatalf("node-less alias job = %+v", queued2)
	}

	// Deleting the first alias removes it from tools/list and tools/call fails
	// with the unknown-tool error MC_TOL301.
	if de := e.core.DeleteMCPAlias(e.ctx, coreActor("owner_1"), al.ID); de != nil {
		t.Fatalf("DeleteMCPAlias(probe): %v", de)
	}
	_, names = e.toolsListNames("ai_1")
	if len(names) != 56 || containsString(names, "probe") || !containsString(names, "probe_any") {
		t.Fatalf("tools/list after deleting probe = %d tools (%v)", len(names), names)
	}
	rec, gone := e.modernCall("ai_1", "probe", map[string]any{"args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || gone.Error == nil || gone.Error.Code != -32602 || gone.Error.Data["suzume_code"] != "MC_TOL301" {
		t.Fatalf("deleted alias tools/call = %d %s, want -32602 MC_TOL301", rec.Code, rec.Body.String())
	}

	// Deleting the last alias restores the byte-identical golden tools/list.
	if de := e.core.DeleteMCPAlias(e.ctx, coreActor("owner_1"), anyAlias.ID); de != nil {
		t.Fatalf("DeleteMCPAlias(probe_any): %v", de)
	}
	_, env3 := e.modernToolsList("ai_1")
	if string(env3.Result) != baseline {
		t.Fatal("tools/list after deleting all aliases differs from the initial golden baseline")
	}
	compareGolden(t, "tools_list_default.golden.json", env3.Result)
}

// Aliases whose names collide with a built-in tool (standard, optional ai_* or
// the reserved dev_ prefix) are never promoted and never overwrite the
// built-in tool.
func TestMCPAliasNamesDoNotOverwriteBuiltins(t *testing.T) {
	e := newMCPEnv(t, withAIToolsEnabled)
	declareApprovedXOp(t, e)

	for _, in := range []core.MCPAliasInput{
		{Alias: "whoami", Operation: testAliasOp, NodeID: e.nodeID},
		{Alias: "ai_task", Operation: testAliasOp, NodeID: e.nodeID},
		{Alias: "dev_acme_echo", Operation: testAliasOp, NodeID: e.nodeID},
	} {
		if _, ee := e.core.CreateMCPAlias(e.ctx, coreActor("owner_1"), in); ee != nil {
			t.Fatalf("CreateMCPAlias(%s): %v", in.Alias, ee)
		}
	}

	// The ai-enabled golden tools/list is untouched (59 tools).
	rec, env := e.modernToolsList("ai_1")
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("tools/list with colliding aliases = %d %s", rec.Code, rec.Body.String())
	}
	compareGolden(t, "tools_list_ai_enabled.golden.json", env.Result)
	var list struct {
		Tools []WireTool `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &list); err != nil {
		t.Fatalf("tools/list result: %v", err)
	}
	if len(list.Tools) != 59 {
		t.Fatalf("tools/list with colliding aliases = %d tools, want 59", len(list.Tools))
	}
	counts := map[string]int{}
	for _, tl := range list.Tools {
		counts[tl.Name]++
	}
	if counts["whoami"] != 1 || counts["ai_task"] != 1 || counts["dev_acme_echo"] != 0 {
		t.Fatalf("built-in tool counts = whoami:%d ai_task:%d dev_acme_echo:%d", counts["whoami"], counts["ai_task"], counts["dev_acme_echo"])
	}

	// whoami still behaves as the standard tool, not the alias.
	_, whoEnv := e.modernCall("ai_1", "whoami", map[string]any{}, nil)
	if whoEnv.Error != nil {
		t.Fatalf("whoami: %+v", whoEnv.Error)
	}
	var who struct {
		ID  string         `json:"id"`
		Job map[string]any `json:"job"`
	}
	parseToolJSON(t, whoEnv, &who)
	if who.ID != "ai_1" || who.Job != nil {
		t.Fatalf("whoami returned %+v, want the standard whoami result", who)
	}

	// ai_task still behaves as the standard optional AI tool (it requires the
	// sampling capability and reaches the built-in ai_task dispatch, not the
	// alias).
	_, aiEnv := e.modernCall("ai_1", "ai_task", map[string]any{"prompt": "hi"}, map[string]any{"sampling": map[string]any{}})
	if aiEnv.Error != nil {
		t.Fatalf("ai_task must be the built-in tool, not the alias: %+v", aiEnv.Error)
	}
	if code := toolErrorCode(t, aiEnv); code != "SV_SYS901" {
		t.Fatalf("ai_task code = %s, want SV_SYS901 from the built-in ai_task", code)
	}

	// A dev_-prefixed alias is not promoted, so the name is unknown until the
	// experimental dev.* operation itself is enabled.
	rec, devEnv := e.modernCall("ai_1", "dev_acme_echo", map[string]any{"node_id": e.nodeID, "args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || devEnv.Error == nil || devEnv.Error.Data["suzume_code"] != "MC_TOL301" {
		t.Fatalf("reserved dev_ alias call = %d %s, want MC_TOL301", rec.Code, rec.Body.String())
	}

	// Enabling dev.acme.echo exposes the dev_ tool exactly once and the dev
	// tool wins over the colliding alias (pending op -> SV_AUT201 isError).
	feat, fe := e.core.GetFeatures(e.ctx)
	if fe != nil {
		t.Fatalf("GetFeatures: %v", fe)
	}
	body := []byte(`{"experimental_features":{"dev.acme.echo":true},"mcp":{"ai_tools_enabled":true,"static_bearer_enabled":true}}`)
	if _, fe = e.core.PutFeatures(e.ctx, coreActor("owner_1"), feat.ETag, body); fe != nil {
		t.Fatalf("PutFeatures: %v", fe)
	}
	_, names := e.toolsListNames("ai_1")
	devCount := 0
	for _, n := range names {
		if n == "dev_acme_echo" {
			devCount++
		}
	}
	if devCount != 1 || len(names) != 60 {
		t.Fatalf("dev_acme_echo count = %d, tools = %d, want 1 and 60", devCount, len(names))
	}
	rec, devCall := e.modernCall("ai_1", "dev_acme_echo", map[string]any{"node_id": e.nodeID, "args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || devCall.Error != nil {
		t.Fatalf("dev_acme_echo call = %d %s", rec.Code, rec.Body.String())
	}
	if code := toolErrorCode(t, devCall); code != "SV_AUT201" {
		t.Fatalf("dev_acme_echo pending op code = %s, want SV_AUT201 from the dev tool", code)
	}
}
