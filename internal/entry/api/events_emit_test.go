package apientry

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// seedAPIJob creates an active node whose official std.shell.exec operation is
// auto-approved, allows command.run for principalID and enqueues one
// std.shell.exec job through the single Enqueue window.
func (e *apiEnv) seedEnqueueJob(principalID, nodeID string) *jobs.EnqueueResult {
	e.t.Helper()
	ctx := e.ctx
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(ctx, store.Principal{ID: nodeID, Kind: "node", Name: nodeID, Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		e.t.Fatalf("CreatePrincipal(%s): %v", nodeID, err)
	}
	if err := e.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		_, ierr := tx.NodeInsert(ctx, nodeID, nodeID, "windows/amd64", 0, 2, 0, "active", 1, now)
		return ierr
	}); err != nil {
		e.t.Fatalf("NodeInsert: %v", err)
	}
	ops, oerr := snp.LoadOfficialOperations()
	if oerr != nil {
		e.t.Fatalf("LoadOfficialOperations: %v", oerr)
	}
	op, ok := ops["std.shell.exec"]
	if !ok {
		e.t.Fatal("official operation std.shell.exec missing")
	}
	var def struct {
		Exclusive   *string         `json:"exclusive"`
		InputSchema json.RawMessage `json:"input_schema"`
	}
	if jerr := json.Unmarshal(op.Raw, &def); jerr != nil {
		e.t.Fatalf("parse std.shell.exec: %v", jerr)
	}
	ex := ""
	if def.Exclusive != nil {
		ex = *def.Exclusive
	}
	if err := e.st.NodeManifestPut(ctx, store.ManifestPutParams{
		NodeID: nodeID, ManifestHash: "sha256:test", RawJSON: `{}`, DocsJSON: `{}`, Now: now,
		Operations: []store.ManifestOperationDecl{{
			OpName: "std.shell.exec", OperationHash: op.Hash, OfficialHash: op.Hash, ExclusiveGroup: ex, InputSchemaJSON: string(def.InputSchema),
		}},
	}); err != nil {
		e.t.Fatalf("NodeManifestPut: %v", err)
	}
	cur, gerr := e.st.GetPrincipalGrants(ctx, principalID)
	if gerr != nil && !store.IsKind(gerr, store.KindNotFound) {
		e.t.Fatalf("GetPrincipalGrants: %v", gerr)
	}
	etag := cur.ETag
	if etag == "" {
		etag = `"1"`
	}
	rules := `[{"resource":"command.run","pattern":"*","effect":"allow"}]`
	if _, changed, perr := e.st.PutPrincipalGrants(ctx, store.PrincipalGrants{PrincipalID: principalID, RulesJSON: rules, UpdatedAt: now}, etag); perr != nil || !changed {
		e.t.Fatalf("PutPrincipalGrants: changed=%v err=%v", changed, perr)
	}
	res, ee := e.app.EnqueueJob(ctx, core.Actor{Type: "ai", PrincipalID: principalID}, jobs.EnqueueInput{
		PrincipalID: principalID, NodeID: nodeID, Operation: "std.shell.exec", Args: json.RawMessage(`{"command":"dir"}`),
	})
	if ee != nil {
		e.t.Fatalf("EnqueueJob: %v", ee)
	}
	if res.Job.State != jobs.StateQueued {
		e.t.Fatalf("enqueued job state = %s, want queued", res.Job.State)
	}
	return res
}

// TestAPIEventsServesJobFinishedAndApprovalResolved is the PR-E3 integration
// check at the HTTP surface: a job cancelled through the core use case and an
// approval decided through the core use case both appear on
// GET /api/v0/events as consecutive seq values with no gap or duplicate, in
// the common envelope, and the same page comes back from briefing(after=...).
func TestAPIEventsServesJobFinishedAndApprovalResolved(t *testing.T) {
	e := newAPIEnv(t)
	ctx := e.ctx
	now := e.clock.Now().Unix()
	actor := core.Actor{Type: "owner", ID: "owner_api"}

	// An approval of ai_api, approved by the owner.
	if err := e.st.ApprovalCreate(ctx, store.Approval{
		ID: "apr_api_e1", PrincipalID: "ai_api", Kind: "command_run", NodeID: "node_api", Operation: "std.shell.exec",
		RequestJSON: `{"command":"echo top-secret-value"}`, RequestHash: "sha256:reqhash",
		Status: store.ApprovalPending, CreatedAt: now, ExpiresAt: now + 600,
	}); err != nil {
		t.Fatalf("ApprovalCreate: %v", err)
	}
	if _, de := e.app.DecideApproval(ctx, actor, "apr_api_e1", true, "ok"); de != nil {
		t.Fatalf("DecideApproval: %v", de)
	}

	// A job of ai_api on node_api enqueued through core.EnqueueJob and
	// cancelled by the core use case -> job.finished.
	enq := e.seedEnqueueJob("ai_api", "node_api")
	jobID := enq.Job.ID
	if _, ce := e.app.CancelJob(ctx, actor, jobID, "test cancel"); ce != nil {
		t.Fatalf("CancelJob: %v", ce)
	}

	// GET /api/v0/events as ai_api (the owner of both events).
	rec := e.do(nil, http.MethodGet, PathEvents+"?after=0&wait=0", e.tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET events = %d %s", rec.Code, rec.Body.String())
	}
	var page eventsPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("events body: %v (%s)", err, rec.Body.String())
	}
	if page.ResyncRequired || page.HasMore || len(page.Events) != 2 || page.NextSeq != 2 || page.StreamEpoch == "" {
		t.Fatalf("events page = %+v (%s)", page, rec.Body.String())
	}
	if page.Events[0].Seq != 1 || page.Events[1].Seq != 2 {
		t.Fatalf("seqs = %d,%d, want consecutive 1,2", page.Events[0].Seq, page.Events[1].Seq)
	}
	if page.Events[0].Type != events.TypeApprovalResolved || page.Events[1].Type != events.TypeJobFinished {
		t.Fatalf("types = %s,%s, want approval.resolved then job.finished", page.Events[0].Type, page.Events[1].Type)
	}
	// Envelope keys are exactly {seq, stream_epoch, type, created_at, data}.
	var rawDoc struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rawDoc); err != nil || len(rawDoc.Events) != 2 {
		t.Fatalf("raw events doc: %v", err)
	}
	for _, kev := range rawDoc.Events {
		for k := range kev {
			switch k {
			case "seq", "stream_epoch", "type", "created_at", "data":
			default:
				t.Fatalf("unexpected envelope field %q", k)
			}
		}
	}
	var decided events.ApprovalResolvedData
	if err := json.Unmarshal(page.Events[0].Data, &decided); err != nil {
		t.Fatalf("decode approval.resolved: %v", err)
	}
	if decided.EntityType != "approval" || decided.EntityID != "apr_api_e1" || decided.ApprovalID != "apr_api_e1" ||
		decided.Status != "approved" || decided.PrincipalID != "ai_api" || decided.ActorType != "owner" || decided.DecidedBy != "owner_api" {
		t.Fatalf("approval.resolved data = %+v", decided)
	}
	var finished events.JobFinishedData
	if err := json.Unmarshal(page.Events[1].Data, &finished); err != nil {
		t.Fatalf("decode job.finished: %v", err)
	}
	if finished.EntityType != "job" || finished.EntityID != jobID || finished.JobID != jobID ||
		finished.State != "cancelled" || finished.ResultState != "cancelled" || finished.ErrorCode != "NP_JOB505" ||
		finished.NodeID != "node_api" || finished.PrincipalID != "ai_api" || finished.ActorType != "owner" {
		t.Fatalf("job.finished data = %+v", finished)
	}
	// No request body or argument leaks into the event stream.
	for _, raw := range []string{string(page.Events[0].Data), string(page.Events[1].Data)} {
		for _, banned := range []string{"top-secret-value", "reqhash", `"command":`, `"args"`} {
			if strings.Contains(raw, banned) {
				t.Fatalf("event payload leaked %q: %s", banned, raw)
			}
		}
	}

	// Cursor after the first event returns only the second.
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=1&wait=0", e.tok, nil, nil)
	page = eventsPage{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("events after=1 = %d %v", rec.Code, err)
	}
	if len(page.Events) != 1 || page.Events[0].Seq != 2 || page.Events[0].Type != events.TypeJobFinished {
		t.Fatalf("after=1 page = %+v", page)
	}

	// Another principal's token sees neither event (principal-scoped).
	otherTok := e.issueToken("ai_other", "api")
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=0&wait=0", otherTok, nil, nil)
	var otherPage eventsPage
	if err := json.Unmarshal(rec.Body.Bytes(), &otherPage); err != nil || rec.Code != http.StatusOK || len(otherPage.Events) != 0 {
		t.Fatalf("ai_other events = %d %+v", rec.Code, otherPage)
	}

	// briefing(after=...) through the MCP dispatcher returns the same page.
	out, me := e.app.MCPCallTool(ctx, "ai_api", "briefing", map[string]any{"after": 0})
	if me != nil {
		t.Fatalf("briefing(after=0): %v", me)
	}
	br, ok := out.(*events.QueryResult)
	if !ok || len(br.Events) != 2 || br.StreamEpoch != page.StreamEpoch {
		t.Fatalf("briefing(after=0) = %#v", out)
	}
	if br.Events[0].Seq != 1 || br.Events[0].Type != events.TypeApprovalResolved || br.Events[1].Seq != 2 || br.Events[1].Type != events.TypeJobFinished {
		t.Fatalf("briefing events = %+v", br.Events)
	}
}
