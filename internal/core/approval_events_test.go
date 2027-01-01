package core

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-E3 tests: approval.resolved is published in the same transaction as the
// approvals status change for every resolution path (approve, deny, expiry at
// decision time, sweep expiry and lazy expiry on listing), exactly once, and
// is readable through briefing(after=...) and the events page
// (GET /api/v0/events).

func (e *sweepEnv) seedApproval(id, principalID string, expiresIn int64) store.Approval {
	e.t.Helper()
	now := e.clock.Now().Unix()
	a := store.Approval{
		ID: id, PrincipalID: principalID, Kind: "command_run", NodeID: "node_core", Operation: "std.shell.exec",
		RequestJSON: `{"command":"echo s3cr3t-arg","cwd":"C:/work"}`, RequestHash: "sha256:abc123",
		Status: store.ApprovalPending, CreatedAt: now, ExpiresAt: now + expiresIn,
	}
	if err := e.st.ApprovalCreate(e.ctx, a); err != nil {
		e.t.Fatalf("ApprovalCreate(%s): %v", id, err)
	}
	return a
}

func (e *sweepEnv) approvalEvents() []events.Event {
	e.t.Helper()
	evs, err := e.ev.EventsOfType(e.ctx, events.TypeApprovalResolved, 200)
	if err != nil {
		e.t.Fatalf("EventsOfType(approval.resolved): %v", err)
	}
	return evs
}

func decodeResolved(t *testing.T, ev events.Event) events.ApprovalResolvedData {
	t.Helper()
	var d events.ApprovalResolvedData
	if err := json.Unmarshal(ev.Data, &d); err != nil {
		t.Fatalf("decode approval.resolved: %v (%s)", err, string(ev.Data))
	}
	return d
}

func decodeFinished(t *testing.T, ev events.Event) events.JobFinishedData {
	t.Helper()
	var d events.JobFinishedData
	if err := json.Unmarshal(ev.Data, &d); err != nil {
		t.Fatalf("decode job.finished: %v (%s)", err, string(ev.Data))
	}
	return d
}

// TestDecideApprovalPublishesApprovalResolved covers approve, deny, the
// not-found case and the pending-but-already-expired decision, and proves a
// second decision on the same approval emits nothing more.
func TestDecideApprovalPublishesApprovalResolved(t *testing.T) {
	e := newSweepEnv(t)
	ctx := e.ctx
	actor := Actor{Type: "owner", ID: "owner_core"}
	now := e.clock.Now().Unix()

	// ---- approve ----
	e.seedApproval("apr_approve", "ai_core", 600)
	view, de := e.app.DecideApproval(ctx, actor, "apr_approve", true, "ok, token=hunter2")
	if de != nil {
		t.Fatalf("DecideApproval(approve): %v", de)
	}
	if view.Status != store.ApprovalApproved || view.DecidedBy != "owner_core" || view.DecidedAt != now {
		t.Fatalf("approve view = %+v", view)
	}
	evs := e.approvalEvents()
	if len(evs) != 1 {
		t.Fatalf("approval.resolved count after approve = %d, want 1", len(evs))
	}
	ev := evs[0]
	if ev.Type != events.TypeApprovalResolved || ev.Seq != 1 || ev.StreamEpoch == "" || ev.CreatedAt == "" {
		t.Fatalf("event envelope = %+v", ev)
	}
	d := decodeResolved(t, ev)
	if d.EntityType != "approval" || d.EntityID != "apr_approve" || d.ApprovalID != "apr_approve" {
		t.Fatalf("entity fields = %+v", d)
	}
	if d.Status != "approved" || d.PrincipalID != "ai_core" || d.Kind != "command_run" ||
		d.NodeID != "node_core" || d.Operation != "std.shell.exec" || d.DecidedBy != "owner_core" || d.ActorType != "owner" {
		t.Fatalf("approve payload = %+v", d)
	}
	// Facts only: request body, arguments and the free-text reason stay out.
	raw := string(ev.Data)
	for _, banned := range []string{"hunter2", "ok, token", "s3cr3t-arg", "echo", `"request"`, "request_hash", `"command":`, `"args"`} {
		if strings.Contains(raw, banned) {
			t.Fatalf("approval.resolved payload leaked %q: %s", banned, raw)
		}
	}
	// Re-deciding (deny) is 409 SV_APR401 and publishes nothing.
	if _, de := e.app.DecideApproval(ctx, actor, "apr_approve", false, "again"); de == nil || de.Code != "SV_APR401" {
		t.Fatalf("second decision = %v, want SV_APR401", de)
	}
	if got := len(e.approvalEvents()); got != 1 {
		t.Fatalf("approval.resolved after re-decide = %d, want 1", got)
	}

	// ---- deny ----
	e.seedApproval("apr_deny", "ai_core", 600)
	view, de = e.app.DecideApproval(ctx, actor, "apr_deny", false, "not allowed")
	if de != nil {
		t.Fatalf("DecideApproval(deny): %v", de)
	}
	if view.Status != store.ApprovalDenied {
		t.Fatalf("deny view = %+v", view)
	}
	evs = e.approvalEvents()
	if len(evs) != 2 {
		t.Fatalf("approval.resolved count after deny = %d, want 2", len(evs))
	}
	d = decodeResolved(t, evs[1])
	if d.ApprovalID != "apr_deny" || d.Status != "denied" || d.ActorType != "owner" || d.DecidedBy != "owner_core" {
		t.Fatalf("deny payload = %+v", d)
	}
	if _, de := e.app.DecideApproval(ctx, actor, "apr_deny", true, "flip"); de == nil || de.Code != "SV_APR401" {
		t.Fatalf("re-decision of denied = %v, want SV_APR401", de)
	}
	if got := len(e.approvalEvents()); got != 2 {
		t.Fatalf("approval.resolved after denied re-decision = %d, want 2", got)
	}

	// ---- missing approval ----
	if _, de := e.app.DecideApproval(ctx, actor, "apr_missing", true, ""); de == nil || de.Code != "SV_APR301" {
		t.Fatalf("missing approval = %v, want SV_APR301", de)
	}
	if got := len(e.approvalEvents()); got != 2 {
		t.Fatalf("approval.resolved after missing approval = %d, want 2", got)
	}

	// ---- pending but past expires_at: 410 SV_APR302 + one expired event ----
	e.seedApproval("apr_late", "ai_core", 10)
	e.clock.Advance(11 * time.Second)
	if _, de := e.app.DecideApproval(ctx, actor, "apr_late", true, "too late"); de == nil || de.Code != "SV_APR302" || de.HTTPStatus != 410 {
		t.Fatalf("late decision = %v, want 410 SV_APR302", de)
	}
	evs = e.approvalEvents()
	if len(evs) != 3 {
		t.Fatalf("approval.resolved count after late decision = %d, want 3", len(evs))
	}
	d = decodeResolved(t, evs[2])
	if d.ApprovalID != "apr_late" || d.Status != "expired" || d.ActorType != "system" || d.DecidedBy != "" {
		t.Fatalf("late-decision payload = %+v", d)
	}
	if row, err := e.st.ApprovalGet(ctx, "apr_late"); err != nil || row.Status != store.ApprovalExpired {
		t.Fatalf("apr_late row = %+v (%v), want expired", row, err)
	}
	// Repeating the late decision finds an expired row: still SV_APR302, no new event.
	if _, de := e.app.DecideApproval(ctx, actor, "apr_late", true, "still late"); de == nil || de.Code != "SV_APR302" {
		t.Fatalf("repeated late decision = %v, want SV_APR302", de)
	}
	if got := len(e.approvalEvents()); got != 3 {
		t.Fatalf("approval.resolved after repeated late decision = %d, want 3", got)
	}
}

// TestApprovalExpirySweepPublishesOnce: core.Sweep's approvals step expires due
// pending approvals and publishes one approval.resolved per approval; a second
// sweep finds nothing and publishes nothing.
func TestApprovalExpirySweepPublishesOnce(t *testing.T) {
	e := newSweepEnv(t)
	ctx := e.ctx
	now := e.clock.Now().Unix()

	e.seedApproval("apr_due", "ai_core", 60)
	e.seedApproval("apr_fresh", "ai_core", 3600)
	// A decided approval must never be re-expired.
	if _, de := e.app.DecideApproval(ctx, Actor{Type: "owner", ID: "owner_core"}, "apr_fresh", true, "ok"); de != nil {
		t.Fatalf("DecideApproval: %v", de)
	}
	before := len(e.approvalEvents())
	e.clock.Advance(61 * time.Second)

	res, err := e.app.Sweep(ctx)
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	var approvalRows int64 = -1
	for _, st := range res.Steps {
		if st.Name == "approvals" {
			approvalRows = st.Rows
		}
	}
	if approvalRows != 1 {
		t.Fatalf("approvals sweep rows = %d, want 1 (steps %+v)", approvalRows, res.Steps)
	}
	evs := e.approvalEvents()
	if len(evs) != before+1 {
		t.Fatalf("approval.resolved count = %d, want %d", len(evs), before+1)
	}
	d := decodeResolved(t, evs[len(evs)-1])
	if d.ApprovalID != "apr_due" || d.Status != "expired" || d.ActorType != "system" {
		t.Fatalf("sweep expiry payload = %+v", d)
	}
	if evs[len(evs)-1].Seq <= evs[before-1].Seq {
		t.Fatalf("expiry seq %d is not after the earlier decision seq %d", evs[len(evs)-1].Seq, evs[before-1].Seq)
	}
	if row, gerr := e.st.ApprovalGet(ctx, "apr_due"); gerr != nil || row.Status != store.ApprovalExpired {
		t.Fatalf("apr_due row = %+v (%v), want expired", row, gerr)
	}
	if row, gerr := e.st.ApprovalGet(ctx, "apr_fresh"); gerr != nil || row.Status != store.ApprovalApproved {
		t.Fatalf("apr_fresh row = %+v (%v), want approved (decided approvals never expire)", row, gerr)
	}
	_ = now

	// Second sweep: nothing due any more, no new event.
	res, err = e.app.Sweep(ctx)
	if err != nil {
		t.Fatalf("second Sweep: %v", err)
	}
	for _, st := range res.Steps {
		if st.Name == "approvals" && st.Rows != 0 {
			t.Fatalf("second sweep approvals rows = %d, want 0", st.Rows)
		}
	}
	if got := len(e.approvalEvents()); got != before+1 {
		t.Fatalf("approval.resolved after second sweep = %d, want %d", got, before+1)
	}
}

// TestListApprovalsLazyExpiryPublishesOnce: listing approvals after
// expires_at moves the due pending approval to expired and publishes
// approval.resolved exactly once.
func TestListApprovalsLazyExpiryPublishesOnce(t *testing.T) {
	e := newSweepEnv(t)
	ctx := e.ctx

	e.seedApproval("apr_lazy", "ai_core", 30)
	e.clock.Advance(31 * time.Second)
	views, le := e.app.ListApprovals(ctx, "")
	if le != nil {
		t.Fatalf("ListApprovals: %v", le)
	}
	found := false
	for _, v := range views {
		if v.ID == "apr_lazy" {
			found = true
			if v.Status != store.ApprovalExpired {
				t.Fatalf("listed approval status = %s, want expired", v.Status)
			}
		}
	}
	if !found {
		t.Fatalf("apr_lazy not listed: %+v", views)
	}
	evs := e.approvalEvents()
	if len(evs) != 1 {
		t.Fatalf("approval.resolved count = %d, want 1", len(evs))
	}
	if d := decodeResolved(t, evs[0]); d.ApprovalID != "apr_lazy" || d.Status != "expired" || d.ActorType != "system" {
		t.Fatalf("lazy expiry payload = %+v", d)
	}
	if _, le := e.app.ListApprovals(ctx, ""); le != nil {
		t.Fatalf("second ListApprovals: %v", le)
	}
	if got := len(e.approvalEvents()); got != 1 {
		t.Fatalf("approval.resolved after second list = %d, want 1", got)
	}
}

// seedEnqueueJob creates an active node whose official std.shell.exec
// operation is auto-approved, allows command.run for principalID and enqueues
// one std.shell.exec job through the single Enqueue window (core.EnqueueJob).
func (e *sweepEnv) seedEnqueueJob(principalID, nodeID string) *jobs.EnqueueResult {
	e.t.Helper()
	ctx := e.ctx
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(ctx, store.Principal{ID: nodeID, Kind: "node", Name: nodeID, Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		e.t.Fatalf("CreatePrincipal(%s): %v", nodeID, err)
	}
	if err := e.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		// auto_approve_pending = 1: the one-shot window that approves the
		// official std.* operations on the first manifest put.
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
	res, ee := e.app.EnqueueJob(ctx, Actor{Type: "ai", PrincipalID: principalID}, jobs.EnqueueInput{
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

// TestBriefingAndEventsPageReturnJobAndApprovalEvents drives an approval
// decision and a job cancellation and reads both events back through
// briefing(after=...) (MCP) and the events page that backs GET /api/v0/events:
// same envelope, consecutive seq without gaps or duplicates, and visibility
// limited to the requesting principal.
func TestBriefingAndEventsPageReturnJobAndApprovalEvents(t *testing.T) {
	e := newSweepEnv(t)
	ctx := e.ctx
	now := e.clock.Now().Unix()

	// 1) approval.resolved (approve) for ai_core.
	e.seedApproval("apr_brief", "ai_core", 600)
	if _, de := e.app.DecideApproval(ctx, Actor{Type: "owner", ID: "owner_core"}, "apr_brief", true, "ok"); de != nil {
		t.Fatalf("DecideApproval: %v", de)
	}
	// 2) A job of ai_core on node_core enqueued through core.EnqueueJob and
	// cancelled through core.CancelJob -> job.finished (owner).
	enq := e.seedEnqueueJob("ai_core", "node_core")
	jobID := enq.Job.ID
	if _, ce := e.app.CancelJob(ctx, Actor{Type: "owner", ID: "owner_core"}, jobID, "test cancel"); ce != nil {
		t.Fatalf("CancelJob: %v", ce)
	}
	_ = now

	// ---- briefing(after=...) through the MCP tool dispatcher ----
	out, me := e.app.MCPCallTool(ctx, "ai_core", "briefing", map[string]any{"after": 0})
	if me != nil {
		t.Fatalf("briefing(after=0): %v", me)
	}
	br, ok := out.(*events.QueryResult)
	if !ok {
		t.Fatalf("briefing(after=0) returned %T, want *events.QueryResult", out)
	}
	if br.ResyncRequired || br.HasMore || len(br.Events) != 2 || br.NextSeq != 2 || br.StreamEpoch == "" {
		t.Fatalf("briefing page = %+v", br)
	}
	if br.Events[0].Seq != 1 || br.Events[1].Seq != 2 {
		t.Fatalf("briefing seqs = %d,%d, want 1,2 (no gaps or duplicates)", br.Events[0].Seq, br.Events[1].Seq)
	}
	if br.Events[0].Type != events.TypeApprovalResolved || br.Events[1].Type != events.TypeJobFinished {
		t.Fatalf("briefing types = %s,%s", br.Events[0].Type, br.Events[1].Type)
	}
	if d := decodeResolved(t, br.Events[0]); d.ApprovalID != "apr_brief" || d.Status != "approved" || d.EntityType != "approval" {
		t.Fatalf("briefing approval.resolved = %+v", d)
	}
	if d := decodeFinished(t, br.Events[1]); d.JobID != jobID || d.State != "cancelled" || d.ActorType != "owner" || d.EntityType != "job" {
		t.Fatalf("briefing job.finished = %+v", d)
	}

	// ---- after cursor: only the newer event ----
	out, me = e.app.MCPCallTool(ctx, "ai_core", "briefing", map[string]any{"after": 1})
	if me != nil {
		t.Fatalf("briefing(after=1): %v", me)
	}
	br2 := out.(*events.QueryResult)
	if br2.ResyncRequired || len(br2.Events) != 1 || br2.Events[0].Seq != 2 || br2.Events[0].Type != events.TypeJobFinished {
		t.Fatalf("briefing(after=1) = %+v", br2)
	}

	// ---- the same page through EventsPage (GET /api/v0/events handler) ----
	page, ee := e.app.EventsPage(ctx, EventsParams{PrincipalID: "ai_core", After: 0, Limit: 50})
	if ee != nil {
		t.Fatalf("EventsPage: %v", ee)
	}
	if page.ResyncRequired || len(page.Events) != 2 || page.NextSeq != 2 || page.StreamEpoch != br.StreamEpoch {
		t.Fatalf("events page = %+v", page)
	}
	for i := range page.Events {
		if page.Events[i].Seq != br.Events[i].Seq || page.Events[i].Type != br.Events[i].Type || string(page.Events[i].Data) != string(br.Events[i].Data) {
			t.Fatalf("events page event %d differs from briefing: %+v vs %+v", i, page.Events[i], br.Events[i])
		}
	}
	// Another principal does not see ai_core's job/approval events.
	other, ee := e.app.EventsPage(ctx, EventsParams{PrincipalID: "owner_core", After: 0, Limit: 50})
	if ee != nil || len(other.Events) != 0 {
		t.Fatalf("owner_core events page = %+v %v, want none", other, ee)
	}
	// Console administrators (AllVisibility) see every event.
	all, ee := e.app.EventsPage(ctx, EventsParams{AllVisibility: true, After: 0, Limit: 50})
	if ee != nil || len(all.Events) != 2 {
		t.Fatalf("all-visibility events page = %+v %v, want 2", all, ee)
	}
}
