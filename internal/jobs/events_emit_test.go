package jobs

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-E3 tests: every terminal job transition publishes exactly one
// job.finished event in the same transaction, and the approval paths of the
// job queue publish approval.resolved. Replays and no-ops publish nothing.

func (e *testEnv) jobFinished() []events.Event {
	e.t.Helper()
	evs, err := e.ev.EventsOfType(context.Background(), events.TypeJobFinished, 200)
	if err != nil {
		e.t.Fatalf("EventsOfType(job.finished): %v", err)
	}
	return evs
}

func (e *testEnv) approvalResolved() []events.Event {
	e.t.Helper()
	evs, err := e.ev.EventsOfType(context.Background(), events.TypeApprovalResolved, 200)
	if err != nil {
		e.t.Fatalf("EventsOfType(approval.resolved): %v", err)
	}
	return evs
}

func decodeJobFinished(t *testing.T, ev events.Event) events.JobFinishedData {
	t.Helper()
	var d events.JobFinishedData
	if err := json.Unmarshal(ev.Data, &d); err != nil {
		t.Fatalf("decode job.finished data: %v (%s)", err, string(ev.Data))
	}
	return d
}

func decodeApprovalResolved(t *testing.T, ev events.Event) events.ApprovalResolvedData {
	t.Helper()
	var d events.ApprovalResolvedData
	if err := json.Unmarshal(ev.Data, &d); err != nil {
		t.Fatalf("decode approval.resolved data: %v (%s)", err, string(ev.Data))
	}
	return d
}

// TestNewRequiresEventPublisher proves the fail-fast wiring contract: a job
// queue without a publisher would silently drop job.finished.
func TestNewRequiresEventPublisher(t *testing.T) {
	e := newTestEnv(t)
	if _, err := New(Options{Store: e.st, Clock: e.clock}); err == nil || !strings.Contains(err.Error(), "CO_CFG101") {
		t.Fatalf("jobs.New without Events = %v, want CO_CFG101", err)
	}
}

// TestJobFinishedOnResultAndReplay: a succeeded result publishes one
// job.finished stamped with the job identifiers and the terminal state, and an
// idempotent replay or a conflicting result publishes nothing more. The
// payload never carries the job arguments.
func TestJobFinishedOnResultAndReplay(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()

	res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir /secret-arg"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	jobID := res.Job.ID
	e.deliverAck("node_1", jobID)
	if got := len(e.jobFinished()); got != 0 {
		t.Fatalf("job.finished published before the terminal state: %d", got)
	}

	if re := e.svc.Result(ctx, "node_1", jobID, []byte(`{"state":"succeeded","last_seq":0}`)); re != nil {
		t.Fatalf("Result: %v", re)
	}
	evs := e.jobFinished()
	if len(evs) != 1 {
		t.Fatalf("job.finished count = %d, want 1", len(evs))
	}
	ev := evs[0]
	if ev.Type != events.TypeJobFinished || ev.Seq != 1 || ev.StreamEpoch == "" || ev.CreatedAt == "" {
		t.Fatalf("event envelope = %+v", ev)
	}
	d := decodeJobFinished(t, ev)
	if d.EntityType != "job" || d.EntityID != jobID || d.JobID != jobID {
		t.Fatalf("entity fields = %+v", d)
	}
	if d.NodeID != "node_1" || d.PrincipalID != "ai_1" || d.Operation != "std.shell.exec" {
		t.Fatalf("job identity fields = %+v", d)
	}
	if d.State != StateSucceeded || d.ResultState != ResultSucceeded || d.ErrorCode != "" || d.ActorType != "node" {
		t.Fatalf("result fields = %+v", d)
	}
	// Facts only: no arguments, command line, cwd or result body leak.
	raw := string(ev.Data)
	for _, banned := range []string{"secret-arg", `"args"`, `"command"`, `"cwd"`, `"result"`} {
		if strings.Contains(raw, banned) {
			t.Fatalf("job.finished payload leaked %s: %s", banned, raw)
		}
	}

	// Idempotent replay (same canonical result) -> 204, no second event.
	if re := e.svc.Result(ctx, "node_1", jobID, []byte(`{"state":"succeeded","last_seq":0}`)); re != nil {
		t.Fatalf("replay Result: %v", re)
	}
	if got := len(e.jobFinished()); got != 1 {
		t.Fatalf("job.finished after replay = %d, want 1", got)
	}
	// Conflicting result -> 409 NP_TRN107, no event.
	if re := e.svc.Result(ctx, "node_1", jobID, []byte(`{"state":"failed","last_seq":0,"error":{"code":"OPS708"}}`)); re == nil || re.Code != "NP_TRN107" {
		t.Fatalf("conflicting Result = %v, want NP_TRN107", re)
	}
	if got := len(e.jobFinished()); got != 1 {
		t.Fatalf("job.finished after conflicting result = %d, want 1", got)
	}
	// Re-cancelling a succeeded job is 409 SV_REQ402 and publishes nothing.
	if _, ce := e.svc.Cancel(ctx, jobID); ce == nil || ce.Code != "SV_REQ402" {
		t.Fatalf("Cancel(succeeded) = %v, want SV_REQ402", ce)
	}
	if got := len(e.jobFinished()); got != 1 {
		t.Fatalf("job.finished after cancelling a succeeded job = %d, want 1", got)
	}
}

// TestJobFinishedOnCancelIsIdempotent: cancelling a queued job publishes one
// cancelled event; cancelling it again is an idempotent no-op with no event.
func TestJobFinishedOnCancelIsIdempotent(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()

	res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	if _, ce := e.svc.Cancel(ctx, res.Job.ID); ce != nil {
		t.Fatalf("Cancel: %v", ce)
	}
	evs := e.jobFinished()
	if len(evs) != 1 {
		t.Fatalf("job.finished count = %d, want 1", len(evs))
	}
	d := decodeJobFinished(t, evs[0])
	if d.State != StateCancelled || d.ResultState != ResultCancelled || d.ErrorCode != "NP_JOB505" || d.ActorType != "owner" {
		t.Fatalf("cancelled payload = %+v", d)
	}
	// Idempotent re-cancel: same job view, no second event.
	v, ce := e.svc.Cancel(ctx, res.Job.ID)
	if ce != nil || v.State != StateCancelled {
		t.Fatalf("re-Cancel = %+v %v, want idempotent cancelled", v, ce)
	}
	if got := len(e.jobFinished()); got != 1 {
		t.Fatalf("job.finished after re-cancel = %d, want 1", got)
	}
	// An AI cancelling its own job (MCP job_cancel) records actor_type ai.
	res2, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue 2: %v", ee)
	}
	if _, ce := e.svc.CancelBy(ctx, res2.Job.ID, "ai"); ce != nil {
		t.Fatalf("CancelBy(ai): %v", ce)
	}
	evs2 := e.jobFinished()
	if len(evs2) != 2 {
		t.Fatalf("job.finished count after AI cancel = %d, want 2", len(evs2))
	}
	if d2 := decodeJobFinished(t, evs2[1]); d2.ActorType != "ai" || d2.JobID != res2.Job.ID || d2.State != StateCancelled {
		t.Fatalf("AI cancel payload = %+v", d2)
	}
}

// TestJobFinishedOnRejectedAck: an ack rejected by the Node marks the job
// failed and publishes one job.finished with the node-reported error code.
func TestJobFinishedOnRejectedAck(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()

	res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	if b, de := e.svc.Deliver(ctx, "node_1"); de != nil || len(b.Jobs) != 1 {
		t.Fatalf("Deliver = %+v %v", b, de)
	}
	if _, ae := e.svc.Ack(ctx, "node_1", res.Job.ID, AckInput{Accepted: false, ErrorCode: "OPS709"}); ae != nil {
		t.Fatalf("Ack reject: %v", ae)
	}
	evs := e.jobFinished()
	if len(evs) != 1 {
		t.Fatalf("job.finished count = %d, want 1", len(evs))
	}
	d := decodeJobFinished(t, evs[0])
	if d.State != StateFailed || d.ResultState != ResultFailed || d.ErrorCode != "NP_OPS709" || d.ActorType != "node" {
		t.Fatalf("rejected-ack payload = %+v", d)
	}
}

// TestJobFinishedOnDeliveryReevaluation: a job cancelled by the delivery-time
// re-evaluation publishes one cancelled job.finished (actor system).
func TestJobFinishedOnDeliveryReevaluation(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()

	res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	if err := e.st.StopCreate(ctx, store.Stop{ID: "stop_p", Scope: store.StopScopePrincipal, TargetID: "ai_1", CreatedAt: e.clock.Now().Unix(), CreatedBy: "owner"}); err != nil {
		t.Fatalf("StopCreate: %v", err)
	}
	if b, de := e.svc.Deliver(ctx, "node_1"); de != nil || len(b.Jobs) != 0 {
		t.Fatalf("Deliver = %+v %v, want nothing delivered", b, de)
	}
	if j := e.jobByID(res.Job.ID); j.State != StateCancelled {
		t.Fatalf("job state = %s, want cancelled", j.State)
	}
	evs := e.jobFinished()
	if len(evs) != 1 {
		t.Fatalf("job.finished count = %d, want 1", len(evs))
	}
	d := decodeJobFinished(t, evs[0])
	if d.State != StateCancelled || d.ErrorCode != "SV_GRD203" || d.ActorType != "system" {
		t.Fatalf("re-evaluation payload = %+v", d)
	}
	// Another delivery pass touches nothing new.
	if _, de := e.svc.Deliver(ctx, "node_1"); de != nil {
		t.Fatalf("second Deliver: %v", de)
	}
	if got := len(e.jobFinished()); got != 1 {
		t.Fatalf("job.finished after second Deliver = %d, want 1", got)
	}
}

// TestJobFinishedOnLeaseExpiryAndLateResult: the idle-lease expiry marks the
// job unknown and publishes one job.finished; a second sweep publishes
// nothing; a late result that replaces unknown with failed is a real
// transition and publishes the new terminal state once.
func TestJobFinishedOnLeaseExpiryAndLateResult(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()

	res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	e.deliverAck("node_1", res.Job.ID)
	e.clock.Advance(31 * time.Second)

	sw, se := e.svc.Sweep(ctx)
	if se != nil || sw.LeasesExpired != 1 {
		t.Fatalf("Sweep = %+v %v, want one expired lease", sw, se)
	}
	evs := e.jobFinished()
	if len(evs) != 1 {
		t.Fatalf("job.finished count = %d, want 1", len(evs))
	}
	d := decodeJobFinished(t, evs[0])
	if d.State != StateUnknown || d.ResultState != ResultUnknown || d.ActorType != "system" {
		t.Fatalf("lease expiry payload = %+v", d)
	}
	if sw2, se2 := e.svc.Sweep(ctx); se2 != nil || sw2.LeasesExpired != 0 {
		t.Fatalf("second Sweep = %+v %v, want no lease expiry", sw2, se2)
	}
	if got := len(e.jobFinished()); got != 1 {
		t.Fatalf("job.finished after second Sweep = %d, want 1", got)
	}

	// Late result: unknown -> failed is a real terminal transition.
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, []byte(`{"state":"failed","last_seq":0,"error":{"code":"OPS708"}}`)); re != nil {
		t.Fatalf("late Result: %v", re)
	}
	evs = e.jobFinished()
	if len(evs) != 2 {
		t.Fatalf("job.finished count after late result = %d, want 2", len(evs))
	}
	late := decodeJobFinished(t, evs[1])
	if late.State != StateFailed || late.ErrorCode != "NP_OPS708" || late.ActorType != "node" {
		t.Fatalf("late result payload = %+v", late)
	}
	// Replaying the late result emits nothing more.
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, []byte(`{"state":"failed","last_seq":0,"error":{"code":"OPS708"}}`)); re != nil {
		t.Fatalf("replay late Result: %v", re)
	}
	if got := len(e.jobFinished()); got != 2 {
		t.Fatalf("job.finished after late replay = %d, want 2", got)
	}
}

// TestJobFinishedVisibilityIsPrincipalScoped: job.finished is readable by the
// requesting principal (and by AllVisibility readers such as Console SSE), not
// by an unrelated principal.
func TestJobFinishedVisibilityIsPrincipalScoped(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()

	res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	if _, ce := e.svc.Cancel(ctx, res.Job.ID); ce != nil {
		t.Fatalf("Cancel: %v", ce)
	}
	own, qe := e.ev.Query(ctx, events.QueryInput{PrincipalID: "ai_1", After: 0, Limit: 50})
	if qe != nil || len(own.Events) != 1 || own.Events[0].Type != events.TypeJobFinished {
		t.Fatalf("ai_1 query = %+v %v, want the job.finished event", own, qe)
	}
	other, qe := e.ev.Query(ctx, events.QueryInput{PrincipalID: "ai_2", After: 0, Limit: 50})
	if qe != nil || len(other.Events) != 0 {
		t.Fatalf("ai_2 query = %+v %v, want no events", other, qe)
	}
	all, qe := e.ev.Query(ctx, events.QueryInput{AllVisibility: true, After: 0, Limit: 50})
	if qe != nil || len(all.Events) != 1 {
		t.Fatalf("all-visibility query = %+v %v, want the event", all, qe)
	}
}

// TestApprovalResolvedFromJobPaths: the job queue resolves an approval in two
// places — delivery-time expiry and the denial of a pending approval when its
// job is cancelled. Both publish approval.resolved in the same transaction and
// never twice.
func TestApprovalResolvedFromJobPaths(t *testing.T) {
	t.Run("expired at delivery", func(t *testing.T) {
		e := newTestEnv(t)
		e.seedPrincipal("ai_1")
		e.seedNode("node_1")
		ctx := context.Background()
		e.setGrants("ai_1", `[{"resource":"command.run","pattern":"*","effect":"approve"}]`)

		res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
		if ee != nil || res.Status != "pending" || res.Approval == nil {
			t.Fatalf("Enqueue = %+v %v, want pending approval", res, ee)
		}
		if got := len(e.approvalResolved()); got != 0 {
			t.Fatalf("approval.resolved published while pending: %d", got)
		}
		e.clock.Advance(601 * time.Second)
		if b, de := e.svc.Deliver(ctx, "node_1"); de != nil || len(b.Jobs) != 0 {
			t.Fatalf("Deliver after expiry = %+v %v", b, de)
		}
		evs := e.approvalResolved()
		if len(evs) != 1 {
			t.Fatalf("approval.resolved count = %d, want 1", len(evs))
		}
		d := decodeApprovalResolved(t, evs[0])
		if d.EntityType != "approval" || d.EntityID != res.Approval.ID || d.ApprovalID != res.Approval.ID {
			t.Fatalf("approval entity fields = %+v", d)
		}
		if d.Status != "expired" || d.PrincipalID != "ai_1" || d.Kind != "command_run" || d.NodeID != "node_1" || d.Operation != "std.shell.exec" || d.ActorType != "system" {
			t.Fatalf("approval.resolved payload = %+v", d)
		}
		if raw := string(evs[0].Data); strings.Contains(raw, `"command"`) || strings.Contains(raw, "dir") || strings.Contains(raw, "request_hash") {
			t.Fatalf("approval.resolved payload leaked request data: %s", raw)
		}
		jf := e.jobFinished()
		if len(jf) != 1 {
			t.Fatalf("job.finished count = %d, want 1", len(jf))
		}
		if jd := decodeJobFinished(t, jf[0]); jd.State != StateCancelled || jd.ErrorCode != "SV_APR302" || jd.ApprovalID != res.Approval.ID {
			t.Fatalf("job.finished payload = %+v", jd)
		}
		// Another delivery pass (approval already expired) emits nothing new.
		if _, de := e.svc.Deliver(ctx, "node_1"); de != nil {
			t.Fatalf("second Deliver: %v", de)
		}
		if len(e.approvalResolved()) != 1 || len(e.jobFinished()) != 1 {
			t.Fatalf("events after second Deliver: approval=%d job=%d, want 1/1", len(e.approvalResolved()), len(e.jobFinished()))
		}
	})

	t.Run("denied by job cancel", func(t *testing.T) {
		e := newTestEnv(t)
		e.seedPrincipal("ai_1")
		e.seedNode("node_1")
		ctx := context.Background()
		e.setGrants("ai_1", `[{"resource":"command.run","pattern":"*","effect":"approve"}]`)

		res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
		if ee != nil || res.Approval == nil {
			t.Fatalf("Enqueue = %+v %v, want pending approval", res, ee)
		}
		if _, ce := e.svc.Cancel(ctx, res.Job.ID); ce != nil {
			t.Fatalf("Cancel: %v", ce)
		}
		evs := e.approvalResolved()
		if len(evs) != 1 {
			t.Fatalf("approval.resolved count = %d, want 1", len(evs))
		}
		d := decodeApprovalResolved(t, evs[0])
		if d.ApprovalID != res.Approval.ID || d.Status != "denied" || d.ActorType != "system" {
			t.Fatalf("approval.resolved payload = %+v", d)
		}
		if _, ce := e.svc.Cancel(ctx, res.Job.ID); ce != nil {
			t.Fatalf("re-Cancel: %v", ce)
		}
		if len(e.approvalResolved()) != 1 || len(e.jobFinished()) != 1 {
			t.Fatalf("events after re-cancel: approval=%d job=%d, want 1/1", len(e.approvalResolved()), len(e.jobFinished()))
		}
	})
}
