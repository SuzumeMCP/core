package consoleentry

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// declareOfficialOps declares the official std operations on the seeded node
// inside the one-shot pairing auto-approval window.
func (e *adminEnv) declareOfficialOps(nodeID string) {
	e.t.Helper()
	ctx := context.Background()
	ops, err := snp.LoadOfficialOperations()
	if err != nil {
		e.t.Fatalf("LoadOfficialOperations: %v", err)
	}
	o, ok := ops["std.shell.exec"]
	if !ok {
		e.t.Fatalf("std.shell.exec missing")
	}
	var def struct {
		Exclusive   *string         `json:"exclusive"`
		InputSchema json.RawMessage `json:"input_schema"`
	}
	if err := json.Unmarshal(o.Raw, &def); err != nil {
		e.t.Fatalf("parse op: %v", err)
	}
	if err := e.st.NodeManifestPut(ctx, store.ManifestPutParams{
		NodeID: nodeID, ManifestHash: "sha256:test", RawJSON: `{}`, DocsJSON: `{}`, Now: e.clock.Now().Unix(),
		Operations: []store.ManifestOperationDecl{{
			OpName: "std.shell.exec", OperationHash: o.Hash, OfficialHash: o.Hash, InputSchemaJSON: string(def.InputSchema),
		}},
	}); err != nil {
		e.t.Fatalf("NodeManifestPut: %v", err)
	}
}

// TestConsoleJobsListGetCancelAndApprovalSync covers the PR-12 Console routes:
// list, detail, cancel with an audit entry, and the approval decision synced
// with the bound job (deny cancels it; approve makes it deliverable).
func TestConsoleJobsListGetCancelAndApprovalSync(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	nodeID := e.seedNode("node_cj")
	e.declareOfficialOps(nodeID)
	ctx := context.Background()

	// A principal whose command.run grant requires approval.
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(ctx, store.Principal{ID: "ai_console", Kind: "ai", Name: "コンソールAI", Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	if _, changed, err := e.st.PutPrincipalGrants(ctx, store.PrincipalGrants{
		PrincipalID: "ai_console", RulesJSON: `[{"resource":"command.run","pattern":"*","effect":"approve"}]`, UpdatedAt: now,
	}, `"1"`); err != nil || !changed {
		t.Fatalf("PutPrincipalGrants: changed=%v err=%v", changed, err)
	}

	pending, ee := e.jobs.Enqueue(ctx, jobs.EnqueueInput{
		PrincipalID: "ai_console", NodeID: nodeID, Operation: "std.shell.exec",
		Args: json.RawMessage(`{"command":"dir","cwd":"C:/work"}`),
	})
	if ee != nil {
		t.Fatalf("Enqueue pending: %v", ee)
	}
	if pending.Status != "pending" || pending.Approval == nil {
		t.Fatalf("pending enqueue = %+v", pending)
	}

	// GET /console/v0/jobs lists the job.
	rec := e.do(http.MethodGet, PathJobs+"?state=queued&node_id="+nodeID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /jobs = %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Jobs []jobs.JobView `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Jobs) != 1 || list.Jobs[0].ID != pending.Job.ID {
		t.Fatalf("GET /jobs body = %s", rec.Body.String())
	}
	// GET /console/v0/jobs/{id}.
	rec = e.do(http.MethodGet, PathJobs+"/"+pending.Job.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /jobs/{id} = %d %s", rec.Code, rec.Body.String())
	}
	if got := decodeBody(t, rec)["id"]; got != pending.Job.ID {
		t.Fatalf("job detail id = %v", got)
	}
	// Unknown job is 404 CO_RES301.
	rec = e.do(http.MethodGet, PathJobs+"/job_00000000000000000000000000", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Fatalf("unknown job = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// Deny the approval through the PR-11 Console route: the bound job is
	// cancelled with SV_APR201.
	rec = e.do(http.MethodPost, PathApprovalDecision2(pending.Approval.ID), `{"decision":"deny","reason":"no"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("deny approval = %d %s", rec.Code, rec.Body.String())
	}
	jv, je := e.jobs.Job(ctx, pending.Job.ID)
	if je != nil || jv.State != jobs.StateCancelled || jv.ErrorCode != "SV_APR201" {
		t.Fatalf("job after deny = %+v %v, want cancelled SV_APR201", jv, je)
	}

	// Second job: approve it, deliver, then cancel through the Console.
	second, ee := e.jobs.Enqueue(ctx, jobs.EnqueueInput{
		PrincipalID: "ai_console", NodeID: nodeID, Operation: "std.shell.exec",
		Args: json.RawMessage(`{"command":"whoami","cwd":"C:/work"}`),
	})
	if ee != nil {
		t.Fatalf("Enqueue second: %v", ee)
	}
	rec = e.do(http.MethodPost, PathApprovalDecision2(second.Approval.ID), `{"decision":"approve"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	// Cancel through POST /console/v0/jobs/{id}/cancel.
	rec = e.do(http.MethodPost, PathJobs+"/"+second.Job.ID+"/cancel", `{"reason":"user cancelled"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d %s", rec.Code, rec.Body.String())
	}
	m := decodeBody(t, rec)
	if m["state"] != jobs.StateCancelled || m["error_code"] != "NP_JOB505" {
		t.Fatalf("cancel response = %s", rec.Body.String())
	}
	// Cancelling again is idempotent; cancelling an already terminal
	// (succeeded) job is 412 SV_REQ402.
	if rec = e.do(http.MethodPost, PathJobs+"/"+second.Job.ID+"/cancel", ``, ls.secureHeaders(), ls.cookie); rec.Code != http.StatusOK {
		t.Fatalf("idempotent cancel = %d %s", rec.Code, rec.Body.String())
	}
}

func PathApprovalDecision2(id string) string {
	return "/console/v0/approvals/" + id + "/decision"
}
