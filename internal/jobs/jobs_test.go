package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

type testEnv struct {
	t     *testing.T
	st    *store.Store
	clock *platform.FakeClock
	svc   *Service
	ev    *events.Service
	eng   *authz.Engine
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	eng := authz.New(st, clock)
	ev, eerr := events.New(events.Options{Store: st, Clock: clock})
	if eerr != nil {
		t.Fatalf("events.New: %v", eerr)
	}
	svc, err := New(Options{Store: st, Clock: clock, Authz: eng, Events: ev})
	if err != nil {
		t.Fatalf("jobs.New: %v", err)
	}
	return &testEnv{t: t, st: st, clock: clock, svc: svc, ev: ev, eng: eng}
}

// seedPrincipal creates an active AI principal with grants that allow every
// operation (command.run and node.operation).
func (e *testEnv) seedPrincipal(id string) {
	e.t.Helper()
	ctx := context.Background()
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(ctx, store.Principal{ID: id, Kind: "ai", Name: "助理_" + id, Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		e.t.Fatalf("CreatePrincipal: %v", err)
	}
	rules := `[{"resource":"command.run","pattern":"*","effect":"allow"},{"resource":"node.operation","pattern":"*","effect":"allow"}]`
	if _, changed, err := e.st.PutPrincipalGrants(ctx, store.PrincipalGrants{PrincipalID: id, RulesJSON: rules, UpdatedAt: now}, `"1"`); err != nil || !changed {
		e.t.Fatalf("PutPrincipalGrants: changed=%v err=%v", changed, err)
	}
}

func (e *testEnv) setGrants(id, rules string) {
	e.t.Helper()
	cur, err := e.st.GetPrincipalGrants(context.Background(), id)
	if err != nil {
		e.t.Fatalf("GetPrincipalGrants: %v", err)
	}
	etag := cur.ETag
	if etag == "" {
		etag = `"1"`
	}
	if _, changed, err := e.st.PutPrincipalGrants(context.Background(), store.PrincipalGrants{
		PrincipalID: id, RulesJSON: rules, UpdatedAt: e.clock.Now().Unix(),
	}, etag); err != nil || !changed {
		e.t.Fatalf("PutPrincipalGrants: changed=%v err=%v", changed, err)
	}
}

// seedNode creates a node through the pairing approval path (opening the
// one-shot auto-approval window) and declares the official operations
// std.shell.exec (command.run), std.desktop.screenshot (exclusive
// std.desktop.capture), std.desktop.window (exclusive std.desktop.session)
// and std.fs.read (content).
func (e *testEnv) seedNode(id string) {
	e.t.Helper()
	ctx := context.Background()
	now := e.clock.Now().Unix()
	if err := e.st.PairingCreate(ctx, store.Pairing{PairingID: "pair_" + id, NodeCommit: "commit", NodeNonce: "nn", ServerNonce: "sn", ServerKeyID: "srv", Status: store.PairingCommitted, CreatedAt: now, ExpiresAt: now + 600, Name: id}); err != nil {
		e.t.Fatalf("PairingCreate: %v", err)
	}
	if ok, err := e.st.PairingMarkRevealed(ctx, "pair_"+id, "a2V5", "nn", now); err != nil || !ok {
		e.t.Fatalf("PairingMarkRevealed: ok=%v err=%v", ok, err)
	}
	spki := make([]byte, 91)
	spki[0] = 0x30
	if err := e.st.CreateNodeFromPairing(ctx, store.ApproveNodeParams{PairingID: "pair_" + id, NodeID: id, Name: id, Platform: "windows/amd64", KeyID: "kid_" + id, JKT: "jkt_" + id, PublicKeySPKI: spki, ApprovedBy: "owner", Now: now}); err != nil {
		e.t.Fatalf("CreateNodeFromPairing: %v", err)
	}
	ops, err := snp.LoadOfficialOperations()
	if err != nil {
		e.t.Fatalf("LoadOfficialOperations: %v", err)
	}
	decl := func(name string) store.ManifestOperationDecl {
		o, ok := ops[name]
		if !ok {
			e.t.Fatalf("official op %s missing", name)
		}
		var def struct {
			Exclusive   *string         `json:"exclusive"`
			InputSchema json.RawMessage `json:"input_schema"`
		}
		if err := json.Unmarshal(o.Raw, &def); err != nil {
			e.t.Fatalf("parse official op %s: %v", name, err)
		}
		ex := ""
		if def.Exclusive != nil {
			ex = *def.Exclusive
		}
		return store.ManifestOperationDecl{OpName: name, OperationHash: o.Hash, OfficialHash: o.Hash, ExclusiveGroup: ex, InputSchemaJSON: string(def.InputSchema)}
	}
	if err := e.st.NodeManifestPut(ctx, store.ManifestPutParams{
		NodeID: id, ManifestHash: "sha256:test", RawJSON: `{}`, DocsJSON: `{}`, Now: now,
		Operations: []store.ManifestOperationDecl{
			decl("std.shell.exec"), decl("std.desktop.screenshot"), decl("std.desktop.window"), decl("std.fs.read"), decl("std.fs.write"),
		},
	}); err != nil {
		e.t.Fatalf("NodeManifestPut: %v", err)
	}
}

// TestE5EnqueueStagesUploadContent covers PR-E5 jobs.EnqueueInput.UploadContent:
// a std.fs.write job's Server → Node payload is staged as its /content bytes
// at enqueue time (ContentGet serves it, ContentHead reports complete and
// upload direction), and a payload that disagrees with args.content is
// rejected with SV_REQ102 before any job exists.
func TestE5EnqueueStagesUploadContent(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	payload := []byte("staged by enqueue\n")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	writeArgs := func(direction string, size int, digest, mime string) json.RawMessage {
		return json.RawMessage(mustJSON(t, map[string]any{
			"path_mode": "posix", "mount": "/docs", "path": "/a.txt", "if_mode": "overwrite",
			"content": map[string]any{"direction": direction, "size": size, "sha256": digest, "mime_type": mime},
		}))
	}
	args := writeArgs("upload", len(payload), "sha256:"+sha, "text/plain")
	res, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.fs.write", Args: args, UploadContent: &payload})
	if ee != nil {
		t.Fatalf("Enqueue upload: %v", ee)
	}
	if res.Job.ContentTotalBytes != int64(len(payload)) || res.Job.ContentReceivedBytes != int64(len(payload)) || res.Job.ContentSHA256 != sha {
		t.Fatalf("enqueued job content fields = %d/%d/%s", res.Job.ContentTotalBytes, res.Job.ContentReceivedBytes, res.Job.ContentSHA256)
	}
	sl, ce := e.svc.ContentGet(ctx, "node_1", res.Job.ID, nil)
	if ce != nil || string(sl.Data) != string(payload) {
		t.Fatalf("ContentGet staged = %q (%v), want %q", string(sl.Data), ce, payload)
	}
	head, he := e.svc.ContentHead(ctx, "node_1", res.Job.ID)
	if he != nil || !head.Complete || head.Direction != "upload" || head.Total != int64(len(payload)) || head.Received != int64(len(payload)) {
		t.Fatalf("ContentHead staged = %+v (%v)", head, he)
	}

	// Size and digest mismatches, and upload content for a download job, are
	// rejected with SV_REQ102 and leave no job behind.
	cases := []struct {
		name string
		args json.RawMessage
	}{
		{"size mismatch", writeArgs("upload", len(payload)+1, "sha256:"+sha, "text/plain")},
		{"sha mismatch", writeArgs("upload", len(payload), "sha256:"+strings.Repeat("0", 64), "text/plain")},
		{"download direction", writeArgs("download", len(payload), "sha256:"+sha, "text/plain")},
	}
	for _, tc := range cases {
		if _, err := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.fs.write", Args: tc.args, UploadContent: &payload}); err == nil || err.Code != "SV_REQ102" {
			t.Fatalf("%s: Enqueue = %v, want SV_REQ102", tc.name, err)
		}
	}
	list, le := e.svc.List(ctx, JobFilter{NodeID: "node_1", PrincipalID: "ai_1", Limit: 100})
	if le != nil || len(list) != 1 {
		t.Fatalf("jobs after rejected uploads = %d (%v), want 1", len(list), le)
	}
}

func (e *testEnv) commandInput(pid, nodeID, command string) EnqueueInput {
	return EnqueueInput{
		PrincipalID: pid, NodeID: nodeID, Operation: "std.shell.exec",
		Args: json.RawMessage(`{"command":` + mustJSON(e.t, command) + `,"cwd":"C:/work"}`),
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func (e *testEnv) jobByID(id string) Job {
	e.t.Helper()
	jv, err := e.svc.Job(context.Background(), id)
	if err != nil {
		e.t.Fatalf("Job(%s): %v", id, err)
	}
	var j Job
	j.ID = jv.ID
	j.State = jv.State
	j.ErrorCode = jv.ErrorCode
	j.NodeID = jv.NodeID
	j.Operation = jv.Operation
	return j
}

func wantCode(t *testing.T, e *errors.Error, code string) {
	t.Helper()
	if e == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	if e.Code != code {
		t.Fatalf("error code = %s (%s), want %s", e.Code, e.Detail, code)
	}
}

// TestDeliveryTimeReevaluationCancelsJob covers the acceptance criterion:
// after enqueue, a stop, a permission removal, a disabled principal, a
// forbidden sign or an expired approval makes GET /node/v0/jobs deliver
// nothing and marks the job cancelled with the reason recorded.
func TestDeliveryTimeReevaluationCancelsJob(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(e *testEnv, pid, nodeID string)
		code   string
	}{
		{
			name: "principal stop",
			mutate: func(e *testEnv, pid, nodeID string) {
				if err := e.st.StopCreate(context.Background(), store.Stop{ID: "stop_p", Scope: store.StopScopePrincipal, TargetID: pid, CreatedAt: e.clock.Now().Unix(), CreatedBy: "owner"}); err != nil {
					e.t.Fatalf("StopCreate: %v", err)
				}
			},
			code: "SV_GRD203",
		},
		{
			name: "node stop",
			mutate: func(e *testEnv, pid, nodeID string) {
				if err := e.st.StopCreate(context.Background(), store.Stop{ID: "stop_n", Scope: store.StopScopeNode, TargetID: nodeID, CreatedAt: e.clock.Now().Unix(), CreatedBy: "owner"}); err != nil {
					e.t.Fatalf("StopCreate: %v", err)
				}
			},
			code: "NP_AUT207",
		},
		{
			name:   "permission removed",
			mutate: func(e *testEnv, pid, nodeID string) { e.setGrants(pid, `[]`) },
			code:   "NP_AUT205",
		},
		{
			name: "principal disabled",
			mutate: func(e *testEnv, pid, nodeID string) {
				p, err := e.st.GetPrincipal(context.Background(), pid)
				if err != nil {
					e.t.Fatalf("GetPrincipal: %v", err)
				}
				p.Status = "disabled"
				p.UpdatedAt = e.clock.Now().Unix()
				if err := e.st.UpdatePrincipal(context.Background(), p); err != nil {
					e.t.Fatalf("UpdatePrincipal: %v", err)
				}
			},
			code: "SV_AUT203",
		},
		{
			name: "sign forbidden",
			mutate: func(e *testEnv, pid, nodeID string) {
				if err := e.st.SignSet(context.Background(), nodeID, "forbidden", "owner", e.clock.Now().Unix(), 0); err != nil {
					e.t.Fatalf("SignSet: %v", err)
				}
			},
			code: "NP_AUT205",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.seedPrincipal("ai_1")
			e.seedNode("node_1")
			res, ee := e.svc.Enqueue(context.Background(), e.commandInput("ai_1", "node_1", "dir"))
			if ee != nil {
				t.Fatalf("Enqueue: %v", ee)
			}
			if res.Status != "queued" || res.Job.State != StateQueued {
				t.Fatalf("enqueue result = %+v", res)
			}
			// Baseline: the job is deliverable.
			if b, be := e.svc.Deliver(context.Background(), "node_1"); be != nil || len(b.Jobs) != 1 {
				t.Fatalf("baseline Deliver = %+v %v", b, be)
			}
			// Put the delivered job back to queued for the mutation scenario.
			if err := e.st.WithDomainTx(context.Background(), func(tx *store.DomainTx) error {
				if _, err := tx.JobRequeueExpiredAck(context.Background(), res.Job.ID); err != nil {
					return err
				}
				_, err := tx.JobLockReleaseJob(context.Background(), res.Job.ID)
				return err
			}); err != nil {
				t.Fatalf("requeue: %v", err)
			}
			tc.mutate(e, "ai_1", "node_1")
			b, de := e.svc.Deliver(context.Background(), "node_1")
			if de != nil {
				t.Fatalf("Deliver: %v", de)
			}
			if len(b.Jobs) != 0 {
				t.Fatalf("GET /jobs delivered %d jobs after %s, want 0", len(b.Jobs), tc.name)
			}
			j := e.jobByID(res.Job.ID)
			if j.State != StateCancelled {
				t.Fatalf("job state = %s, want cancelled", j.State)
			}
			if j.ErrorCode != tc.code {
				t.Fatalf("job error_code = %s, want %s", j.ErrorCode, tc.code)
			}
		})
	}
}

// TestApprovalExpiryCancelsJob: an approval that expires before a decision
// cancels the job at delivery time.
func TestApprovalExpiryCancelsJob(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	e.setGrants("ai_1", `[{"resource":"command.run","pattern":"*","effect":"approve"}]`)
	res, ee := e.svc.Enqueue(context.Background(), e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	if res.Status != "pending" || res.Approval == nil {
		t.Fatalf("enqueue result = %+v, want pending approval", res)
	}
	// While pending, the job is not delivered and not cancelled.
	if b, de := e.svc.Deliver(context.Background(), "node_1"); de != nil || len(b.Jobs) != 0 {
		t.Fatalf("Deliver while pending = %+v %v", b, de)
	}
	if j := e.jobByID(res.Job.ID); j.State != StateQueued {
		t.Fatalf("job state while pending = %s, want queued", j.State)
	}
	e.clock.Advance(601 * time.Second)
	if b, de := e.svc.Deliver(context.Background(), "node_1"); de != nil || len(b.Jobs) != 0 {
		t.Fatalf("Deliver after expiry = %+v %v", b, de)
	}
	j := e.jobByID(res.Job.ID)
	if j.State != StateCancelled || j.ErrorCode != "SV_APR302" {
		t.Fatalf("job = %+v, want cancelled SV_APR302", j)
	}
}

// TestIdempotency covers same key + same request replay, same key + different
// request conflict, reuse after 24 h and refusal after permission removal.
func TestIdempotency(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	in := e.commandInput("ai_1", "node_1", "dir")
	in.IdempotencyKey = "cmd-1"
	in.Endpoint = "mcp:command_run"
	r1, ee := e.svc.Enqueue(ctx, in)
	if ee != nil {
		t.Fatalf("Enqueue 1: %v", ee)
	}
	r2, ee := e.svc.Enqueue(ctx, in)
	if ee != nil {
		t.Fatalf("Enqueue replay: %v", ee)
	}
	if r2.Job.ID != r1.Job.ID || r2.Status != "replayed" {
		t.Fatalf("replay = %+v, want same job %s", r2, r1.Job.ID)
	}
	// Same key, different args -> 409 SV_REQ401.
	diff := e.commandInput("ai_1", "node_1", "whoami")
	diff.IdempotencyKey = "cmd-1"
	if _, ee := e.svc.Enqueue(ctx, diff); ee == nil || ee.Code != "SV_REQ401" || ee.HTTPStatus != 409 {
		t.Fatalf("different args error = %v, want 409 SV_REQ401", ee)
	}
	// After 24 h the key is reusable and creates a new job.
	e.clock.Advance(24*time.Hour + time.Second)
	r3, ee := e.svc.Enqueue(ctx, in)
	if ee != nil {
		t.Fatalf("Enqueue after 24h: %v", ee)
	}
	if r3.Job.ID == r1.Job.ID {
		t.Fatalf("after 24h the key must create a new job")
	}
	// Re-send after permission removal is refused (no cached response leaks).
	e.setGrants("ai_1", `[]`)
	if _, ee := e.svc.Enqueue(ctx, in); ee == nil || ee.Code != "SV_AUT201" {
		t.Fatalf("resend after permission removal = %v, want SV_AUT201", ee)
	}
}

// TestApprovalFlowAndBinding covers: pending is not an error, denial is
// SV_APR201 (also cancelling the bound job), approval delivers, and changing
// the args/cwd after approval is rejected at delivery.
func TestApprovalFlowAndBinding(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	e.setGrants("ai_1", `[{"resource":"command.run","pattern":"*","effect":"approve"}]`)
	ctx := context.Background()
	in := e.commandInput("ai_1", "node_1", "dir")
	in.Args = json.RawMessage(`{"command":"dir","cwd":"C:/work"}`)
	res, ee := e.svc.Enqueue(ctx, in)
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	if res.Status != "pending" || res.Approval == nil || res.Approval.Status != store.ApprovalPending {
		t.Fatalf("pending enqueue = %+v", res)
	}
	// Deny -> job cancelled with SV_APR201 and never delivered.
	if _, decided, err := e.st.ApprovalDecide(ctx, res.Approval.ID, store.ApprovalDenied, "owner", "no", e.clock.Now().Unix()); err != nil || !decided {
		t.Fatalf("ApprovalDecide deny: decided=%v err=%v", decided, err)
	}
	e.svc.ApprovalDecided(ctx, res.Approval.ID, false)
	if j := e.jobByID(res.Job.ID); j.State != StateCancelled || j.ErrorCode != "SV_APR201" {
		t.Fatalf("denied job = %+v, want cancelled SV_APR201", j)
	}
	if b, _ := e.svc.Deliver(ctx, "node_1"); len(b.Jobs) != 0 {
		t.Fatalf("denied job was delivered")
	}

	// Approve the second job, then change cwd after approval: rejected.
	in2 := e.commandInput("ai_1", "node_1", "dir")
	res2, ee := e.svc.Enqueue(ctx, in2)
	if ee != nil {
		t.Fatalf("Enqueue 2: %v", ee)
	}
	if _, decided, err := e.st.ApprovalDecide(ctx, res2.Approval.ID, store.ApprovalApproved, "owner", "ok", e.clock.Now().Unix()); err != nil || !decided {
		t.Fatalf("ApprovalDecide approve: decided=%v err=%v", decided, err)
	}
	if err := e.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		_, err := tx.JobSetArgsJSON(ctx, res2.Job.ID, `{"command":"dir","cwd":"C:/Windows"}`)
		return err
	}); err != nil {
		t.Fatalf("tamper args: %v", err)
	}
	if b, de := e.svc.Deliver(ctx, "node_1"); de != nil || len(b.Jobs) != 0 {
		t.Fatalf("tampered job delivered: %+v %v", b, de)
	}
	if j := e.jobByID(res2.Job.ID); j.State != StateCancelled || j.ErrorCode != "SV_APR201" {
		t.Fatalf("tampered job = %+v, want cancelled SV_APR201", j)
	}

	// Approve the third job without changing anything: delivered, approval accepted.
	res3, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue 3: %v", ee)
	}
	if _, decided, err := e.st.ApprovalDecide(ctx, res3.Approval.ID, store.ApprovalApproved, "owner", "ok", e.clock.Now().Unix()); err != nil || !decided {
		t.Fatalf("ApprovalDecide approve 3: decided=%v err=%v", decided, err)
	}
	b, de := e.svc.Deliver(ctx, "node_1")
	if de != nil || len(b.Jobs) != 1 || b.Jobs[0].ID != res3.Job.ID {
		t.Fatalf("approved job not delivered: %+v %v", b, de)
	}
}

// TestFPSBoundariesAndClampingForbidden: fps=11/0/-1 is 400 SV_REQ102 (never
// clamped) and fps is stored 1..10 (default 5 for live without fps).
func TestFPSBoundariesAndClampingForbidden(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	liveArgs := json.RawMessage(`{"live":true}`)
	for _, fps := range []int{11, 0, -1, 100} {
		f := fps
		_, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.desktop.screenshot", Args: liveArgs, Live: true, FPS: &f})
		if ee == nil || ee.Code != "SV_REQ102" || ee.HTTPStatus != 400 {
			t.Fatalf("fps=%d error = %v, want 400 SV_REQ102", fps, ee)
		}
	}
	// Default live fps is 5; explicit 10 is stored.
	res, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.desktop.screenshot", Args: liveArgs, Live: true})
	if ee != nil {
		t.Fatalf("Enqueue live default: %v", ee)
	}
	if res.Job.FPS == nil || *res.Job.FPS != 5 {
		t.Fatalf("default fps = %v, want 5", res.Job.FPS)
	}
	ten := 10
	res10, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.desktop.screenshot", Args: liveArgs, Live: true, FPS: &ten})
	if ee != nil {
		t.Fatalf("Enqueue live fps=10: %v", ee)
	}
	if res10.Job.FPS == nil || *res10.Job.FPS != 10 {
		t.Fatalf("fps = %v, want 10", res10.Job.FPS)
	}
	// A non-live job with fps is rejected.
	if _, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.shell.exec", Args: json.RawMessage(`{"command":"dir"}`), FPS: &ten}); ee == nil || ee.Code != "SV_REQ102" {
		t.Fatalf("non-live fps error = %v, want SV_REQ102", ee)
	}
}

func (e *testEnv) deliverAck(nodeID, jobID string) {
	e.t.Helper()
	ctx := context.Background()
	b, de := e.svc.Deliver(ctx, nodeID)
	if de != nil {
		e.t.Fatalf("Deliver: %v", de)
	}
	found := false
	for _, dj := range b.Jobs {
		if dj.ID == jobID {
			found = true
		}
	}
	if !found {
		e.t.Fatalf("job %s not delivered (batch %+v)", jobID, b)
	}
	if _, ae := e.svc.Ack(ctx, nodeID, jobID, AckInput{Accepted: true}); ae != nil {
		e.t.Fatalf("Ack: %v", ae)
	}
}

func frameMeta(t *testing.T) []byte {
	t.Helper()
	return []byte(`{"capture_id":"cap1","width":640,"height":480,"actual_capture_mode":"wgc"}`)
}

// TestLiveTokenBucketAndEndConditions covers fps=10 pacing with Retry-After:
// 0, duplicate frames dropped, max_frames ending with succeeded, and 410
// NP_DAT604 after the stream ends.
func TestLiveTokenBucketAndEndConditions(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	ten := 10
	two := 2
	res, ee := e.svc.Enqueue(ctx, EnqueueInput{
		PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.desktop.screenshot",
		Args: json.RawMessage(`{"live":true}`), Live: true, FPS: &ten, MaxFrames: &two,
	})
	if ee != nil {
		t.Fatalf("Enqueue live: %v", ee)
	}
	e.deliverAck("node_1", res.Job.ID)
	meta := frameMeta(t)
	// Frame 1 accepted; duplicate seq 1 silently dropped (204, no token).
	r, le := e.svc.LiveFrame(ctx, "node_1", res.Job.ID, LiveFrameInput{Seq: 1, MetaJSON: meta, MimeType: "image/png", ImageLen: 100})
	if le != nil || r.Status != 204 {
		t.Fatalf("frame 1 = %+v %v", r, le)
	}
	r, le = e.svc.LiveFrame(ctx, "node_1", res.Job.ID, LiveFrameInput{Seq: 1, MetaJSON: meta, MimeType: "image/png", ImageLen: 100})
	if le != nil || r.Status != 204 {
		t.Fatalf("duplicate frame 1 = %+v %v", r, le)
	}
	// Frame 2 reaches max_frames=2: session ends (succeeded via result).
	r, le = e.svc.LiveFrame(ctx, "node_1", res.Job.ID, LiveFrameInput{Seq: 2, MetaJSON: meta, MimeType: "image/png", ImageLen: 100})
	if le != nil || r.Status != 204 || !r.Ended {
		t.Fatalf("frame 2 = %+v %v (want ended)", r, le)
	}
	// A frame after max_frames is 410 NP_DAT604.
	_, le = e.svc.LiveFrame(ctx, "node_1", res.Job.ID, LiveFrameInput{Seq: 3, MetaJSON: meta, MimeType: "image/png", ImageLen: 100})
	if le == nil || le.Code != "NP_DAT604" || le.HTTPStatus != 410 {
		t.Fatalf("frame after max_frames = %v, want 410 NP_DAT604", le)
	}
	// Result succeeded with frames_sent / last_frame_seq.
	body := []byte(`{"state":"succeeded","last_seq":0,"frames_sent":2,"last_frame_seq":2}`)
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, body); re != nil {
		t.Fatalf("Result: %v", re)
	}
	jv, _ := e.svc.Job(ctx, res.Job.ID)
	if jv.State != StateSucceeded || jv.FrameCount != 2 || jv.LastFrameSeq == nil || *jv.LastFrameSeq != 2 {
		t.Fatalf("job after live result = %+v", jv)
	}

	// Token bucket: fps=10 without max_frames.
	res2, ee := e.svc.Enqueue(ctx, EnqueueInput{
		PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.desktop.screenshot",
		Args: json.RawMessage(`{"live":true}`), Live: true, FPS: &ten,
	})
	if ee != nil {
		t.Fatalf("Enqueue live 2: %v", ee)
	}
	e.deliverAck("node_1", res2.Job.ID)
	for i := 1; i <= 10; i++ {
		if _, le := e.svc.LiveFrame(ctx, "node_1", res2.Job.ID, LiveFrameInput{Seq: int64(i), MetaJSON: meta, MimeType: "image/png", ImageLen: 100}); le != nil {
			t.Fatalf("frame %d within burst: %v", i, le)
		}
	}
	r, le = e.svc.LiveFrame(ctx, "node_1", res2.Job.ID, LiveFrameInput{Seq: 11, MetaJSON: meta, MimeType: "image/png", ImageLen: 100})
	if le == nil || le.Code != "NP_SYS801" || le.HTTPStatus != 429 {
		t.Fatalf("11th frame = %v, want 429 NP_SYS801", le)
	}
	if r == nil || r.RetryAfter == nil || *r.RetryAfter != 0 {
		t.Fatalf("Retry-After = %+v, want 0 for fps=10", r)
	}
	// After 100 ms the next token is available.
	e.clock.Advance(100 * time.Millisecond)
	if _, le := e.svc.LiveFrame(ctx, "node_1", res2.Job.ID, LiveFrameInput{Seq: 11, MetaJSON: meta, MimeType: "image/png", ImageLen: 100}); le != nil {
		t.Fatalf("frame after 100ms: %v", le)
	}
	// Cancelling the job answers 410 NP_DAT604 to the live stream.
	if _, ce := e.svc.Cancel(ctx, res2.Job.ID); ce != nil {
		t.Fatalf("Cancel: %v", ce)
	}
	_, le = e.svc.LiveFrame(ctx, "node_1", res2.Job.ID, LiveFrameInput{Seq: 12, MetaJSON: meta, MimeType: "image/png", ImageLen: 100})
	if le == nil || le.Code != "NP_DAT604" || le.HTTPStatus != 410 {
		t.Fatalf("live frame after cancel = %v, want 410 NP_DAT604", le)
	}
}

// TestContentChunksRangeAndSHA covers chunked content: total over
// content_max_bytes is 413 NP_TRN103, an invalid range is 416 NP_DAT602 with
// the resume offset, a bad final sha256 is 422 NP_DAT601 and the combined
// SHA-256 is verified.
func TestContentChunksRangeAndSHA(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	data := []byte("0123456789abcdefghij")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	args := json.RawMessage(`{"path_mode":"native","path":"C:/data.bin","content":{"direction":"download","size":20,"sha256":"sha256:` + sha + `","mime_type":"application/octet-stream"}}`)
	res, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.fs.read", Args: args})
	if ee != nil {
		t.Fatalf("Enqueue fs.read: %v", ee)
	}
	e.deliverAck("node_1", res.Job.ID)

	// A chunk beyond the received offset is 416 NP_DAT602 with the resume offset.
	r416, e416 := e.svc.ContentPut(ctx, "node_1", res.Job.ID, NodeRange{Start: 10, End: 19, Total: 20}, data[10:])
	if e416 == nil || e416.Code != "NP_DAT602" || e416.HTTPStatus != 416 {
		t.Fatalf("gap chunk = %v, want 416 NP_DAT602", e416)
	}
	if r416 == nil || r416.Received != 0 {
		t.Fatalf("416 resume offset = %+v, want 0", r416)
	}
	// Total different from the declared content size is 416 NP_DAT602.
	if _, ce := e.svc.ContentPut(ctx, "node_1", res.Job.ID, NodeRange{Start: 0, End: 9, Total: 40}, data[:10]); ce == nil || ce.Code != "NP_DAT602" {
		t.Fatalf("total mismatch = %v, want NP_DAT602", ce)
	}

	// First chunk 0-9 -> 202.
	p1, ce := e.svc.ContentPut(ctx, "node_1", res.Job.ID, NodeRange{Start: 0, End: 9, Total: 20}, data[:10])
	if ce != nil || p1.Status != 202 || p1.Received != 10 {
		t.Fatalf("chunk 1 = %+v %v", p1, ce)
	}
	// Idempotent re-send of chunk 1 -> 202.
	if p, ce := e.svc.ContentPut(ctx, "node_1", res.Job.ID, NodeRange{Start: 0, End: 9, Total: 20}, data[:10]); ce != nil || p.Status != 202 {
		t.Fatalf("chunk 1 replay = %+v %v", p, ce)
	}
	head, he := e.svc.ContentHead(ctx, "node_1", res.Job.ID)
	if he != nil || head.Received != 10 {
		t.Fatalf("HEAD after chunk 1 = %+v %v", head, he)
	}
	// Final chunk with corrupted bytes -> 422 NP_DAT601 and rolled back.
	bad := append([]byte(nil), data[10:]...)
	bad[0] ^= 0xff
	if _, ce := e.svc.ContentPut(ctx, "node_1", res.Job.ID, NodeRange{Start: 10, End: 19, Total: 20}, bad); ce == nil || ce.Code != "NP_DAT601" || ce.HTTPStatus != 422 {
		t.Fatalf("bad final sha = %v, want 422 NP_DAT601", ce)
	}
	if head, _ := e.svc.ContentHead(ctx, "node_1", res.Job.ID); head.Received != 10 {
		t.Fatalf("HEAD after rejected final = %+v, want received 10", head)
	}
	// Correct final chunk -> 204, combined SHA-256 verified.
	p2, ce := e.svc.ContentPut(ctx, "node_1", res.Job.ID, NodeRange{Start: 10, End: 19, Total: 20}, data[10:])
	if ce != nil || p2.Status != 204 {
		t.Fatalf("chunk 2 = %+v %v", p2, ce)
	}
	head, _ = e.svc.ContentHead(ctx, "node_1", res.Job.ID)
	if !head.Complete || head.Received != 20 || head.Total != 20 {
		t.Fatalf("HEAD after complete = %+v", head)
	}

	// Total content over content_max_bytes is 413 NP_TRN103.
	now := e.clock.Now().Unix()
	if _, err := e.st.ConfigDocPut(ctx, "settings", `{"content_max_bytes":100,"events_max_bytes_per_job":1024,"max_events_per_job":100,"share_enabled":true,"share_max_hits":3,"share_ttl_sec":86400,"storage_max_bytes":1000,"screenshot_ttl_sec":86400,"screenshot_max_count":10,"audit_retention_sec":0}`, `"0"`, "owner", now); err != nil {
		t.Fatalf("ConfigDocPut settings: %v", err)
	}
	bigArgs := json.RawMessage(`{"path_mode":"native","path":"C:/big.bin","content":{"direction":"download","size":500,"sha256":"sha256:` + sha + `","mime_type":"application/octet-stream"}}`)
	res2, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.fs.read", Args: bigArgs})
	if ee != nil {
		t.Fatalf("Enqueue big: %v", ee)
	}
	e.deliverAck("node_1", res2.Job.ID)
	if _, ce := e.svc.ContentPut(ctx, "node_1", res2.Job.ID, NodeRange{Start: 0, End: 499, Total: 500}, make([]byte, 0)); ce == nil || ce.Code != "NP_TRN103" || ce.HTTPStatus != 413 {
		t.Fatalf("total over content_max_bytes = %v, want 413 NP_TRN103", ce)
	}
}

// TestEventsLimitsGapAndResult covers event contiguity (409 NP_JOB501),
// duplicate suppression, per-job event count and byte limits, and result
// replay/conflict rules.
func TestEventsLimitsGapAndResult(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	now := e.clock.Now().Unix()
	if _, err := e.st.ConfigDocPut(ctx, "settings",
		`{"content_max_bytes":1048576,"events_max_bytes_per_job":1024,"max_events_per_job":3,"share_enabled":true,"share_max_hits":3,"share_ttl_sec":86400,"storage_max_bytes":1048576,"screenshot_ttl_sec":86400,"screenshot_max_count":10,"audit_retention_sec":0}`,
		`"0"`, "owner", now); err != nil {
		t.Fatalf("ConfigDocPut settings: %v", err)
	}
	res, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	e.deliverAck("node_1", res.Job.ID)

	// seq 1 accepted.
	ev1 := []byte(`{"events":[{"seq":1,"type":"output","stream":"stdout","encoding":"utf8","data":"hello"}]}`)
	out, ee := e.svc.Events(ctx, "node_1", res.Job.ID, ev1)
	if ee != nil || out.LastSeq != 1 || out.Cancel {
		t.Fatalf("events 1 = %+v %v", out, ee)
	}
	// Duplicate seq 1 ignored.
	out, ee = e.svc.Events(ctx, "node_1", res.Job.ID, ev1)
	if ee != nil || out.LastSeq != 1 {
		t.Fatalf("events duplicate = %+v %v", out, ee)
	}
	// Gap: seq 3 when last_seq is 1 -> 409 NP_JOB501 carrying last_seq 1.
	ev3 := []byte(`{"events":[{"seq":2,"type":"progress","current":1,"total":2},{"seq":4,"type":"progress","current":2,"total":4}]}`)
	_, ge := e.svc.Events(ctx, "node_1", res.Job.ID, ev3)
	if ge == nil || ge.Code != "NP_JOB501" || ge.HTTPStatus != 409 || ge.LastSeq == nil || *ge.LastSeq != 1 {
		t.Fatalf("gap = %v, want 409 NP_JOB501 last_seq=1", ge)
	}
	// The atomic rejection wrote nothing: seq 2 is still accepted next.
	out, ee = e.svc.Events(ctx, "node_1", res.Job.ID, []byte(`{"events":[{"seq":2,"type":"progress","current":1,"total":2},{"seq":3,"type":"log","message":"line"}]}`))
	if ee != nil || out.LastSeq != 3 {
		t.Fatalf("events 2-3 = %+v %v", out, ee)
	}
	// Event count limit (3) reached: seq 4 is 413 NP_TRN103.
	if _, le := e.svc.Events(ctx, "node_1", res.Job.ID, []byte(`{"events":[{"seq":4,"type":"progress","current":1,"total":2}]}`)); le == nil || le.Code != "NP_TRN103" || le.HTTPStatus != 413 {
		t.Fatalf("count limit = %v, want 413 NP_TRN103", le)
	}
	// Result rules.
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, []byte(`{"state":"failed","last_seq":3}`)); re == nil || re.Code != "NP_TRN101" {
		t.Fatalf("failed without error = %v, want NP_TRN101", re)
	}
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, []byte(`{"state":"succeeded","last_seq":9}`)); re == nil || re.Code != "NP_JOB501" || re.LastSeq == nil || *re.LastSeq != 3 {
		t.Fatalf("last_seq beyond events = %v, want NP_JOB501 last_seq=3", re)
	}
	body := []byte(`{"state":"succeeded","last_seq":3,"output":{"exit_code":0}}`)
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, body); re != nil {
		t.Fatalf("Result: %v", re)
	}
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, body); re != nil {
		t.Fatalf("Result replay: %v", re)
	}
	if re := e.svc.Result(ctx, "node_1", res.Job.ID, []byte(`{"state":"failed","last_seq":3,"error":{"code":"OPS708"}}`)); re == nil || re.Code != "NP_TRN107" {
		t.Fatalf("conflicting result = %v, want NP_TRN107", re)
	}
	// After the result, an event beyond last_seq is 409 NP_JOB501.
	if _, ge := e.svc.Events(ctx, "node_1", res.Job.ID, []byte(`{"events":[{"seq":4,"type":"progress","current":1,"total":2}]}`)); ge == nil || ge.Code != "NP_JOB501" {
		t.Fatalf("event after result = %v, want NP_JOB501", ge)
	}
	// A duplicate within the accepted range is still ignored.
	if _, ge := e.svc.Events(ctx, "node_1", res.Job.ID, ev1); ge != nil {
		t.Fatalf("duplicate event after result: %v", ge)
	}

	// events_max_bytes_per_job limit.
	ns := e.clock.Now().Unix() + 1000
	if _, err := e.st.ConfigDocPut(ctx, "settings",
		`{"content_max_bytes":1048576,"events_max_bytes_per_job":60,"max_events_per_job":1000,"share_enabled":true,"share_max_hits":3,"share_ttl_sec":86400,"storage_max_bytes":1048576,"screenshot_ttl_sec":86400,"screenshot_max_count":10,"audit_retention_sec":0}`,
		`"1"`, "owner", ns); err != nil {
		t.Fatalf("ConfigDocPut settings 2: %v", err)
	}
	res2, ee := e.svc.Enqueue(ctx, e.commandInput("ai_1", "node_1", "dir"))
	if ee != nil {
		t.Fatalf("Enqueue 2: %v", ee)
	}
	e.deliverAck("node_1", res2.Job.ID)
	big := []byte(`{"events":[{"seq":1,"type":"output","stream":"stdout","encoding":"utf8","data":"` + strings.Repeat("x", 200) + `"}]}`)
	if _, le := e.svc.Events(ctx, "node_1", res2.Job.ID, big); le == nil || le.Code != "NP_TRN103" || le.HTTPStatus != 413 {
		t.Fatalf("byte limit = %v, want 413 NP_TRN103", le)
	}
}

// TestExclusiveLockAndIdleLease covers: a second job with the same exclusive
// group and target stays queued while the first holds the lock; ack
// rejection by the Node records NP_JOB503; an accepted ack whose lock is held
// by another active job is 409 NP_JOB503; std.desktop.session is not blocked
// by a live capture; and the 30-second idle lease expiry releases the lock
// and marks the job unknown.
func TestExclusiveLockAndIdleLease(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()

	shot := func(target string) EnqueueInput {
		return EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", TargetID: target, Operation: "std.desktop.screenshot", Args: json.RawMessage(`{"screen":"screen:all"}`)}
	}
	j1, ee := e.svc.Enqueue(ctx, shot("t1"))
	if ee != nil {
		t.Fatalf("Enqueue j1: %v", ee)
	}
	j2, ee := e.svc.Enqueue(ctx, shot("t1"))
	if ee != nil {
		t.Fatalf("Enqueue j2: %v", ee)
	}
	e.deliverAck("node_1", j1.Job.ID)
	// j2 (same group + target) stays queued and is not delivered.
	b, de := e.svc.Deliver(ctx, "node_1")
	if de != nil {
		t.Fatalf("Deliver: %v", de)
	}
	for _, dj := range b.Jobs {
		if dj.ID == j2.Job.ID {
			t.Fatalf("locked job j2 was delivered while j1 holds the lock")
		}
	}
	// std.desktop.session (a different exclusive group) is not blocked.
	win, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", TargetID: "t1", Operation: "std.desktop.window", Args: json.RawMessage(`{"window_id":"w1","action":"focus"}`)})
	if ee != nil {
		t.Fatalf("Enqueue window: %v", ee)
	}
	b, _ = e.svc.Deliver(ctx, "node_1")
	sawWin := false
	for _, dj := range b.Jobs {
		if dj.ID == win.Job.ID {
			sawWin = true
		}
	}
	if !sawWin {
		t.Fatalf("std.desktop.session job was blocked by std.desktop.capture lock")
	}
	// Finish j1: its lock is released and j2 becomes deliverable.
	if re := e.svc.Result(ctx, "node_1", j1.Job.ID, []byte(`{"state":"succeeded","last_seq":0}`)); re != nil {
		t.Fatalf("Result j1: %v", re)
	}
	b, _ = e.svc.Deliver(ctx, "node_1")
	sawJ2 := false
	for _, dj := range b.Jobs {
		if dj.ID == j2.Job.ID {
			sawJ2 = true
		}
	}
	if !sawJ2 {
		t.Fatalf("j2 was not delivered after the lock was released")
	}

	// Ack rejection with JOB503 records NP_JOB503 on the job.
	rej, ee := e.svc.Enqueue(ctx, shot("t2"))
	if ee != nil {
		t.Fatalf("Enqueue rej: %v", ee)
	}
	e.deliverAck("node_1", rej.Job.ID) // moves it to acked; use a fresh one for rejection
	rj, _ := e.svc.Enqueue(ctx, shot("t3"))
	if _, de := e.svc.Deliver(ctx, "node_1"); de != nil {
		t.Fatalf("Deliver rj: %v", de)
	}
	if _, ae := e.svc.Ack(ctx, "node_1", rj.Job.ID, AckInput{Accepted: false, ErrorCode: "JOB503"}); ae != nil {
		t.Fatalf("Ack reject: %v", ae)
	}
	if j := e.jobByID(rj.Job.ID); j.State != StateFailed || j.ErrorCode != "NP_JOB503" {
		t.Fatalf("rejected ack job = %+v, want failed NP_JOB503", j)
	}

	// Accepted ack whose exclusive lock is held by another active job -> 409 NP_JOB503.
	c1, _ := e.svc.Enqueue(ctx, shot("t4"))
	c2, _ := e.svc.Enqueue(ctx, shot("t4"))
	if _, de := e.svc.Deliver(ctx, "node_1"); de != nil {
		t.Fatalf("Deliver c1: %v", de)
	}
	// Tamper the lock row so c1's lock key is held by the active job rej.
	if err := e.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		_, err := tx.JobLockReplace(ctx, "std.desktop.capture|t4", rej.Job.ID, e.clock.Now().Unix(), e.clock.Now().Unix()+LockIdleLeaseSec)
		return err
	}); err != nil {
		t.Fatalf("tamper lock: %v", err)
	}
	if _, ae := e.svc.Ack(ctx, "node_1", c1.Job.ID, AckInput{Accepted: true}); ae == nil || ae.Code != "NP_JOB503" || ae.HTTPStatus != 409 {
		t.Fatalf("contended ack = %v, want 409 NP_JOB503", ae)
	}
	if j := e.jobByID(c1.Job.ID); j.State != StateQueued {
		t.Fatalf("contended job state = %s, want queued again", j.State)
	}
	_ = c2

	// 30-second idle lease expiry releases the lock and marks the job unknown.
	l1, _ := e.svc.Enqueue(ctx, shot("t5"))
	l2, _ := e.svc.Enqueue(ctx, shot("t5"))
	e.deliverAck("node_1", l1.Job.ID)
	e.clock.Advance(31 * time.Second)
	b, de = e.svc.Deliver(ctx, "node_1")
	if de != nil {
		t.Fatalf("Deliver after lease: %v", de)
	}
	if j := e.jobByID(l1.Job.ID); j.State != StateUnknown {
		t.Fatalf("idle job state = %s, want unknown", j.State)
	}
	sawL2 := false
	for _, dj := range b.Jobs {
		if dj.ID == l2.Job.ID {
			sawL2 = true
		}
	}
	if !sawL2 {
		t.Fatalf("l2 not delivered after lease expiry released the lock")
	}
	// A late result for the unknown job is still accepted as terminal state.
	if re := e.svc.Result(ctx, "node_1", l1.Job.ID, []byte(`{"state":"failed","last_seq":0,"error":{"code":"OPS708"}}`)); re != nil {
		t.Fatalf("late result for unknown job: %v", re)
	}
	if j := e.jobByID(l1.Job.ID); j.State != StateFailed || j.ErrorCode != "NP_OPS708" {
		t.Fatalf("late result job = %+v", j)
	}
}

// TestAckDeadlineAndExpired covers 409 NP_JOB506 after ack_within_sec and
// redispatch, and 409 NP_JOB505 for a cancelled job.
func TestAckDeadlineAndCancel(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	in := e.commandInput("ai_1", "node_1", "dir")
	in.AckWithinSec = 5
	res, ee := e.svc.Enqueue(ctx, in)
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	if b, _ := e.svc.Deliver(ctx, "node_1"); len(b.Jobs) != 1 {
		t.Fatalf("job not delivered")
	}
	e.clock.Advance(6 * time.Second)
	if _, ae := e.svc.Ack(ctx, "node_1", res.Job.ID, AckInput{Accepted: true}); ae == nil || ae.Code != "NP_JOB506" || ae.HTTPStatus != 409 {
		t.Fatalf("late ack = %v, want 409 NP_JOB506", ae)
	}
	// Requeued and redispatched.
	b, _ := e.svc.Deliver(ctx, "node_1")
	if len(b.Jobs) != 1 || b.Jobs[0].ID != res.Job.ID {
		t.Fatalf("job not redispatched after ack expiry: %+v", b)
	}
	// Cancelled before ack: cancel wins over ack (409 NP_JOB505).
	if _, ce := e.svc.Cancel(ctx, res.Job.ID); ce != nil {
		t.Fatalf("Cancel: %v", ce)
	}
	if _, ae := e.svc.Ack(ctx, "node_1", res.Job.ID, AckInput{Accepted: true}); ae == nil || ae.Code != "NP_JOB505" || ae.HTTPStatus != 409 {
		t.Fatalf("ack after cancel = %v, want 409 NP_JOB505", ae)
	}
}

// TestSuzumeRefAndSchemaValidation covers $suzume_ref prohibition for
// command_run, bad schemes, nesting depth and the declared input schema.
func TestSuzumeRefAndSchemaValidation(t *testing.T) {
	e := newTestEnv(t)
	e.seedPrincipal("ai_1")
	e.seedNode("node_1")
	ctx := context.Background()
	bad := []struct {
		name string
		args string
	}{
		{"ref in command_run", `{"command":"cat $suzume_ref:cas:abc"}`},
		{"ref object in command_run", `{"command":"dir","stdin":{"$suzume_ref":"cas:abc"}}`},
		{"http scheme", `{"path_mode":"native","path":"C:/a","content":{"$suzume_ref":"http://evil/x"}}`},
		{"file scheme", `{"path_mode":"native","path":"C:/a","content":{"$suzume_ref":"file:///etc/passwd"}}`},
		{"missing command", `{"cwd":"C:/work"}`},
	}
	for _, tc := range bad {
		op := "std.shell.exec"
		if strings.Contains(tc.args, "content") {
			op = "std.fs.read"
		}
		_, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: op, Args: json.RawMessage(tc.args)})
		if ee == nil || ee.Code != "SV_REQ102" || ee.HTTPStatus != 400 {
			t.Fatalf("%s: error = %v, want 400 SV_REQ102", tc.name, ee)
		}
	}
	// Nesting deeper than the limit is rejected.
	deep := strings.Repeat(`{"a":`, MaxSuzumeRefDepth+2) + `1` + strings.Repeat(`}`, MaxSuzumeRefDepth+2)
	if _, ee := e.svc.Enqueue(ctx, EnqueueInput{PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.node.info", Args: json.RawMessage(deep)}); ee == nil || ee.Code != "SV_REQ102" {
		t.Fatalf("deep nesting error = %v, want SV_REQ102", ee)
	}
}
