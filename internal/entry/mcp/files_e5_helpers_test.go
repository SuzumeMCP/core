package mcpentry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/SuzumeMCP/server/internal/jobs"
)

// e5SHA returns the lowercase hex SHA-256 of b.
func e5SHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// e5DeliverAck delivers the queued jobs to node_n1, asserts jobID is among
// them and acknowledges it.
func e5DeliverAck(t *testing.T, e *mcpEnv, jobID string) {
	t.Helper()
	batch, de := e.jobs.Deliver(e.ctx, "node_n1")
	if de != nil {
		t.Fatalf("Deliver: %v", de)
	}
	found := false
	for _, j := range batch.Jobs {
		if j.ID == jobID {
			found = true
		}
	}
	if !found {
		t.Fatalf("job %s was not delivered: %+v", jobID, batch.Jobs)
	}
	if _, ae := e.jobs.Ack(e.ctx, "node_n1", jobID, jobs.AckInput{Accepted: true}); ae != nil {
		t.Fatalf("Ack %s: %v", jobID, ae)
	}
}

// e5JobArgs decodes the stored arguments of a job.
func e5JobArgs(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("job args are not JSON: %v (%s)", err, raw)
	}
	return m
}

// e5FindJob returns the newest job of the given operation for ai_1, or nil.
func e5FindJob(t *testing.T, e *mcpEnv, op string) *jobs.JobView {
	t.Helper()
	list, le := e.core.ListJobs(e.ctx, "", "node_n1", "ai_1", 100)
	if le != nil {
		t.Fatalf("ListJobs: %v", le)
	}
	var out *jobs.JobView
	for i := range list {
		if list[i].Operation == op {
			v := list[i]
			out = &v
			break
		}
	}
	return out
}

// e5CountJobs counts the jobs of an operation for ai_1 regardless of state.
func e5CountJobs(t *testing.T, e *mcpEnv, op string) int {
	t.Helper()
	list, le := e.core.ListJobs(e.ctx, "", "node_n1", "ai_1", 200)
	if le != nil {
		t.Fatalf("ListJobs: %v", le)
	}
	n := 0
	for i := range list {
		if list[i].Operation == op {
			n++
		}
	}
	return n
}

// e5CompleteStat delivers/acks a std.fs.stat job and posts the succeeded
// result reporting content (size and sha256).
func e5CompleteStat(t *testing.T, e *mcpEnv, jobID string, content []byte) {
	t.Helper()
	e5DeliverAck(t, e, jobID)
	res := fmt.Sprintf(`{"state":"succeeded","exists":true,"kind":"file","size":%d,"sha256":"sha256:%s","modified_at":"2027-01-01T00:00:00Z"}`, len(content), e5SHA(content))
	if re := e.jobs.Result(e.ctx, "node_n1", jobID, []byte(res)); re != nil {
		t.Fatalf("stat Result: %v", re)
	}
}

// e5CompleteRead delivers/acks a std.fs.read job, PUTs content through
// /content and posts a succeeded result.
func e5CompleteRead(t *testing.T, e *mcpEnv, jobID string, content []byte) {
	t.Helper()
	e5DeliverAck(t, e, jobID)
	if len(content) == 0 {
		if _, ce := e.jobs.ContentPut(e.ctx, "node_n1", jobID, jobs.NodeRange{Zero: true, Total: 0}, []byte{}); ce != nil {
			t.Fatalf("ContentPut zero: %v", ce)
		}
	} else {
		rng := jobs.NodeRange{Start: 0, End: int64(len(content)) - 1, Total: int64(len(content))}
		if _, ce := e.jobs.ContentPut(e.ctx, "node_n1", jobID, rng, content); ce != nil {
			t.Fatalf("ContentPut: %v", ce)
		}
	}
	res := fmt.Sprintf(`{"state":"succeeded","size":%d,"sha256":"sha256:%s","slice_offset":0,"slice_size":%d,"eof":true}`, len(content), e5SHA(content), len(content))
	if re := e.jobs.Result(e.ctx, "node_n1", jobID, []byte(res)); re != nil {
		t.Fatalf("read Result: %v", re)
	}
}

// e5SeedReadJob enqueues a standalone std.fs.read job (content download
// descriptor) for ai_1 and completes it with content, returning the job id.
// No continuation is registered for it, so direct ApplyNodeFileEdit tests can
// use it freely.
func e5SeedReadJob(t *testing.T, e *mcpEnv, path, mount string, content []byte) string {
	t.Helper()
	args, err := json.Marshal(map[string]any{
		"path_mode": "posix", "mount": mount, "path": path,
		"content": map[string]any{
			"direction": "download", "size": len(content),
			"sha256": "sha256:" + e5SHA(content), "mime_type": "application/octet-stream",
		},
	})
	if err != nil {
		t.Fatalf("marshal read args: %v", err)
	}
	res, ee := e.jobs.Enqueue(e.ctx, jobs.EnqueueInput{PrincipalID: "ai_1", NodeID: "node_n1", Operation: "std.fs.read", Args: args})
	if ee != nil {
		t.Fatalf("enqueue read job: %v", ee)
	}
	e5CompleteRead(t, e, res.Job.ID, content)
	return res.Job.ID
}
