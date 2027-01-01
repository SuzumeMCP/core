package jobs

import (
	"encoding/json"

	"github.com/SuzumeMCP/server/internal/errors"
)

// PR-12 job domain types (implementation-plan §2.3.6, §3 PR-12; SNP v0.2.0
// §7-§9).
//
// Every job row insert goes through Service.Enqueue (enqueue.go); the only
// job insert statement in the repository is sqlInsertJob in
// internal/store/jobs_repo.go, executed solely by DomainTx.JobInsert
// (verified by static_test.go).

// Job states (jobs.state CHECK constraint).
const (
	StateQueued    = "queued"
	StateDelivered = "delivered"
	StateAcked     = "acked"
	StateRunning   = "running"
	StateSucceeded = "succeeded"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
	StateExpired   = "expired"
	StateUnknown   = "unknown"
)

// Result states (jobs.result_state CHECK constraint).
const (
	ResultSucceeded = "succeeded"
	ResultFailed    = "failed"
	ResultCancelled = "cancelled"
	ResultUnknown   = "unknown"
)

// Limit constants of §2.3.6 / PR-12.
const (
	// MaxFPS is the live ceiling: fps is validated in 1..10 and never clamped.
	MaxFPS = 10
	// DefaultLiveFPS is live_options.fps when omitted (SNP §9).
	DefaultLiveFPS = 5
	// MinTimeoutSec / MaxTimeoutSec bound timeout_sec (SNP §8).
	MinTimeoutSec = 1
	MaxTimeoutSec = 86400
	// MinAckWithinSec / MaxAckWithinSec bound ack_within_sec (SNP §8).
	MinAckWithinSec = 1
	MaxAckWithinSec = 300
	// JSONMaxBytes bounds job JSON bodies (json_max_bytes default).
	JSONMaxBytes int64 = 1 << 20
	// ChunkMaxBytes bounds one plaintext /content chunk (chunk_max_bytes).
	ChunkMaxBytes int64 = 8 << 20
	// FrameMaxBytes bounds one plaintext live frame incl. meta (frame_max_bytes).
	FrameMaxBytes int64 = 8 << 20
	// MaxEventsPerBatch is the SNP §8 batch limit of POST /events.
	MaxEventsPerBatch = 256
	// MaxFrameMetaBytes is the 16 KiB Node-Frame-Meta / E2EE live meta limit.
	MaxFrameMetaBytes = 16384
	// LockIdleLeaseSec is the 30-second exclusive-lock idle lease.
	LockIdleLeaseSec int64 = 30
	// IdempotencyTTLSeconds is the 24-hour idempotency TTL.
	IdempotencyTTLSeconds int64 = 86400
	// DefaultApprovalTTLSeconds is the default lifetime of a pending approval.
	DefaultApprovalTTLSeconds int64 = 600
	// MaxRequestBytes bounds a result body accepted from a Node.
	MaxResultBytes = JSONMaxBytes
	// $suzume_ref expansion limits (PR-12 structural validation; resolution
	// itself lands with the virtual FS in PR-13).
	MaxSuzumeRefDepth = 8
	MaxSuzumeRefBytes = 256 * 1024
)

// Limits are the per-job server limits read from the settings document.
type Limits struct {
	ContentMaxBytes      int64
	EventsMaxBytesPerJob int64
	MaxEventsPerJob      int
}

// DefaultLimits mirrors guardrails.DefaultSettings (avoiding an L2 import).
func DefaultLimits() Limits {
	return Limits{ContentMaxBytes: 1 << 30, EventsMaxBytesPerJob: 1 << 20, MaxEventsPerJob: 10000}
}

// Job is one jobs row.
type Job struct {
	ID                   string
	PrincipalID          string
	PrincipalName        string
	NodeID               string
	TargetID             string
	Operation            string
	OperationHash        string
	ArgsJSON             string
	ArgsHash             string
	TimeoutSec           int
	AckWithinSec         int
	State                string
	Live                 bool
	FPS                  *int
	MaxFrames            *int
	ExclusiveKey         string
	ApprovalID           string
	IdempotencyKey       string
	ResultState          string
	ResultJSON           string
	ErrorCode            string
	ContentTotalBytes    int64
	ContentReceivedBytes int64
	ContentSHA256        string
	EventsBytes          int64
	EventCount           int64
	FrameCount           int64
	LastFrameSeq         *int64
	CreatedAt            int64
	DeliveredAt          int64
	AckDeadlineAt        int64
	AckedAt              int64
	StartedAt            int64
	FinishedAt           int64
	LeaseExpiresAt       int64
}

// JobView is the Console representation of a job.
type JobView struct {
	ID                   string          `json:"id"`
	PrincipalID          string          `json:"principal_id"`
	NodeID               string          `json:"node_id"`
	TargetID             *string         `json:"target_id"`
	Operation            string          `json:"operation"`
	OperationHash        string          `json:"operation_hash"`
	Args                 json.RawMessage `json:"args,omitempty"`
	TimeoutSec           int             `json:"timeout_sec"`
	AckWithinSec         int             `json:"ack_within_sec"`
	State                string          `json:"state"`
	Live                 bool            `json:"live"`
	FPS                  *int            `json:"fps,omitempty"`
	MaxFrames            *int            `json:"max_frames,omitempty"`
	ApprovalID           string          `json:"approval_id,omitempty"`
	IdempotencyKey       string          `json:"idempotency_key,omitempty"`
	ResultState          string          `json:"result_state,omitempty"`
	Result               json.RawMessage `json:"result,omitempty"`
	ErrorCode            string          `json:"error_code,omitempty"`
	ContentTotalBytes    int64           `json:"content_total_bytes"`
	ContentReceivedBytes int64           `json:"content_received_bytes"`
	ContentSHA256        string          `json:"content_sha256,omitempty"`
	EventsBytes          int64           `json:"events_bytes"`
	EventCount           int64           `json:"event_count"`
	FrameCount           int64           `json:"frame_count"`
	LastFrameSeq         *int64          `json:"last_frame_seq,omitempty"`
	CreatedAt            int64           `json:"created_at"`
	DeliveredAt          int64           `json:"delivered_at,omitempty"`
	AckDeadlineAt        int64           `json:"ack_deadline_at,omitempty"`
	AckedAt              int64           `json:"acked_at,omitempty"`
	StartedAt            int64           `json:"started_at,omitempty"`
	FinishedAt           int64           `json:"finished_at,omitempty"`
	LeaseExpiresAt       int64           `json:"lease_expires_at,omitempty"`
	// ServerTruncated is recorded when event storage was head-dropped (owned by
	// the Server; never written into result.truncated).
	ServerTruncated bool `json:"server_truncated,omitempty"`
	// ScreenshotPath is the stored /server/screenshots/<node_id>/<name> path of
	// a finished std.desktop.screenshot job (set by the core result hook; never
	// stored in the database and never part of the Node result JSON).
	ScreenshotPath string `json:"screenshot_path,omitempty"`
}

// View converts a stored job to its Console document (canonical stored values
// only).
func (j Job) View() JobView {
	v := JobView{
		ID: j.ID, PrincipalID: j.PrincipalID, NodeID: j.NodeID, Operation: j.Operation, OperationHash: j.OperationHash,
		TimeoutSec: j.TimeoutSec, AckWithinSec: j.AckWithinSec, State: j.State, Live: j.Live,
		FPS: j.FPS, MaxFrames: j.MaxFrames, ApprovalID: j.ApprovalID, IdempotencyKey: j.IdempotencyKey,
		ResultState: j.ResultState, ErrorCode: j.ErrorCode,
		ContentTotalBytes: j.ContentTotalBytes, ContentReceivedBytes: j.ContentReceivedBytes, ContentSHA256: j.ContentSHA256,
		EventsBytes: j.EventsBytes, EventCount: j.EventCount, FrameCount: j.FrameCount, LastFrameSeq: j.LastFrameSeq,
		CreatedAt: j.CreatedAt, DeliveredAt: j.DeliveredAt, AckDeadlineAt: j.AckDeadlineAt, AckedAt: j.AckedAt,
		StartedAt: j.StartedAt, FinishedAt: j.FinishedAt, LeaseExpiresAt: j.LeaseExpiresAt,
	}
	if j.TargetID != "" {
		t := j.TargetID
		v.TargetID = &t
	}
	if json.Valid([]byte(j.ArgsJSON)) {
		v.Args = json.RawMessage(j.ArgsJSON)
	}
	if j.ResultJSON != "" && json.Valid([]byte(j.ResultJSON)) {
		v.Result = json.RawMessage(j.ResultJSON)
	}
	return v
}

// ApprovalInfo is the approval summary returned alongside a pending enqueue.
type ApprovalInfo struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	RequestHash string `json:"request_hash"`
	ExpiresAt   int64  `json:"expires_at"`
}

// EnqueueInput is one job submission. Every entry point (MCP tools in PR-16,
// Console, AI principals) goes through Service.Enqueue with this input.
type EnqueueInput struct {
	PrincipalID    string
	NodeID         string
	TargetID       string
	Operation      string
	Args           json.RawMessage
	TimeoutSec     int
	AckWithinSec   int
	Live           bool
	FPS            *int
	MaxFrames      *int
	IdempotencyKey string
	// Endpoint names the calling surface for idempotency_keys.endpoint
	// ("mcp:command_run", "console:jobs", ...). Optional.
	Endpoint string
	// ApprovalKind overrides approvals.kind (default command_run for
	// std.shell.exec, node_call otherwise).
	ApprovalKind string
	// ApprovalTTL overrides the default approval lifetime in seconds.
	ApprovalTTL int64
	// UploadContent, when non-nil, is the Server → Node plaintext payload of a
	// std.fs.write job (args.content.direction="upload"). Enqueue stages it as
	// the job's /content payload before the job can be delivered (PR-E5), so
	// the Node's GET /node/v0/jobs/{id}/content always has the bytes ready.
	UploadContent *[]byte
}

// EnqueueResult is the outcome of Enqueue. Status is "queued" when the job is
// immediately deliverable, "pending" while an approval is awaited (not an
// error), and "replayed" for an idempotent hit returning the same job.
type EnqueueResult struct {
	Status   string        `json:"status"`
	Job      JobView       `json:"job"`
	Approval *ApprovalInfo `json:"approval,omitempty"`
}

// DeliveryJob is one job entry of GET /node/v0/jobs (SNP §8).
type DeliveryJob struct {
	ID            string          `json:"id"`
	TargetID      *string         `json:"target_id"`
	Operation     string          `json:"operation"`
	OperationHash string          `json:"operation_hash"`
	Args          json.RawMessage `json:"args"`
	TimeoutSec    int             `json:"timeout_sec"`
	AckWithinSec  int             `json:"ack_within_sec"`
	Live          bool            `json:"live,omitempty"`
	LiveOptions   *LiveOptions    `json:"live_options,omitempty"`
	Actor         DeliveryActor   `json:"actor"`
}

// LiveOptions is the live_options object of a live job delivery.
type LiveOptions struct {
	FPS       int  `json:"fps"`
	MaxFrames *int `json:"max_frames,omitempty"`
}

// DeliveryActor describes the requester shown to the Node.
type DeliveryActor struct {
	Label   string `json:"label"`
	Kind    string `json:"kind"`
	Overlay bool   `json:"overlay"`
}

// DeliveryBatch is the GET /node/v0/jobs response document.
type DeliveryBatch struct {
	Jobs   []DeliveryJob `json:"jobs"`
	Cancel []string      `json:"cancel"`
}

// Empty reports whether neither jobs nor cancellations are deliverable.
func (b *DeliveryBatch) Empty() bool { return b == nil || (len(b.Jobs) == 0 && len(b.Cancel) == 0) }

// AckInput is the POST /node/v0/jobs/{id}/ack body.
type AckInput struct {
	Accepted  bool
	ErrorCode string
}

// EventInput is one validated event of POST /node/v0/jobs/{id}/events.
type EventInput struct {
	Seq      int64
	Type     string
	Stream   string
	Encoding string
	Charset  string
	Data     []byte
	MetaJSON string
	Size     int64
}

// EventsResult is the POST /events response.
type EventsResult struct {
	LastSeq int64 `json:"last_seq"`
	Cancel  bool  `json:"cancel"`
}

// ContentState reports the plaintext content transfer state of a job.
type ContentState struct {
	Direction    string // upload | download (Server perspective)
	DeclaredSize int64  // args.content.size when declared, else -1
	DeclaredSHA  string
	Total        int64
	Received     int64
	Complete     bool
}

// NodeRange is a parsed `Node-Range: bytes <start>-<end>/<total>` header.
type NodeRange struct {
	Start int64
	End   int64
	Total int64
	Zero  bool // bytes */0
}

// ContentPutResult is the outcome of a PUT /content chunk.
type ContentPutResult struct {
	Status   int // 202 partial, 204 final
	Received int64
	Total    int64
}

// ContentSlice is the outcome of a GET /content read.
type ContentSlice struct {
	Data   []byte
	Start  int64
	End    int64
	Total  int64
	Ranged bool
}

// LiveFrameInput is one validated live frame handed to the domain.
type LiveFrameInput struct {
	Seq      int64
	MetaJSON []byte
	MimeType string
	ImageLen int
}

// LiveResult is the outcome of a live frame; Status is 204 (accepted or
// duplicate) or an error is returned for 409/410/413/416/429. On a 429
// NP_SYS801 rate limit RetryAfter carries the Retry-After header value.
type LiveResult struct {
	Status       int
	FramesSent   int64
	LastFrameSeq int64
	Ended        bool
	RetryAfter   *int
}

func jobErr(code, detail string) *errors.Error { return errors.New(code).WithDetail(detail) }
