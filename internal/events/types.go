package events

import (
	"encoding/json"
	"time"
)

// Event types allowed by the events.type CHECK constraint (§2.3.9).
const (
	TypeMailReceived     = "mail.received"
	TypeBoardUpdated     = "board.updated"
	TypeApprovalResolved = "approval.resolved"
	TypeJobFinished      = "job.finished"
	TypeSchemaChanged    = "schema.changed"
)

// Paging and wait limits.
const (
	// DefaultLimit is the number of events returned when limit is omitted.
	DefaultLimit = 50
	// MaxLimit is the largest accepted page size.
	MaxLimit = 200
	// MaxWaitSec is the hard ceiling of a long-poll wait (below the 100 s
	// Cloudflare Tunnel timeout; config.api.events_long_poll_sec defaults to
	// 30 and is validated to 1..60).
	MaxWaitSec = 60
)

// ValidType reports whether t is one of the five catalogued event types.
func ValidType(t string) bool {
	switch t {
	case TypeMailReceived, TypeBoardUpdated, TypeApprovalResolved, TypeJobFinished, TypeSchemaChanged:
		return true
	}
	return false
}

// Visibility describes who may read an event (visibility_json):
//
//	{"all":true}                  every authenticated principal
//	{"principals":["ai_..."]}     only the listed principals
//	{"board":true}                Board readers (Board Profile principals)
type Visibility struct {
	All        bool     `json:"all,omitempty"`
	Principals []string `json:"principals,omitempty"`
	Board      bool     `json:"board,omitempty"`
}

// VisibleFor reports whether the event is visible to principalID. An empty
// Visibility means "all". A board-scoped event is visible to every
// authenticated principal (Board content notices); a principals-scoped event
// is visible only to the listed principals.
func (v Visibility) VisibleFor(principalID string) bool {
	if v.All || v.Board || (len(v.Principals) == 0 && !v.All && !v.Board) {
		return true
	}
	for _, p := range v.Principals {
		if p == principalID {
			return true
		}
	}
	return false
}

// Event is the common envelope {seq, stream_epoch, type, created_at, data}
// shared by /api/v0/events, briefing(after=...) and the Console SSE stream.
// created_at is RFC 3339 UTC. Data carries facts only (never instructions).
type Event struct {
	Seq         int64           `json:"seq"`
	StreamEpoch string          `json:"stream_epoch"`
	Type        string          `json:"type"`
	CreatedAt   string          `json:"created_at"`
	Data        json.RawMessage `json:"data"`
}

// Record is a stored event including its visibility.
type Record struct {
	Event
	Visibility Visibility
}

// PrincipalVisibility returns the visibility of an event that belongs to one
// principal (the requester of a job, the owner of an approval): only that
// principal reads it through /api/v0/events and briefing(after=...), while
// Console administrators (AllVisibility) still see every event. An empty
// principalID falls back to every authenticated principal.
func PrincipalVisibility(principalID string) Visibility {
	if principalID == "" {
		return Visibility{All: true}
	}
	return Visibility{Principals: []string{principalID}}
}

// JobFinishedData is the factual payload of a job.finished event. It carries
// identifiers and the terminal state only: never arguments, environment,
// output, result bodies or any secret.
type JobFinishedData struct {
	EntityType  string `json:"entity_type"`
	EntityID    string `json:"entity_id"`
	JobID       string `json:"job_id"`
	NodeID      string `json:"node_id"`
	PrincipalID string `json:"principal_id"`
	Operation   string `json:"operation"`
	State       string `json:"state"`
	ResultState string `json:"result_state,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
	ActorType   string `json:"actor_type"`
}

// ApprovalResolvedData is the factual payload of an approval.resolved event.
// It carries the approval identifiers and its final status only: never the
// request body, the argument values or the operator's free-text reason.
type ApprovalResolvedData struct {
	EntityType  string `json:"entity_type"`
	EntityID    string `json:"entity_id"`
	ApprovalID  string `json:"approval_id"`
	Status      string `json:"status"`
	PrincipalID string `json:"principal_id"`
	Kind        string `json:"kind"`
	NodeID      string `json:"node_id,omitempty"`
	Operation   string `json:"operation,omitempty"`
	DecidedBy   string `json:"decided_by,omitempty"`
	ActorType   string `json:"actor_type"`
}

// PublishInput describes one event to append inside a caller transaction.
type PublishInput struct {
	Type       string
	Visibility Visibility
	// Data is marshaled to JSON as the envelope's data member.
	Data any
}

// State is the single stream_state row.
type State struct {
	StreamEpoch    string
	MinRetainedSeq int64
	LastSeq        int64
	UpdatedAt      int64
}

// QueryInput selects a page of events (and optionally how long to wait).
type QueryInput struct {
	// PrincipalID is the reader; visibility filtering uses it.
	PrincipalID string
	// AllVisibility disables visibility filtering (Console administrators).
	AllVisibility bool
	// After returns events with seq > After. 0 means "from the beginning"
	// (which yields resync_required once retention has pruned the start).
	After int64
	// StreamEpoch, when non-empty, must equal the current epoch; otherwise
	// the result carries resync_required: true.
	StreamEpoch string
	// Limit is the page size (0 means DefaultLimit; MaxLimit is enforced).
	Limit int
	// Wait is the long-poll budget; 0 returns immediately.
	Wait time.Duration
}

// QueryResult is the /api/v0/events and briefing(after=...) document. The
// JSON shape is identical for both surfaces.
type QueryResult struct {
	Events         []Event `json:"events"`
	HasMore        bool    `json:"has_more"`
	NextSeq        int64   `json:"next_seq"`
	ResyncRequired bool    `json:"resync_required"`
	StreamEpoch    string  `json:"stream_epoch"`
}

// PruneResult reports what Prune removed.
type PruneResult struct {
	Deleted        int64
	MinRetainedSeq int64
	StreamEpoch    string
}
