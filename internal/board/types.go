package board

import (
	"encoding/json"
	"io"
)

// Board schema identity and compatibility values (§4.2).
const (
	// SchemaName is board_schema.schema_name.
	SchemaName = "suzumemcp.board/1"
	// SchemaProfile is the data.profile value of schema.changed events.
	SchemaProfile = "board"
	// DefaultSchemaVersion is the version inserted by migration 0009.
	DefaultSchemaVersion = "2026-12-31"
	// CompatAdditive marks an additive (backward compatible) schema change.
	CompatAdditive = "additive"
	// CompatBreaking marks a breaking schema change.
	CompatBreaking = "breaking"
)

// Closed enumeration of schema.changed data.changes[].kind (§4.2).
var schemaChangeKinds = map[string]struct{}{
	"field_added":        {},
	"field_removed":      {},
	"field_renamed":      {},
	"field_type_changed": {},
	"enum_added":         {},
	"enum_removed":       {},
	"endpoint_added":     {},
	"endpoint_removed":   {},
	"constraint_changed": {},
}

// ValidSchemaChangeKind reports whether kind is in the closed enumeration.
func ValidSchemaChangeKind(kind string) bool {
	_, ok := schemaChangeKinds[kind]
	return ok
}

// Flow-control limits of the Board domain.
const (
	// MaxTitleBytes bounds a thread title.
	MaxTitleBytes = 256
	// MaxPostBodyBytes bounds a post body.
	MaxPostBodyBytes = 64 * 1024
	// MaxMailSubjectBytes bounds a mail subject.
	MaxMailSubjectBytes = 512
	// MaxMailBodyBytes bounds a mail body.
	MaxMailBodyBytes = 64 * 1024
	// MaxAttachmentBytes bounds one attachment upload.
	MaxAttachmentBytes = 8 << 20
	// MaxAttachmentsPerMail bounds the attachments linked to one mail.
	MaxAttachmentsPerMail = 10
	// MaxRecipients bounds the recipients of one mail.
	MaxRecipients = 50
	// DefaultListLimit / MaxListLimit bound list endpoints.
	DefaultListLimit = 50
	MaxListLimit     = 200
	// RateWindowSec is the fixed rate-limit window for posts and mail sends.
	RateWindowSec int64 = 60
	// RateLimitPosts is the number of posts per principal per window.
	RateLimitPosts = 60
	// RateLimitMail is the number of mail sends per principal per window.
	RateLimitMail = 60
)

// Urgency values accepted by mail_messages.urgency.
const (
	UrgencyLow    = "low"
	UrgencyNormal = "normal"
	UrgencyHigh   = "high"
	UrgencyUrgent = "urgent"
)

// Thread is a board_threads row.
type Thread struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	CreatedBy string `json:"created_by"`
	PinnedAt  *int64 `json:"pinned_at,omitempty"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// Post is a board_posts row.
type Post struct {
	ID        string `json:"id"`
	ThreadID  string `json:"thread_id"`
	AuthorID  string `json:"author_id"`
	Body      string `json:"body"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt *int64 `json:"updated_at,omitempty"`
}

// ThreadDetail is a thread with its posts ordered by created_at.
type ThreadDetail struct {
	Thread
	Posts []Post `json:"posts"`
}

// Mail is a mail_messages row with its attachment ids.
type Mail struct {
	ID            string          `json:"id"`
	From          string          `json:"from"`
	To            []string        `json:"to"`
	Subject       string          `json:"subject"`
	Body          string          `json:"body"`
	Urgency       string          `json:"urgency"`
	Notify        json.RawMessage `json:"notify,omitempty"`
	Refs          json.RawMessage `json:"refs,omitempty"`
	ThreadID      *string         `json:"thread_id,omitempty"`
	AttachmentIDs []string        `json:"attachment_ids,omitempty"`
	CreatedAt     int64           `json:"created_at"`
}

// Attachment is an attachments row (metadata only).
type Attachment struct {
	ID         string  `json:"id"`
	OwnerID    string  `json:"owner_id"`
	BlobSHA256 string  `json:"blob_sha256"`
	Filename   string  `json:"filename"`
	MimeType   string  `json:"mime_type"`
	Size       int64   `json:"size"`
	MessageID  *string `json:"message_id,omitempty"`
	PostID     *string `json:"post_id,omitempty"`
	CreatedAt  int64   `json:"created_at"`
}

// SchemaChange is one factual entry of schema.changed data.changes[].
type SchemaChange struct {
	Kind     string `json:"kind"`
	Target   string `json:"target"`
	Optional *bool  `json:"optional,omitempty"`
}

// SchemaHistoryEntry is one past schema.changed announcement.
type SchemaHistoryEntry struct {
	Seq                   int64          `json:"seq"`
	SchemaVersion         string         `json:"schema_version"`
	PreviousSchemaVersion *string        `json:"previous_schema_version"`
	Compat                string         `json:"compat"`
	Changes               []SchemaChange `json:"changes"`
	AnnouncedAt           string         `json:"announced_at"`
}

// SchemaView is the GET /board/v0/schema document and the polling surface.
type SchemaView struct {
	Schema                string               `json:"schema"`
	SchemaVersion         string               `json:"schema_version"`
	PreviousSchemaVersion *string              `json:"previous_schema_version"`
	Changes               []SchemaChange       `json:"changes"`
	Compat                string               `json:"compat"`
	UpdatedAt             int64                `json:"updated_at"`
	History               []SchemaHistoryEntry `json:"history"`
}

// CreateThreadInput is the POST /board/v0/threads body.
type CreateThreadInput struct {
	Title string `json:"title"`
	Body  string `json:"body,omitempty"`
}

// UpdateThreadInput is the PATCH /board/v0/threads/{id} body.
type UpdateThreadInput struct {
	Title  *string `json:"title,omitempty"`
	Pinned *bool   `json:"pinned,omitempty"`
}

// CreatePostInput is the POST /board/v0/threads/{id}/posts body.
type CreatePostInput struct {
	Body string `json:"body"`
}

// SendMailInput is the POST /board/v0/mail body.
type SendMailInput struct {
	To            []string        `json:"to"`
	Subject       string          `json:"subject"`
	Body          string          `json:"body"`
	Urgency       string          `json:"urgency,omitempty"`
	Notify        json.RawMessage `json:"notify,omitempty"`
	Refs          json.RawMessage `json:"refs,omitempty"`
	ThreadID      *string         `json:"thread_id,omitempty"`
	AttachmentIDs []string        `json:"attachment_ids,omitempty"`
}

// UploadAttachmentInput is one streamed attachment upload. Content is read
// with an io.LimitReader capped at MaxAttachmentBytes.
type UploadAttachmentInput struct {
	OwnerID   string
	Filename  string
	MimeType  string
	Size      int64
	MessageID *string
	PostID    *string
	Content   io.Reader
}

// SchemaUpdateInput is the Console schema_version update body. It carries
// facts only: version, compatibility and the closed set of changes.
type SchemaUpdateInput struct {
	SchemaVersion string         `json:"schema_version"`
	Compat        string         `json:"compat"`
	Changes       []SchemaChange `json:"changes"`
}

// Overview is the simple Console aggregation document.
type Overview struct {
	Threads       int64  `json:"threads"`
	Posts         int64  `json:"posts"`
	Mail          int64  `json:"mail"`
	Attachments   int64  `json:"attachments"`
	Events        int64  `json:"events"`
	Schema        string `json:"schema"`
	SchemaVersion string `json:"schema_version"`
}

// Dashboard extends Overview with recent counters.
type Dashboard struct {
	Overview
	PendingApprovals int64 `json:"pending_approvals"`
	ActiveStops      int64 `json:"active_stops"`
	ActiveNodes      int64 `json:"active_nodes"`
	ActivePrincipals int64 `json:"active_principals"`
}

// Badges is the Console badge counters document.
type Badges struct {
	PendingApprovals int64 `json:"pending_approvals"`
	ActiveStops      int64 `json:"active_stops"`
	PendingPairings  int64 `json:"pending_pairings"`
	UndeclaredNodes  int64 `json:"undeclared_nodes"`
}
