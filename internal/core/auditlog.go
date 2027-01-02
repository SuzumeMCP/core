package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Console audit, system log and AI activity views (spec §2.4 監査・ログ):
//
//	GET  /console/v0/audit                 search the append-only audit_logs table
//	GET  /console/v0/audit/action-types    registered audit action types
//	GET  /console/v0/logs                  merged job/node system logs
//	GET  /console/v0/activity              AI activity list (audit_logs actor_type=ai)
//	GET  /console/v0/activity/{id}         AI activity detail + review history
//	POST /console/v0/activity/{id}/review  append a review (audit action activity.reviewed)
//
// No new table or migration is introduced. AI activity is the sequence of
// audit_logs rows recorded with actor_type = "ai" (for example every
// mcp.tool.called execution); a review is itself an append-only audit_logs row
// (action "activity.reviewed", target_type "activity", target_id = activity id)
// so the audit_logs append-only triggers stay the single source of truth.

const (
	// defaultAuditConsoleLimit is the default page size for /audit, /activity and /logs.
	defaultAuditConsoleLimit = 100
	// maxAuditConsoleLimit is the largest page /audit and /activity accept;
	// /logs clamps larger limits to this value instead of rejecting them.
	maxAuditConsoleLimit = 500
	// maxAuditFilterLen bounds free-text filter values.
	maxAuditFilterLen = 256
	// maxActivityNoteRunes bounds the optional review note.
	maxActivityNoteRunes = 500
	// maxActivityReviews caps the review history returned with one activity.
	maxActivityReviews = 500

	activityTargetType = "activity"
)

// ---------------------------------------------------------------- audit search

// AuditSearchParams carries the GET /console/v0/audit query parameters.
type AuditSearchParams struct {
	ActorType  string
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	Outcome    string
	RequestID  string
	Since      int64
	Until      int64
	BeforeID   int64
	Limit      int
}

// AuditEntryView is one audit_logs row in a Console response. Detail is the
// stored detail_json decoded as JSON and passed through the audit redactor
// again as defence in depth.
type AuditEntryView struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	ActorType  string `json:"actor_type"`
	ActorID    string `json:"actor_id,omitempty"`
	Action     string `json:"action"`
	TargetType string `json:"target_type,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	Outcome    string `json:"outcome"`
	RequestID  string `json:"request_id,omitempty"`
	IPHash     string `json:"ip_hash,omitempty"`
	Detail     any    `json:"detail,omitempty"`
}

// AuditSearchView is the GET /console/v0/audit response.
type AuditSearchView struct {
	Entries      []AuditEntryView `json:"entries"`
	Count        int              `json:"count"`
	HasMore      bool             `json:"has_more"`
	NextBeforeID int64            `json:"next_before_id,omitempty"`
}

func validAuditActorType(s string) bool {
	switch s {
	case audit.ActorOwner, audit.ActorAI, audit.ActorNode, audit.ActorClient, audit.ActorSystem, audit.ActorCLI:
		return true
	}
	return false
}

func validAuditOutcome(s string) bool {
	switch s {
	case audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied:
		return true
	}
	return false
}

func decodeAuditDetail(detailJSON string) any {
	if strings.TrimSpace(detailJSON) == "" {
		return nil
	}
	var d any
	if err := json.Unmarshal([]byte(detailJSON), &d); err != nil {
		// Invalid stored JSON is omitted instead of being reflected raw.
		return nil
	}
	return audit.RedactValue("", d)
}

func auditEntryView(rec store.AuditLogRecord) AuditEntryView {
	return AuditEntryView{
		ID: rec.ID, TS: rec.TS, ActorType: rec.ActorType, ActorID: rec.ActorID,
		Action: rec.Action, TargetType: rec.TargetType, TargetID: rec.TargetID,
		Outcome: rec.Outcome, RequestID: rec.RequestID, IPHash: rec.IPHash,
		Detail: decodeAuditDetail(rec.DetailJSON),
	}
}

func validAuditSearchParams(p AuditSearchParams) *errors.Error {
	if p.ActorType != "" && !validAuditActorType(p.ActorType) {
		return invalidParam("actor_type must be owner, ai, node, client, system or cli")
	}
	if p.Outcome != "" && !validAuditOutcome(p.Outcome) {
		return invalidParam("outcome must be success, failure or denied")
	}
	if p.Since < 0 || p.Until < 0 {
		return invalidParam("since and until must be non-negative unix seconds")
	}
	if p.Until > 0 && p.Since > p.Until {
		return invalidParam("since must not exceed until")
	}
	if p.BeforeID < 0 {
		return invalidParam("before_id must be a positive integer")
	}
	for _, v := range []string{p.ActorID, p.Action, p.TargetType, p.TargetID, p.RequestID} {
		if len(v) > maxAuditFilterLen {
			return invalidParam("filter value is too long")
		}
	}
	if p.Limit < 0 || p.Limit > maxAuditConsoleLimit {
		return invalidParam("limit must be an integer 1..500")
	}
	return nil
}

// SearchAudit returns one page of audit_logs rows matching p (newest first).
func (a *App) SearchAudit(ctx context.Context, p AuditSearchParams) (*AuditSearchView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	if e := validAuditSearchParams(p); e != nil {
		return nil, e
	}
	limit := p.Limit
	if limit == 0 {
		limit = defaultAuditConsoleLimit
	}
	rows, hasMore, err := a.st.SearchAuditLogs(ctx, store.AuditSearchQuery{
		ActorType: p.ActorType, ActorID: p.ActorID, Action: p.Action,
		TargetType: p.TargetType, TargetID: p.TargetID, Outcome: p.Outcome,
		RequestID: p.RequestID, Since: p.Since, Until: p.Until, BeforeID: p.BeforeID,
		Limit: limit,
	})
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("audit search failed")
	}
	out := &AuditSearchView{
		Entries: make([]AuditEntryView, 0, len(rows)),
		Count:   len(rows),
		HasMore: hasMore,
	}
	for _, rec := range rows {
		out.Entries = append(out.Entries, auditEntryView(rec))
	}
	if hasMore && len(rows) > 0 {
		out.NextBeforeID = rows[len(rows)-1].ID
	}
	return out, nil
}

// ---------------------------------------------------------------- AI activity

// ActivityListParams carries the GET /console/v0/activity query parameters.
type ActivityListParams struct {
	ActorID  string
	Action   string
	Outcome  string
	Since    int64
	Until    int64
	BeforeID int64
	Limit    int
}

// ActivityReviewView is one appended review of an AI activity.
type ActivityReviewView struct {
	ID        int64  `json:"id"`
	TS        int64  `json:"ts"`
	ActorType string `json:"actor_type"`
	ActorID   string `json:"actor_id,omitempty"`
	Decision  string `json:"decision"`
	Note      string `json:"note,omitempty"`
}

// ActivityView is one AI activity row plus its latest review (when reviewed).
type ActivityView struct {
	AuditEntryView
	Review *ActivityReviewView `json:"review,omitempty"`
}

// ActivityDetailView is the GET /console/v0/activity/{id} and review response.
type ActivityDetailView struct {
	ActivityView
	Reviews []ActivityReviewView `json:"reviews"`
}

// ActivityListView is the GET /console/v0/activity response.
type ActivityListView struct {
	Activities   []ActivityView `json:"activities"`
	Count        int            `json:"count"`
	HasMore      bool           `json:"has_more"`
	NextBeforeID int64          `json:"next_before_id,omitempty"`
}

// ActivityReviewInput is the POST /console/v0/activity/{id}/review body.
type ActivityReviewInput struct {
	Decision string `json:"decision"`
	Note     string `json:"note,omitempty"`
}

var activityReviewDecisions = map[string]bool{"approved": true, "flagged": true}

func activityReviewFromAudit(rec store.AuditLogRecord) ActivityReviewView {
	v := ActivityReviewView{
		ID: rec.ID, TS: rec.TS, ActorType: rec.ActorType, ActorID: rec.ActorID,
	}
	if d, ok := decodeAuditDetail(rec.DetailJSON).(map[string]any); ok {
		if s, ok := d["decision"].(string); ok && activityReviewDecisions[s] {
			v.Decision = s
		}
		if s, ok := d["note"].(string); ok {
			v.Note = s
		}
	}
	return v
}

func parseActivityID(raw string) (int64, bool) {
	if raw == "" || len(raw) > 19 {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func activityNotFound() *errors.Error {
	return errors.New("CO_RES301").WithDetail("activity does not exist")
}

// getAIActivity loads one activity row (an audit_logs row with actor_type=ai).
func (a *App) getAIActivity(ctx context.Context, id int64) (store.AuditLogRecord, *errors.Error) {
	rec, found, err := a.st.GetAuditLog(ctx, id)
	if err != nil {
		return store.AuditLogRecord{}, errors.New("SV_SYS902").WithDetail("activity lookup failed")
	}
	if !found || rec.ActorType != audit.ActorAI {
		return store.AuditLogRecord{}, activityNotFound()
	}
	return rec, nil
}

// ListActivity returns one page of AI activity rows (audit_logs actor_type=ai,
// newest first), each annotated with its latest review when one exists.
func (a *App) ListActivity(ctx context.Context, p ActivityListParams) (*ActivityListView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	if p.Outcome != "" && !validAuditOutcome(p.Outcome) {
		return nil, invalidParam("outcome must be success, failure or denied")
	}
	if p.Since < 0 || p.Until < 0 {
		return nil, invalidParam("since and until must be non-negative unix seconds")
	}
	if p.Until > 0 && p.Since > p.Until {
		return nil, invalidParam("since must not exceed until")
	}
	if p.BeforeID < 0 {
		return nil, invalidParam("before_id must be a positive integer")
	}
	if len(p.ActorID) > maxAuditFilterLen || len(p.Action) > maxAuditFilterLen {
		return nil, invalidParam("filter value is too long")
	}
	if p.Limit < 0 || p.Limit > maxAuditConsoleLimit {
		return nil, invalidParam("limit must be an integer 1..500")
	}
	limit := p.Limit
	if limit == 0 {
		limit = defaultAuditConsoleLimit
	}
	rows, hasMore, err := a.st.SearchAuditLogs(ctx, store.AuditSearchQuery{
		ActorType: audit.ActorAI, ActorID: p.ActorID, Action: p.Action,
		Outcome: p.Outcome, Since: p.Since, Until: p.Until, BeforeID: p.BeforeID,
		Limit: limit,
	})
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("activity listing failed")
	}
	ids := make([]int64, 0, len(rows))
	for _, rec := range rows {
		ids = append(ids, rec.ID)
	}
	reviews, rerr := a.st.AuditReviewsByTargets(ctx, audit.ActionActivityReviewed, activityTargetType, ids)
	if rerr != nil {
		return nil, errors.New("SV_SYS902").WithDetail("activity review lookup failed")
	}
	// Reviews come oldest first; the latest one per target wins.
	latest := make(map[int64]store.AuditLogRecord, len(reviews))
	for _, rv := range reviews {
		if tid, ok := parseActivityID(rv.TargetID); ok {
			latest[tid] = rv
		}
	}
	out := &ActivityListView{
		Activities: make([]ActivityView, 0, len(rows)),
		Count:      len(rows),
		HasMore:    hasMore,
	}
	for _, rec := range rows {
		av := ActivityView{AuditEntryView: auditEntryView(rec)}
		if rv, ok := latest[rec.ID]; ok {
			r := activityReviewFromAudit(rv)
			av.Review = &r
		}
		out.Activities = append(out.Activities, av)
	}
	if hasMore && len(rows) > 0 {
		out.NextBeforeID = rows[len(rows)-1].ID
	}
	return out, nil
}

// GetActivity returns one AI activity with its review history (newest first).
func (a *App) GetActivity(ctx context.Context, rawID string) (*ActivityDetailView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	id, ok := parseActivityID(rawID)
	if !ok {
		return nil, activityNotFound()
	}
	rec, e := a.getAIActivity(ctx, id)
	if e != nil {
		return nil, e
	}
	revRows, _, err := a.st.SearchAuditLogs(ctx, store.AuditSearchQuery{
		Action: audit.ActionActivityReviewed, TargetType: activityTargetType,
		TargetID: strconv.FormatInt(id, 10), Limit: maxActivityReviews,
	})
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("activity review lookup failed")
	}
	detail := &ActivityDetailView{
		ActivityView: ActivityView{AuditEntryView: auditEntryView(rec)},
		Reviews:      make([]ActivityReviewView, 0, len(revRows)),
	}
	for _, rv := range revRows {
		detail.Reviews = append(detail.Reviews, activityReviewFromAudit(rv))
	}
	if len(detail.Reviews) > 0 {
		r := detail.Reviews[0]
		detail.Review = &r
	}
	return detail, nil
}

func validActivityReviewNote(note string) bool {
	if !utf8.ValidString(note) || utf8.RuneCountInString(note) > maxActivityNoteRunes {
		return false
	}
	for _, r := range note {
		// Control characters (including CR/LF) are rejected so a review note
		// can never carry a log line break or terminal escape sequence.
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ReviewActivity appends one review of an AI activity to audit_logs (action
// activity.reviewed) and returns the updated detail view. Re-reviews are
// allowed: every review is appended and the newest one is the current review.
func (a *App) ReviewActivity(ctx context.Context, actor Actor, rawID string, in ActivityReviewInput) (*ActivityDetailView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	id, ok := parseActivityID(rawID)
	if !ok {
		return nil, activityNotFound()
	}
	decision := strings.TrimSpace(in.Decision)
	if !activityReviewDecisions[decision] {
		return nil, invalidParam("decision must be approved or flagged")
	}
	note := strings.TrimSpace(in.Note)
	if note != "" && !validActivityReviewNote(note) {
		return nil, invalidParam("note must be at most 500 characters without control characters")
	}
	rec, e := a.getAIActivity(ctx, id)
	if e != nil {
		return nil, e
	}
	if a.auditor == nil || a.consoleauth == nil || a.consoleauth.AuditAppender() == nil {
		return nil, errors.New("SV_SYS902").WithDetail("audit recorder is not wired")
	}
	targetID := strconv.FormatInt(id, 10)
	detail := map[string]any{"decision": decision, "activity_action": rec.Action}
	if note != "" {
		detail["note"] = note
	}
	if actor.AuthMethod != "" {
		detail = consoleauth.WithAuditIdentity(detail, actor.AuthMethod, actor.KeyID)
	}
	if _, err := a.auditor.Record(ctx, a.consoleauth.AuditAppender(), audit.Entry{
		ActorType: audit.ActorOwner, ActorID: actor.ID, Action: audit.ActionActivityReviewed,
		TargetType: activityTargetType, TargetID: targetID, Outcome: audit.OutcomeSuccess,
		RequestID: actor.RequestID, IPHash: actor.IPHash, Detail: detail,
	}); err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("activity review audit failed")
	}
	return a.GetActivity(ctx, targetID)
}

// ================================================================ system logs

// SystemLogQuery carries the GET /console/v0/logs query parameters.
type SystemLogQuery struct {
	Source string
	NodeID string
	JobID  string
	Since  int64
	Until  int64
	Limit  int
}

// SystemLogView is one system log entry in the Console response.
type SystemLogView struct {
	ID               string `json:"id"`
	Source           string `json:"source"`
	NodeID           string `json:"node_id,omitempty"`
	JobID            string `json:"job_id,omitempty"`
	Seq              int64  `json:"seq,omitempty"`
	Stream           string `json:"stream,omitempty"`
	Message          string `json:"message"`
	MessageTruncated bool   `json:"message_truncated,omitempty"`
	Meta             any    `json:"meta,omitempty"`
	CreatedAt        int64  `json:"created_at"`
}

// SystemLogListView is the GET /console/v0/logs response. Limit is the
// effective page size after clamping to at most 500.
type SystemLogListView struct {
	Logs  []SystemLogView `json:"logs"`
	Count int             `json:"count"`
	Limit int             `json:"limit"`
}

const maxSystemLogMessageBytes = 16 * 1024

func truncateLogMessage(s string) (string, bool) {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxSystemLogMessageBytes {
		return s, false
	}
	cut := s[:maxSystemLogMessageBytes]
	// Drop a possibly split trailing UTF-8 sequence before re-sanitising.
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut, true
}

func redactedMetaFromJSON(raw string) (map[string]any, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	var doc any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, false
	}
	red, ok := audit.RedactValue("", doc).(map[string]any)
	if !ok {
		return nil, false
	}
	return red, true
}

func systemLogViewOf(r store.SystemLogRow) SystemLogView {
	v := SystemLogView{
		Source: r.Source, NodeID: r.NodeID, JobID: r.JobID, Seq: r.Seq,
		Stream: r.Stream, CreatedAt: r.CreatedAt,
	}
	switch r.Source {
	case "job":
		v.ID = "job:" + r.JobID + ":" + strconv.FormatInt(r.Seq, 10)
		data := r.Data
		if strings.EqualFold(r.Encoding, "base64") {
			if dec, err := base64.StdEncoding.DecodeString(string(data)); err == nil {
				data = dec
			}
		}
		v.Message, v.MessageTruncated = truncateLogMessage(string(data))
		if meta, ok := redactedMetaFromJSON(r.MetaJSON); ok {
			delete(meta, "message")
			delete(meta, "data")
			if len(meta) > 0 {
				v.Meta = meta
			}
		}
	case "node":
		v.ID = "node:" + r.NodeID + ":" + r.EventID
		// node_events.payload_json is the complete event object. Read the
		// message/data string (when present) and return the remaining fields
		// as redacted structured metadata.
		if doc, ok := redactedMetaFromJSON(string(r.Data)); ok {
			if s, ok := doc["message"].(string); ok {
				v.Message = s
			} else if s, ok := doc["data"].(string); ok {
				v.Message = s
			}
			delete(doc, "message")
			delete(doc, "data")
			delete(doc, "event_id")
			delete(doc, "type")
			if len(doc) > 0 {
				v.Meta = doc
			}
		}
		v.Message, v.MessageTruncated = truncateLogMessage(v.Message)
	default:
		// Unknown source: never reflect stored bytes; the store only emits
		// "job" and "node" rows.
		v.ID = "log:unknown"
	}
	return v
}

// ListSystemLogs returns one clamped page of the merged job/node system logs
// (newest first). Structured metadata goes through the audit redactor and
// sensitive keys are never returned.
func (a *App) ListSystemLogs(ctx context.Context, p SystemLogQuery) (*SystemLogListView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	source := strings.TrimSpace(p.Source)
	if source != "" && source != "job" && source != "node" {
		return nil, invalidParam("source must be job or node")
	}
	if len(p.NodeID) > maxAuditFilterLen || len(p.JobID) > maxAuditFilterLen {
		return nil, invalidParam("node_id or job_id is too long")
	}
	if p.Since < 0 || p.Until < 0 {
		return nil, invalidParam("since and until must be non-negative unix seconds")
	}
	if p.Until > 0 && p.Since > p.Until {
		return nil, invalidParam("since must not exceed until")
	}
	if p.Limit < 0 {
		return nil, invalidParam("limit must be a positive integer")
	}
	limit := p.Limit
	if limit == 0 {
		limit = defaultAuditConsoleLimit
	}
	if limit > maxAuditConsoleLimit {
		limit = maxAuditConsoleLimit
	}
	rows, err := a.st.ListSystemLogs(ctx, store.SystemLogQuery{
		Source: source, NodeID: p.NodeID, JobID: p.JobID,
		Since: p.Since, Until: p.Until, Limit: limit,
	})
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("system log listing failed")
	}
	out := &SystemLogListView{
		Logs:  make([]SystemLogView, 0, len(rows)),
		Count: len(rows),
		Limit: limit,
	}
	for _, r := range rows {
		out.Logs = append(out.Logs, systemLogViewOf(r))
	}
	return out, nil
}
