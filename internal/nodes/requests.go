package nodes

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// Node-originated human approval / input requests (SNP v0.2.0 §10) and
// non-job node events (POST /node/v0/events).

const (
	maxNodeRequestBodyBytes = 64 * 1024
	defaultRequestTimeout   = 600
	minRequestTimeout       = 60
	maxRequestTimeout       = 86400
	maxEventsPerBatch       = 256
)

var (
	eventIDRe      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	requestKeyRe   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	allowedOptions = map[string]bool{"allow_once": true, "allow_session": true, "reject_once": true, "reject_always": true}
	allowedEvTypes = map[string]bool{"state_changed": true, "activity": true, "log": true}
)

// NodeRequest is the validated request a Node submits.
type NodeRequest struct {
	RequestKey string
	Type       string
	Title      string
	TimeoutSec int
	Payload    string // canonical JSON stored for the Console
	Options    []NodeRequestOption
	HasSchema  bool
}

// NodeRequestOption is one approval option.
type NodeRequestOption struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
}

// NodeRequestStatus is the GET /node/v0/requests/{id} response.
type NodeRequestStatus struct {
	RequestID string `json:"request_id,omitempty"`
	State     string `json:"state"`
	OptionID  string `json:"option_id,omitempty"`
	Value     any    `json:"value,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// NodeRequestView is the Console representation.
type NodeRequestView struct {
	ID         string `json:"id"`
	NodeID     string `json:"node_id"`
	RequestKey string `json:"request_key,omitempty"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	Payload    any    `json:"payload,omitempty"`
	Response   any    `json:"response,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	AnsweredAt int64  `json:"answered_at,omitempty"`
	AnsweredBy string `json:"answered_by,omitempty"`
}

// ParseNodeRequest validates a POST /node/v0/requests body.
func ParseNodeRequest(raw []byte) (*NodeRequest, *errors.Error) {
	if len(raw) > maxNodeRequestBodyBytes {
		return nil, errors.New("NP_TRN103").WithDetail("request body is too large")
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") || !json.Valid([]byte(trimmed)) {
		return nil, errors.New("NP_TRN101").WithDetail("request body must be a JSON object")
	}
	var body map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		return nil, errors.New("NP_TRN101").WithDetail("request body must be a JSON object")
	}
	out := &NodeRequest{TimeoutSec: defaultRequestTimeout}
	if rk, ok := body["request_key"]; ok && rk != nil {
		s, ok := rk.(string)
		if !ok || !requestKeyRe.MatchString(s) {
			return nil, errors.New("NP_TRN101").WithDetail("request_key must be 1..128 characters of [A-Za-z0-9._:-]")
		}
		out.RequestKey = s
	}
	t, ok := body["type"].(string)
	if !ok || (t != "approval" && t != "input") {
		return nil, errors.New("NP_TRN101").WithDetail("type must be approval or input")
	}
	out.Type = t
	if title, ok := body["title"]; ok && title != nil {
		s, ok := title.(string)
		if !ok || len(s) > 200 {
			return nil, errors.New("NP_TRN101").WithDetail("title must be a string of at most 200 characters")
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				return nil, errors.New("NP_TRN101").WithDetail("title contains a control character")
			}
		}
		out.Title = s
	}
	if ts, ok := body["timeout_sec"]; ok && ts != nil {
		n, ok := manifestInt(ts)
		if !ok || n < minRequestTimeout || n > maxRequestTimeout {
			return nil, errors.New("NP_TRN101").WithDetail("timeout_sec must be an integer 60..86400")
		}
		out.TimeoutSec = int(n)
	}
	_, hasOptions := body["options"]
	_, hasSchema := body["input_schema"]
	switch t {
	case "approval":
		if hasSchema {
			return nil, errors.New("NP_TRN101").WithDetail("an approval request must not include input_schema")
		}
		if !hasOptions {
			return nil, errors.New("NP_TRN101").WithDetail("an approval request requires options (min 1)")
		}
		optsRaw, ok := body["options"].([]any)
		if !ok || len(optsRaw) == 0 || len(optsRaw) > 16 {
			return nil, errors.New("NP_TRN101").WithDetail("options must be an array of 1..16 entries")
		}
		seen := map[string]bool{}
		hasAllow, hasReject := false, false
		for _, o := range optsRaw {
			om, ok := o.(map[string]any)
			if !ok {
				return nil, errors.New("NP_TRN101").WithDetail("each option must be an object")
			}
			id, _ := om["id"].(string)
			kind, _ := om["kind"].(string)
			label, _ := om["label"].(string)
			if id == "" || len(id) > 64 || strings.ContainsAny(id, " \t\r\n") {
				return nil, errors.New("NP_TRN101").WithDetail("option id must be 1..64 non-space characters")
			}
			if seen[id] {
				return nil, errors.New("NP_TRN101").WithDetail("option ids must be unique")
			}
			seen[id] = true
			if !allowedOptions[kind] {
				return nil, errors.New("NP_TRN101").WithDetail("option kind must be allow_once, allow_session, reject_once or reject_always")
			}
			if len(label) > 200 {
				return nil, errors.New("NP_TRN101").WithDetail("option label is too long")
			}
			if strings.HasPrefix(kind, "allow_") {
				hasAllow = true
			} else {
				hasReject = true
			}
			out.Options = append(out.Options, NodeRequestOption{ID: id, Kind: kind, Label: label})
		}
		if !hasAllow || !hasReject {
			return nil, errors.New("NP_TRN101").WithDetail("options must include at least one allow option and at least one reject option")
		}
	case "input":
		if hasOptions {
			return nil, errors.New("NP_TRN101").WithDetail("an input request must not include options")
		}
		if !hasSchema {
			return nil, errors.New("NP_TRN101").WithDetail("an input request requires input_schema")
		}
		b, _ := json.Marshal(body["input_schema"])
		if len(b) > 64*1024 {
			return nil, errors.New("NP_TRN101").WithDetail("input_schema is too large")
		}
		if _, cerr := snp.CompileSchema(b); cerr != nil {
			return nil, errors.New("NP_TRN101").WithDetail("input_schema is not a valid JSON Schema")
		}
		out.HasSchema = true
	}
	// Store a compacted copy of what the Node sent (already validated).
	var compact map[string]any
	if err := json.Unmarshal([]byte(trimmed), &compact); err != nil {
		return nil, errors.New("NP_TRN101").WithDetail("request body is invalid")
	}
	canon, merr := json.Marshal(compact)
	if merr != nil {
		return nil, errors.New("NP_TRN101").WithDetail("request body is invalid")
	}
	out.Payload = string(canon)
	return out, nil
}

// CreateNodeRequest implements POST /node/v0/requests. request_key is
// idempotent per node: the same payload returns the existing request id, a
// different payload is 409 NP_TRN107.
func (s *Service) CreateNodeRequest(ctx context.Context, nodeID string, req *NodeRequest) (*NodeRequestStatus, *errors.Error) {
	now := s.now().Unix()
	if req.RequestKey != "" {
		if existing, err := s.st.NodeRequestGetByKey(ctx, nodeID, req.RequestKey); err == nil {
			if existing.PayloadJSON != req.Payload {
				return nil, npErr("NP_TRN107", "request_key was already used with a different payload")
			}
			return &NodeRequestStatus{RequestID: existing.ID, State: "pending", ExpiresAt: existing.ExpiresAt}, nil
		} else if !store.IsKind(err, store.KindNotFound) {
			return nil, npErr("NP_SYS803", "node request lookup failed")
		}
	}
	id, gerr := s.gen.New(platform.PrefixNodeRequest)
	if gerr != nil {
		return nil, npErr("NP_SYS803", "node request id generation failed")
	}
	expires := now + int64(req.TimeoutSec)
	row := store.NodeRequest{ID: id, NodeID: nodeID, RequestKey: req.RequestKey, Kind: req.Type, PayloadJSON: req.Payload, CreatedAt: now, ExpiresAt: expires}
	if err := s.st.NodeRequestCreate(ctx, row); err != nil {
		if store.IsKind(err, store.KindConstraint) && req.RequestKey != "" {
			existing, gerr := s.st.NodeRequestGetByKey(ctx, nodeID, req.RequestKey)
			if gerr == nil {
				if existing.PayloadJSON != req.Payload {
					return nil, npErr("NP_TRN107", "request_key was already used with a different payload")
				}
				return &NodeRequestStatus{RequestID: existing.ID, State: "pending", ExpiresAt: existing.ExpiresAt}, nil
			}
		}
		return nil, npErr("NP_SYS803", "node request persistence failed")
	}
	return &NodeRequestStatus{RequestID: id, State: "pending", ExpiresAt: expires}, nil
}

func nodeRequestState(r store.NodeRequest, now int64) NodeRequestStatus {
	switch r.Status {
	case store.NodeRequestPending:
		if r.ExpiresAt != 0 && r.ExpiresAt <= now {
			return NodeRequestStatus{RequestID: r.ID, State: "expired"}
		}
		return NodeRequestStatus{RequestID: r.ID, State: "pending"}
	case store.NodeRequestExpired:
		return NodeRequestStatus{RequestID: r.ID, State: "expired"}
	case store.NodeRequestWithdrawn:
		return NodeRequestStatus{RequestID: r.ID, State: "cancelled"}
	case store.NodeRequestApproved:
		st := NodeRequestStatus{RequestID: r.ID, State: "resolved"}
		applyResponse(&st, r)
		return st
	case store.NodeRequestDenied:
		// A denied approval is a "resolved" answer naming a reject option; a
		// denied input request has no value to hand back and is "cancelled".
		if r.Kind == "input" {
			return NodeRequestStatus{RequestID: r.ID, State: "cancelled"}
		}
		st := NodeRequestStatus{RequestID: r.ID, State: "resolved"}
		applyResponse(&st, r)
		if st.OptionID == "" {
			// Fall back to the first reject option of the request so the Node
			// receives a well-formed denial naming one of its own options.
			var payload struct {
				Options []NodeRequestOption `json:"options"`
			}
			if json.Unmarshal([]byte(r.PayloadJSON), &payload) == nil {
				for _, o := range payload.Options {
					if strings.HasPrefix(o.Kind, "reject_") {
						st.OptionID = o.ID
						break
					}
				}
			}
		}
		return st
	}
	return NodeRequestStatus{RequestID: r.ID, State: "pending"}
}

func applyResponse(st *NodeRequestStatus, r store.NodeRequest) {
	if strings.TrimSpace(r.ResponseJSON) == "" {
		return
	}
	var resp struct {
		OptionID string `json:"option_id,omitempty"`
		Value    any    `json:"value,omitempty"`
	}
	if json.Unmarshal([]byte(r.ResponseJSON), &resp) == nil {
		st.OptionID, st.Value = resp.OptionID, resp.Value
	}
}

// PollNodeRequest returns the current state of a request owned by nodeID; a
// request of another node is 404 NP_TRN106 (existence is not disclosed).
func (s *Service) PollNodeRequest(ctx context.Context, nodeID, requestID string) (NodeRequestStatus, *errors.Error) {
	r, err := s.st.NodeRequestGet(ctx, requestID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return NodeRequestStatus{}, npErr("NP_TRN106", "request not found")
		}
		return NodeRequestStatus{}, npErr("NP_SYS803", "request lookup failed")
	}
	if r.NodeID != nodeID {
		return NodeRequestStatus{}, npErr("NP_TRN106", "request not found")
	}
	return nodeRequestState(r, s.now().Unix()), nil
}

// WithdrawNodeRequest implements DELETE /node/v0/requests/{id}: a pending
// request becomes cancelled; a terminal request is left unchanged (idempotent).
func (s *Service) WithdrawNodeRequest(ctx context.Context, nodeID, requestID string) *errors.Error {
	r, err := s.st.NodeRequestGet(ctx, requestID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return npErr("NP_TRN106", "request not found")
		}
		return npErr("NP_SYS803", "request lookup failed")
	}
	if r.NodeID != nodeID {
		return npErr("NP_TRN106", "request not found")
	}
	if _, _, werr := s.st.NodeRequestWithdraw(ctx, requestID, s.now().Unix()); werr != nil {
		return npErr("NP_SYS803", "request withdraw failed")
	}
	return nil
}

// NodeRequestViewOf converts a stored request to its Console view.
func NodeRequestViewOf(r store.NodeRequest) NodeRequestView {
	v := NodeRequestView{ID: r.ID, NodeID: r.NodeID, RequestKey: r.RequestKey, Type: r.Kind, Status: r.Status, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, AnsweredAt: r.AnsweredAt, AnsweredBy: r.AnsweredBy}
	var p any
	if json.Unmarshal([]byte(r.PayloadJSON), &p) == nil {
		v.Payload = p
	}
	if strings.TrimSpace(r.ResponseJSON) != "" {
		var resp any
		if json.Unmarshal([]byte(r.ResponseJSON), &resp) == nil {
			v.Response = resp
		}
	}
	return v
}

// NodeRequestsExpireDue marks expired pending requests (called before
// listings and polls).
func (s *Service) NodeRequestsExpireDue(ctx context.Context) {
	_, _ = s.st.NodeRequestsExpireDue(ctx, s.now().Unix())
}

// DecideNodeRequest is the Console decision on a Node request. For an
// approval the response JSON carries option_id; for input it carries value.
func (s *Service) DecideNodeRequest(ctx context.Context, id string, approve bool, responseJSON, answeredBy string) (NodeRequestView, bool, *errors.Error) {
	if len(responseJSON) > 64*1024 {
		return NodeRequestView{}, false, errors.New("SV_REQ102").WithDetail("response is too large")
	}
	r, decided, err := s.st.NodeRequestDecide(ctx, id, approve, responseJSON, answeredBy, s.now().Unix())
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return NodeRequestView{}, false, errors.New("CO_RES301").WithDetail("node request does not exist")
		}
		return NodeRequestView{}, false, npErr("NP_SYS803", "node request decision failed")
	}
	return NodeRequestViewOf(r), decided, nil
}

// ListNodeRequests lists requests newest first ("" status lists all).
func (s *Service) ListNodeRequests(ctx context.Context, status string, limit int) ([]NodeRequestView, *errors.Error) {
	rows, err := s.st.NodeRequestList(ctx, status, limit)
	if err != nil {
		return nil, npErr("NP_SYS803", "node request listing failed")
	}
	out := make([]NodeRequestView, 0, len(rows))
	for _, r := range rows {
		out = append(out, NodeRequestViewOf(r))
	}
	return out, nil
}

// NodeEventInput is one event of POST /node/v0/events.
type NodeEventInput struct {
	EventID string
	Type    string
	Raw     string
}

// ParseNodeEvents validates a POST /node/v0/events batch (all-or-nothing).
func ParseNodeEvents(raw []byte) ([]NodeEventInput, *errors.Error) {
	if len(raw) > 512*1024 {
		return nil, errors.New("NP_TRN103").WithDetail("events body is too large")
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") || !json.Valid([]byte(trimmed)) {
		return nil, errors.New("NP_TRN101").WithDetail("body must be a JSON object")
	}
	var body struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal([]byte(trimmed), &body); err != nil {
		return nil, errors.New("NP_TRN101").WithDetail("events must be an array")
	}
	if len(body.Events) > maxEventsPerBatch {
		return nil, errors.New("NP_TRN101").WithDetail("a batch carries at most 256 events")
	}
	out := make([]NodeEventInput, 0, len(body.Events))
	for _, e := range body.Events {
		var ev map[string]any
		dec := json.NewDecoder(strings.NewReader(string(e)))
		dec.UseNumber()
		if err := dec.Decode(&ev); err != nil {
			return nil, errors.New("NP_TRN101").WithDetail("each event must be an object")
		}
		id, _ := ev["event_id"].(string)
		if !eventIDRe.MatchString(id) {
			return nil, errors.New("NP_TRN101").WithDetail("event_id must be 1..128 characters of [A-Za-z0-9._:-]")
		}
		typ, _ := ev["type"].(string)
		if !allowedEvTypes[typ] {
			return nil, errors.New("NP_TRN101").WithDetail("event type must be state_changed, activity or log")
		}
		canon, _ := json.Marshal(ev)
		out = append(out, NodeEventInput{EventID: id, Type: typ, Raw: string(canon)})
	}
	return out, nil
}

// RecordNodeEvents stores a validated batch (deduplicated by event_id per
// node).
func (s *Service) RecordNodeEvents(ctx context.Context, nodeID string, events []NodeEventInput) *errors.Error {
	rows := make([]store.NodeEvent, 0, len(events))
	for _, e := range events {
		rows = append(rows, store.NodeEvent{NodeID: nodeID, EventID: e.EventID, Type: e.Type, PayloadJSON: e.Raw})
	}
	if _, err := s.st.NodeEventsInsert(ctx, nodeID, rows, s.now().Unix()); err != nil {
		return npErr("NP_SYS803", "event persistence failed")
	}
	return nil
}

// nowUnix returns the current time as Unix seconds.
func (s *Service) nowUnix() int64 { return s.now().Unix() }

var _ = time.Second
