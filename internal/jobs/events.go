package jobs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Events implements POST /node/v0/jobs/{id}/events (SNP §8): at most 256
// events per batch, atomic validation, duplicate seq ignored, a gap anywhere
// in the batch is 409 NP_JOB501 with last_seq and nothing is written, and the
// per-job total count / total bytes limits are enforced (413 NP_TRN103).
func (s *Service) Events(ctx context.Context, nodeID, jobID string, raw []byte) (*EventsResult, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	if int64(len(raw)) > JSONMaxBytes {
		return nil, jobErr("NP_TRN103", "events body exceeds json_max_bytes")
	}
	parsed, pe := parseEventBatch(raw)
	if pe != nil {
		return nil, pe
	}
	now := s.nowUnix()
	limits := s.limits(ctx)
	var out *EventsResult
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found || j.NodeID != nodeID {
			return jobErr("NP_TRN106", "job not found")
		}
		var resultLastSeq int64 = -1
		if j.ResultJSON != "" {
			resultLastSeq = resultLastSeqOf(j.ResultJSON)
		}
		switch j.State {
		case StateAcked, StateRunning, StateCancelled, StateSucceeded, StateFailed, StateUnknown:
		default:
			return jobErr("NP_JOB506", "job is not running")
		}
		maxSeq, merr := txEventMaxSeq(ctx, tx, j.ID)
		if merr != nil {
			return merr
		}
		// After a result is accepted, any event with seq > result.last_seq is
		// rejected atomically (duplicates within the accepted range are ignored).
		seenInBatch := map[int64]bool{}
		var fresh []EventInput
		for _, ev := range parsed {
			if ev.Seq <= maxSeq {
				exists, eerr := txEventExists(ctx, tx, j.ID, ev.Seq)
				if eerr != nil {
					return eerr
				}
				if exists || seenInBatch[ev.Seq] {
					continue // duplicate seq is ignored (idempotent)
				}
				// seq <= maxSeq but absent is impossible for a contiguous log;
				// treat as a duplicate ignore to stay idempotent.
				continue
			}
			seenInBatch[ev.Seq] = true
			if resultLastSeq >= 0 && ev.Seq > resultLastSeq {
				return jobErr("NP_JOB501", "event seq is greater than the accepted result last_seq").WithLastSeq(resultLastSeq)
			}
			fresh = append(fresh, ev)
		}
		sort.Slice(fresh, func(a, b int) bool { return fresh[a].Seq < fresh[b].Seq })
		expected := maxSeq + 1
		for _, ev := range fresh {
			if ev.Seq != expected {
				return jobErr("NP_JOB501", "event sequence gap; resend from last_seq + 1").WithLastSeq(maxSeq)
			}
			expected++
		}
		var addBytes int64
		for _, ev := range fresh {
			addBytes += ev.Size
		}
		if j.EventCount+int64(len(fresh)) > int64(limits.MaxEventsPerJob) {
			return jobErr("NP_TRN103", "max_events_per_job exceeded")
		}
		if j.EventsBytes+addBytes > limits.EventsMaxBytesPerJob {
			return jobErr("NP_TRN103", "events_max_bytes_per_job exceeded")
		}
		for _, ev := range fresh {
			if _, ierr := tx.JobEventInsert(ctx, j.ID, ev.Seq, ev.Type, nullStr(ev.Stream), ev.Encoding,
				nullStr(ev.Charset), ev.Data, nullStr(ev.MetaJSON), now); ierr != nil {
				return ierr
			}
		}
		if len(fresh) > 0 {
			if _, uerr := tx.JobAddEvents(ctx, addBytes, len(fresh), j.ID); uerr != nil {
				return uerr
			}
		}
		// Accepted events of the lock-holding job extend its idle lease.
		if err := txExtendLease(ctx, tx, j, now); err != nil {
			return err
		}
		out = &EventsResult{LastSeq: maxSeq + int64(len(fresh)), Cancel: j.State == StateCancelled}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("NP_SYS803", "events persistence failed")
	}
	return out, nil
}

func txEventMaxSeq(ctx context.Context, tx *store.DomainTx, jobID string) (int64, error) {
	var max int64
	if _, err := tx.JobEventMaxSeq(ctx, jobID, &max); err != nil {
		return 0, err
	}
	return max, nil
}

func txEventExists(ctx context.Context, tx *store.DomainTx, jobID string, seq int64) (bool, error) {
	var got int64
	return tx.JobEventExists(ctx, jobID, seq, &got)
}

// parseEventBatch validates a POST /events body (all-or-nothing).
func parseEventBatch(raw []byte) ([]EventInput, *errors.Error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, jobErr("NP_TRN101", "request body must be a JSON object")
	}
	var body struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(trimmed, &body); err != nil {
		return nil, jobErr("NP_TRN101", "events must be an array")
	}
	if len(body.Events) > MaxEventsPerBatch {
		return nil, jobErr("NP_TRN101", "a batch carries at most 256 events")
	}
	out := make([]EventInput, 0, len(body.Events))
	for _, rawEv := range body.Events {
		ev, e := parseOneEvent(rawEv)
		if e != nil {
			return nil, e
		}
		out = append(out, ev)
	}
	return out, nil
}

func parseOneEvent(raw json.RawMessage) (EventInput, *errors.Error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return EventInput{}, jobErr("NP_TRN101", "each event must be an object")
	}
	seq, ok := jsonInt64(obj["seq"])
	if !ok || seq < 1 {
		return EventInput{}, jobErr("NP_TRN101", "event seq must be a positive integer")
	}
	typ, _ := obj["type"].(string)
	ev := EventInput{Seq: seq, Type: typ, Encoding: "utf8"}
	switch typ {
	case "output":
		stream, _ := obj["stream"].(string)
		if stream != "stdout" && stream != "stderr" {
			return EventInput{}, jobErr("NP_TRN101", "output event requires stream stdout or stderr")
		}
		ev.Stream = stream
		enc, _ := obj["encoding"].(string)
		if enc == "" {
			enc = "utf8"
		}
		if enc != "utf8" && enc != "base64" {
			return EventInput{}, jobErr("NP_TRN101", "encoding must be utf8 or base64")
		}
		ev.Encoding = enc
		dataStr, ok := obj["data"].(string)
		if !ok {
			return EventInput{}, jobErr("NP_TRN101", "output event requires string data")
		}
		if enc == "base64" {
			b, derr := base64.StdEncoding.DecodeString(dataStr)
			if derr != nil {
				return EventInput{}, jobErr("NP_TRN101", "output event data is not valid base64")
			}
			ev.Data = b
		} else {
			ev.Data = []byte(dataStr)
		}
		if cs, ok := obj["charset"].(string); ok {
			ev.Charset = cs
		}
	case "progress":
		for _, k := range []string{"current", "total"} {
			if v, present := obj[k]; present && v != nil {
				n, ok := jsonInt64(v)
				if !ok || n < 0 {
					return EventInput{}, jobErr("NP_TRN101", "progress current/total must be non-negative integers")
				}
			}
		}
		if cur, ok1 := jsonInt64(obj["current"]); ok1 {
			if tot, ok2 := jsonInt64(obj["total"]); ok2 && tot > 0 && cur > tot {
				return EventInput{}, jobErr("NP_TRN101", "progress current must not exceed total")
			}
		}
		if msg, present := obj["message"]; present && msg != nil {
			if _, ok := msg.(string); !ok {
				return EventInput{}, jobErr("NP_TRN101", "progress message must be a string")
			}
		}
	case "log":
		_, hasMsg := obj["message"]
		_, hasData := obj["data"]
		if hasMsg == hasData {
			return EventInput{}, jobErr("NP_TRN101", "log event requires exactly one of message or data")
		}
		if hasMsg {
			s, ok := obj["message"].(string)
			if !ok || s == "" {
				return EventInput{}, jobErr("NP_TRN101", "log message must be a non-empty string")
			}
			ev.Data = []byte(s)
		} else {
			enc, _ := obj["encoding"].(string)
			if enc == "" {
				enc = "utf8"
			}
			if enc != "utf8" && enc != "base64" {
				return EventInput{}, jobErr("NP_TRN101", "encoding must be utf8 or base64")
			}
			ev.Encoding = enc
			dataStr, ok := obj["data"].(string)
			if !ok {
				return EventInput{}, jobErr("NP_TRN101", "log data must be a string")
			}
			if enc == "base64" {
				b, derr := base64.StdEncoding.DecodeString(dataStr)
				if derr != nil {
					return EventInput{}, jobErr("NP_TRN101", "log data is not valid base64")
				}
				ev.Data = b
			} else {
				ev.Data = []byte(dataStr)
			}
			if cs, ok := obj["charset"].(string); ok {
				ev.Charset = cs
			}
		}
	case "model_delta":
		if _, has := obj["data"]; has {
			return EventInput{}, jobErr("NP_TRN101", "model_delta must not use data")
		}
		if _, has := obj["message"]; has {
			return EventInput{}, jobErr("NP_TRN101", "model_delta must not use message")
		}
		delta, ok := obj["delta"].(string)
		if !ok {
			return EventInput{}, jobErr("NP_TRN101", "model_delta requires delta")
		}
		ev.Encoding = "utf8"
		ev.Data = []byte(delta)
		if fr, has := obj["finish_reason"]; has && fr != nil {
			if _, ok := fr.(string); !ok {
				return EventInput{}, jobErr("NP_TRN101", "finish_reason must be a string")
			}
		}
	default:
		return EventInput{}, jobErr("NP_TRN101", "event type must be output, progress, model_delta or log")
	}
	// meta_json keeps every non-data field of the event; the canonical event
	// bytes decide the stored size against events_max_bytes_per_job.
	meta := map[string]any{}
	for k, v := range obj {
		switch k {
		case "data":
			// stored in the data column
		default:
			meta[k] = v
		}
	}
	if len(meta) > 0 {
		b, err := json.Marshal(meta)
		if err != nil {
			return EventInput{}, jobErr("NP_TRN101", "event cannot be encoded")
		}
		ev.MetaJSON = string(b)
	}
	canon, err := json.Marshal(obj)
	if err != nil {
		return EventInput{}, jobErr("NP_TRN101", "event cannot be encoded")
	}
	ev.Size = int64(len(canon))
	if ev.Size > JSONMaxBytes {
		return EventInput{}, jobErr("NP_TRN103", "event is too large")
	}
	return ev, nil
}

func jsonInt64(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil {
		return 0, false
	}
	return i, true
}

func resultLastSeqOf(resultJSON string) int64 {
	var doc struct {
		LastSeq *int64 `json:"last_seq"`
	}
	if json.Unmarshal([]byte(resultJSON), &doc) != nil || doc.LastSeq == nil {
		return -1
	}
	return *doc.LastSeq
}

// Result implements POST /node/v0/jobs/{id}/result (SNP §8).
//
// Same payload replay returns 204; a conflicting payload is 409 NP_TRN107;
// result.last_seq greater than the last contiguous event seq is 409 NP_JOB501
// carrying last_seq; failed requires error, cancelled requires JOB505,
// succeeded/unknown must omit error.
func (s *Service) Result(ctx context.Context, nodeID, jobID string, raw []byte) *errors.Error {
	if !validJobID(jobID) {
		return jobErr("NP_TRN106", "job not found")
	}
	if int64(len(raw)) > MaxResultBytes {
		return jobErr("NP_TRN103", "result body exceeds json_max_bytes")
	}
	parsed, pe := parseResult(raw)
	if pe != nil {
		return pe
	}
	now := s.nowUnix()
	applied := false
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found || j.NodeID != nodeID {
			return jobErr("NP_TRN106", "job not found")
		}
		// Replay: the same canonical result is an idempotent 204; a different
		// payload for a job that already has a result is 409 NP_TRN107.
		if j.ResultJSON != "" {
			if j.ResultState == parsed.state && j.ResultJSON == parsed.canonical {
				return nil
			}
			return jobErr("NP_TRN107", "a different result was already accepted for this job")
		}
		if j.State == StateQueued || j.State == StateDelivered {
			return jobErr("NP_JOB506", "job has not been accepted")
		}
		if j.State == StateCancelled && parsed.state != ResultCancelled {
			return jobErr("NP_JOB505", "job was cancelled")
		}
		maxSeq, merr := txEventMaxSeq(ctx, tx, j.ID)
		if merr != nil {
			return merr
		}
		if parsed.lastSeq > maxSeq {
			return jobErr("NP_JOB501", "result.last_seq exceeds the last contiguous event seq").WithLastSeq(maxSeq)
		}
		framesSent, lastFrame := -1, -1
		if parsed.framesSent >= 0 && parsed.framesSent <= 1000000000 {
			framesSent = int(parsed.framesSent)
		}
		if parsed.lastFrameSeq >= 0 && parsed.lastFrameSeq <= 1000000000 {
			lastFrame = int(parsed.lastFrameSeq)
		}
		if _, uerr := tx.JobMarkResult(ctx, parsed.state, parsed.state, parsed.canonical,
			nullStr(parsed.errorCode), now, framesSent, lastFrame, j.ID); uerr != nil {
			return uerr
		}
		applied = true
		if err := txReleaseLock(ctx, tx, j.ID); err != nil {
			return err
		}
		if j.Live {
			reason := "result"
			if parsed.state == ResultCancelled {
				reason = "cancelled"
			}
			if perr := txStopLive(ctx, tx, j.ID, reason, now); perr != nil {
				return perr
			}
		}
		// The result is the Node-reported terminal state: publish job.finished
		// in this same transaction. The replay path above returns before here,
		// and a job already in the same terminal state (for example cancelled
		// -> cancelled) is a no-op that publishes nothing.
		next := j
		next.State, next.ResultState, next.ErrorCode, next.FinishedAt = parsed.state, parsed.state, parsed.errorCode, now
		if perr := s.publishJobFinished(ctx, tx, next, j.State, "node"); perr != nil {
			return perr
		}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return e
		}
		return jobErr("NP_SYS803", "result persistence failed")
	}
	// A newly accepted result is announced to the optional result hook after
	// the transaction committed (PR-D1: Server-side file_edit continuation).
	if applied {
		s.notifyResult(ctx, nodeID, jobID, parsed.state)
	}
	return nil
}

type parsedResult struct {
	state        string
	lastSeq      int64
	errorCode    string
	framesSent   int64
	lastFrameSeq int64
	canonical    string
}

func parseResult(raw []byte) (*parsedResult, *errors.Error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, jobErr("NP_TRN101", "request body must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, jobErr("NP_TRN101", "request body must be a JSON object")
	}
	state, _ := obj["state"].(string)
	switch state {
	case ResultSucceeded, ResultFailed, ResultCancelled, ResultUnknown:
	default:
		return nil, jobErr("NP_TRN101", "state must be succeeded, failed, cancelled or unknown")
	}
	out := &parsedResult{state: state, framesSent: -1, lastFrameSeq: -1}
	if v, present := obj["last_seq"]; present {
		n, ok := jsonInt64(v)
		if !ok || n < 0 {
			return nil, jobErr("NP_TRN101", "last_seq must be a non-negative integer")
		}
		out.lastSeq = n
	}
	if v, present := obj["frames_sent"]; present {
		n, ok := jsonInt64(v)
		if !ok || n < 0 {
			return nil, jobErr("NP_TRN101", "frames_sent must be a non-negative integer")
		}
		out.framesSent = n
	}
	if v, present := obj["last_frame_seq"]; present {
		n, ok := jsonInt64(v)
		if !ok || n < 0 {
			return nil, jobErr("NP_TRN101", "last_frame_seq must be a non-negative integer")
		}
		out.lastFrameSeq = n
	}
	var errCode string
	if ev, present := obj["error"]; present && ev != nil {
		m, ok := ev.(map[string]any)
		if !ok {
			return nil, jobErr("NP_TRN101", "error must be an object")
		}
		code, _ := m["code"].(string)
		errCode = code
	}
	switch state {
	case ResultFailed:
		if strings.TrimSpace(errCode) == "" {
			return nil, jobErr("NP_TRN101", "a failed result requires error")
		}
		out.errorCode = normalizeNPCode(errCode, "")
		if out.errorCode == "" {
			return nil, jobErr("NP_TRN101", "error.code must be a 3-letter + 3-digit code")
		}
	case ResultCancelled:
		out.errorCode = normalizeNPCode(errCode, "")
		if out.errorCode != "NP_JOB505" {
			return nil, jobErr("NP_TRN101", "a cancelled result requires error.code JOB505")
		}
	case ResultSucceeded, ResultUnknown:
		if strings.TrimSpace(errCode) != "" {
			return nil, jobErr("NP_TRN101", "error must be omitted for this state")
		}
	}
	canon, cerr := canonicalJSON(trimmed)
	if cerr != nil {
		return nil, jobErr("NP_TRN101", "result cannot be canonicalized as JSON")
	}
	out.canonical = string(canon)
	return out, nil
}
