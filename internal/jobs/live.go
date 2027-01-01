package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// LiveFrame implements POST /node/v0/jobs/{id}/live (SNP §9, §12).
//
// One viewing session is one continuous job: live:true holds the exclusive
// lock std.desktop.capture for the whole stream (the lock key is per
// exclusive group, so std.desktop.session operations are not blocked).
// Frames are paced by a token bucket of `fps` tokens per second with a burst
// of `fps` (jitter tolerance):
//
//   - a frame with seq <= last_accepted_seq is silently dropped (204) and
//     consumes no token;
//   - a frame out of order (seq > last + 1) is 409 NP_JOB501 with last_seq;
//   - when the bucket is empty the frame is 429 NP_SYS801 with Retry-After
//     (seconds until the next token, 0 when it arrives within a second);
//   - reaching max_frames ends the session with stopped_reason "max_frames"
//     (the result is state succeeded); later frames are 410 NP_DAT604;
//   - a cancelled job, an ended session, or a job whose idle lease expired
//     (unknown) answers 410 NP_DAT604.
func (s *Service) LiveFrame(ctx context.Context, nodeID, jobID string, in LiveFrameInput) (*LiveResult, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	if in.Seq < 1 {
		return nil, jobErr("NP_TRN101", "Node-Frame-Seq must be a positive integer")
	}
	if len(in.MetaJSON) > MaxFrameMetaBytes {
		return nil, jobErr("NP_TRN103", "live frame meta exceeds 16 KiB")
	}
	if me := validateFrameMeta(in.MetaJSON, in.MimeType); me != nil {
		return nil, me
	}
	if int64(len(in.MetaJSON))+int64(in.ImageLen) > FrameMaxBytes {
		return nil, jobErr("NP_TRN103", "live frame exceeds frame_max_bytes")
	}
	nowT := s.now()
	now := nowT.Unix()
	nowMs := nowT.UnixMilli()
	var out *LiveResult
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found || j.NodeID != nodeID {
			return jobErr("NP_TRN106", "job not found")
		}
		if !j.Live {
			return jobErr("NP_TRN101", "job is not a live job")
		}
		switch j.State {
		case StateAcked, StateRunning:
		case StateCancelled, StateUnknown, StateSucceeded, StateFailed, StateExpired:
			return jobErr("NP_DAT604", "live stream is no longer viewed")
		default:
			return jobErr("NP_JOB506", "job is not running")
		}
		// Apply lease expiry first: an idle lock-holding job becomes unknown.
		if j.LeaseExpiresAt > 0 && j.LeaseExpiresAt <= now {
			if _, uerr := tx.JobMarkUnknown(ctx, now, j.ID); uerr != nil {
				return uerr
			}
			if rerr := txReleaseLock(ctx, tx, j.ID); rerr != nil {
				return rerr
			}
			// Same terminal transition as the sweep/deliver lease expiry. The
			// NP_DAT604 below rolls this transaction back, so nothing is
			// published here unless the write commits.
			next := j
			next.State, next.ResultState, next.FinishedAt = StateUnknown, ResultUnknown, now
			if perr := s.publishJobFinished(ctx, tx, next, j.State, "system"); perr != nil {
				return perr
			}
			return jobErr("NP_DAT604", "live stream ended: the idle lease expired")
		}
		// Load or open the live session.
		var (
			fps, maxFrames, frames, lastFrameAt, startedAt, endedAt int64
			tokens, lastRefill                                      float64
			stopped                                                 string
		)
		has, serr := tx.JobLiveGet(ctx, j.ID, &fps, &maxFrames, &tokens, &lastRefill,
			&frames, &lastFrameAt, &stopped, &startedAt, &endedAt)
		if serr != nil {
			return serr
		}
		if !has {
			fps = DefaultLiveFPS
			if j.FPS != nil {
				fps = int64(*j.FPS)
			}
			maxFrames = 0
			if j.MaxFrames != nil {
				maxFrames = int64(*j.MaxFrames)
			}
			tokens, lastRefill, frames, stopped = float64(fps), float64(nowMs), 0, ""
			if _, ierr := tx.JobLiveInsert(ctx, j.ID, fps, nullZero(int(maxFrames)), tokens, nowMs, now); ierr != nil {
				return ierr
			}
		}
		if stopped != "" {
			return jobErr("NP_DAT604", "live stream has ended")
		}
		if fps < 1 {
			fps = DefaultLiveFPS
		}
		last := int64(0)
		if j.LastFrameSeq != nil {
			last = *j.LastFrameSeq
		}
		// Duplicate or out-of-order frames are silently dropped (204).
		if in.Seq <= last {
			out = &LiveResult{Status: 204, FramesSent: frames, LastFrameSeq: last}
			return nil
		}
		if in.Seq != last+1 {
			return jobErr("NP_JOB501", "frame sequence gap; send seq last_seq + 1").WithLastSeq(last)
		}
		if maxFrames > 0 && frames >= maxFrames {
			return jobErr("NP_DAT604", "max_frames reached")
		}
		// Token bucket: capacity = fps, refill fps per second (ms precision).
		elapsedMs := float64(nowMs) - lastRefill
		if elapsedMs < 0 {
			elapsedMs = 0
		}
		tokens = math.Min(float64(fps), tokens+elapsedMs*float64(fps)/1000.0)
		if tokens < 1.0 {
			waitSec := int(math.Floor((1.0 - tokens) / float64(fps)))
			if waitSec < 0 {
				waitSec = 0
			}
			// Persist the refilled tokens so the next request starts from the
			// same bucket state; no frame was consumed.
			if _, uerr := tx.JobLiveSave(ctx, tokens, nowMs, frames, nullZero(int(lastFrameAt)), nullStr(stopped), nil, j.ID); uerr != nil {
				return uerr
			}
			out = &LiveResult{Status: 429, FramesSent: frames, LastFrameSeq: last, RetryAfter: &waitSec}
			return jobErr("NP_SYS801", "live frame rate exceeds fps; wait Retry-After seconds")
		}
		tokens -= 1.0
		frames++
		stopReason, endAt := "", int64(0)
		if maxFrames > 0 && frames >= maxFrames {
			stopReason, endAt = "max_frames", now
		}
		var endArg any
		if endAt > 0 {
			endArg = endAt
		}
		if _, uerr := tx.JobLiveSave(ctx, tokens, nowMs, frames, nullZero(int(now)), nullStr(stopReason), endArg, j.ID); uerr != nil {
			return uerr
		}
		if _, uerr := tx.JobAddFrames(ctx, frames, in.Seq, j.ID); uerr != nil {
			return uerr
		}
		// An accepted live frame extends the idle lease of the lock holder.
		if err := txExtendLease(ctx, tx, j, now); err != nil {
			return err
		}
		out = &LiveResult{Status: 204, FramesSent: frames, LastFrameSeq: in.Seq, Ended: stopReason != ""}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return out, e
		}
		return out, jobErr("NP_SYS803", "live frame failed")
	}
	return out, nil
}

// validateFrameMeta validates a live frame metadata JSON object: capture_id,
// width, height and actual_capture_mode are required in every mode.
func validateFrameMeta(metaJSON []byte, mimeType string) *errors.Error {
	trimmed := bytes.TrimSpace(metaJSON)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return jobErr("NP_TRN101", "live frame meta must be a JSON object")
	}
	var m struct {
		CaptureID         string   `json:"capture_id"`
		Width             *float64 `json:"width"`
		Height            *float64 `json:"height"`
		ActualCaptureMode string   `json:"actual_capture_mode"`
		MimeType          string   `json:"mime_type"`
	}
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return jobErr("NP_TRN101", "live frame meta could not be decoded")
	}
	if strings.TrimSpace(m.CaptureID) == "" {
		return jobErr("NP_TRN101", "live frame meta requires capture_id")
	}
	if m.Width == nil || m.Height == nil || *m.Width < 0 || *m.Height < 0 {
		return jobErr("NP_TRN101", "live frame meta requires width and height")
	}
	if strings.TrimSpace(m.ActualCaptureMode) == "" {
		return jobErr("NP_TRN101", "live frame meta requires actual_capture_mode")
	}
	if m.MimeType != "" && !allowedLiveMime(m.MimeType) {
		return jobErr("NP_TRN104", "live frame mime_type must be image/jpeg, image/png or image/webp")
	}
	if mimeType != "" && !allowedLiveMime(mimeType) {
		return jobErr("NP_TRN104", "live frame Content-Type must be image/jpeg, image/png or image/webp")
	}
	return nil
}

func allowedLiveMime(mt string) bool {
	v := strings.ToLower(strings.TrimSpace(strings.SplitN(mt, ";", 2)[0]))
	switch v {
	case "image/jpeg", "image/png", "image/webp":
		return true
	}
	return false
}

// MarkLiveGone ends every running live session of jobID with stopped_reason
// "live_gone" (410 NP_DAT604 to the Node). Later milestones call it when the
// last viewer disconnects.
func (s *Service) MarkLiveGone(ctx context.Context, jobID string) *errors.Error {
	if !validJobID(jobID) {
		return jobErr("NP_TRN106", "job not found")
	}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found {
			return jobErr("NP_TRN106", "job not found")
		}
		if !j.Live {
			return nil
		}
		return txStopLive(ctx, tx, j.ID, "live_gone", now)
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return e
		}
		return jobErr("NP_SYS803", "live session update failed")
	}
	return nil
}
