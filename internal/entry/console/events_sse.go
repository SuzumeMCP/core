package consoleentry

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
)

const (
	// ssePageLimit is the number of events pulled per SSE catch-up round.
	ssePageLimit = 200
	// ssePingInterval is the keep-alive comment interval of the SSE stream.
	ssePingInterval = 15 * time.Second
)

// isWebSocketUpgrade reports whether the request asks for a WebSocket upgrade.
// The Console event stream is SSE only: an Upgrade: websocket request is
// answered with a normal JSON error, never 101 Switching Protocols.
func isWebSocketUpgrade(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return true
	}
	for _, tok := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) != "" {
				return true
			}
		}
	}
	return false
}

// handleConsoleEvents implements GET /console/v0/events: a Server-Sent Events
// stream of event envelopes (id: <seq>, event: <type>, data: <json>).
//
// It never speaks WebSocket. On a fresh connection the response carries a new
// single-use reconnect challenge in X-Suzume-SSE-Challenge. A reconnecting
// client presents Last-Event-ID plus that challenge (?challenge=... or
// Last-Event-Challenge header); a missing, mismatched, reused or expired
// challenge is 401 CO_SSE201. The cursor resumes after Last-Event-ID (or the
// after query parameter). When the cursor is older than the retention window
// or the stream_epoch differs, the stream emits an `event: resync` first.
func (h *handler) handleConsoleEvents(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	if isWebSocketUpgrade(r) {
		writeAPIError(w, errors.New("SV_REQ101").WithDetail("websocket is not supported; use SSE"), 0)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAPIError(w, errors.New("SV_SYS902").WithDetail("streaming is not supported by this response writer"), 0)
		return
	}
	hub := h.core.EventsHub()
	if hub == nil {
		writeAPIError(w, errors.New("CO_CFG101").WithDetail("events service is not wired"), 0)
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	lastEventID := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	afterRaw := strings.TrimSpace(q.Get("after"))
	reconnect := lastEventID != ""
	if reconnect {
		challenge := strings.TrimSpace(q.Get("challenge"))
		if challenge == "" {
			challenge = strings.TrimSpace(r.Header.Get("Last-Event-Challenge"))
		}
		if !hub.VerifyChallenge(challenge) {
			writeAPIError(w, errors.New("CO_SSE201").WithDetail("SSE reconnect challenge mismatch or expired"), 0)
			return
		}
	}
	state, e := h.core.EventsState(ctx)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	var cursor int64
	switch {
	case reconnect:
		n, err := strconv.ParseInt(lastEventID, 10, 64)
		if err != nil || n < 0 {
			writeAPIError(w, errors.New("CO_SSE201").WithDetail("Last-Event-ID is not a valid cursor"), 0)
			return
		}
		cursor = n
	case afterRaw != "":
		n, err := strconv.ParseInt(afterRaw, 10, 64)
		if err != nil || n < 0 {
			writeAPIError(w, errors.New("SV_REQ102").WithDetail("after must be a non-negative integer"), 0)
			return
		}
		cursor = n
	default:
		// Fresh stream without a cursor: deliver events from now on.
		cursor = state.LastSeq
	}
	epoch := strings.TrimSpace(q.Get("stream_epoch"))
	if len(epoch) > 128 {
		writeAPIError(w, errors.New("SV_REQ102").WithDetail("stream_epoch is too long"), 0)
		return
	}

	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Connection", "keep-alive")
	hdr.Set("X-Accel-Buffering", "no")
	if challenge := hub.IssueChallenge(); challenge != "" {
		hdr.Set("X-Suzume-SSE-Challenge", challenge)
	}
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ping := time.NewTicker(ssePingInterval)
	defer ping.Stop()
	sentEpoch := epoch
	for {
		if ctx.Err() != nil {
			return
		}
		wake, cancel := hub.Subscribe()
		res, perr := h.core.EventsPage(ctx, core.EventsParams{
			AllVisibility: true, After: cursor, StreamEpoch: sentEpoch, Limit: ssePageLimit,
		})
		if perr != nil || res == nil {
			cancel()
			return
		}
		if res.ResyncRequired {
			payload, _ := json.Marshal(map[string]any{
				"resync_required": true,
				"stream_epoch":    res.StreamEpoch,
				"next_seq":        res.NextSeq,
			})
			if _, werr := fmt.Fprintf(w, "event: resync\ndata: %s\n\n", payload); werr != nil {
				cancel()
				return
			}
			flusher.Flush()
			cursor = res.NextSeq
			sentEpoch = res.StreamEpoch
			cancel()
			continue
		}
		sentEpoch = res.StreamEpoch
		for _, ev := range res.Events {
			payload, merr := json.Marshal(ev)
			if merr != nil {
				continue
			}
			if _, werr := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, payload); werr != nil {
				cancel()
				return
			}
			cursor = ev.Seq
		}
		if len(res.Events) > 0 || res.HasMore {
			flusher.Flush()
			cancel()
			continue
		}
		select {
		case <-wake:
			cancel()
		case <-ping.C:
			cancel()
			if _, werr := fmt.Fprint(w, ": ping\n\n"); werr != nil {
				return
			}
			flusher.Flush()
		case <-ctx.Done():
			cancel()
			return
		}
	}
}
