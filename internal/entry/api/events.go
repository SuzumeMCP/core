package apientry

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// maxEventsStreamEpoch bounds the accepted stream_epoch query value.
const maxEventsStreamEpoch = 128

// handleEvents implements GET /api/v0/events: the differential event feed for
// wake_policy: "poll" and AI hooks. It uses the same core.EventsPage function
// (same envelope and cursor) as briefing(after=...) and the Console SSE
// stream. With after present the request long-polls up to
// api.events_long_poll_sec (default 30, max 60, below the 100 s Cloudflare
// Tunnel limit) unless an explicit wait parameter overrides it.
func (h *handler) handleEvents(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticateBearer(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var in core.EventsParams
	in.PrincipalID = ident.PrincipalID

	afterRaw, hasAfter := q["after"]
	if hasAfter {
		raw := ""
		if len(afterRaw) > 0 {
			raw = strings.TrimSpace(afterRaw[0])
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			errors.WriteHTTP(w, errors.New("AP_REQ101").WithDetail("after must be a non-negative integer"))
			return
		}
		in.After = n
	}

	if raw := strings.TrimSpace(q.Get("stream_epoch")); raw != "" {
		if len(raw) > maxEventsStreamEpoch {
			errors.WriteHTTP(w, errors.New("AP_REQ101").WithDetail("stream_epoch is too long"))
			return
		}
		in.StreamEpoch = raw
	}

	if raw, present := q["limit"]; present {
		s := ""
		if len(raw) > 0 {
			s = strings.TrimSpace(raw[0])
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			errors.WriteHTTP(w, errors.New("AP_REQ101").WithDetail("limit must be an integer 1..200"))
			return
		}
		in.Limit = n
	}

	maxWaitSec := h.cfg.API.EventsLongPollSec
	if maxWaitSec <= 0 {
		maxWaitSec = 30
	}
	if maxWaitSec > 60 {
		maxWaitSec = 60
	}
	waitSec := int64(0)
	if raw, present := q["wait"]; present {
		s := ""
		if len(raw) > 0 {
			s = strings.TrimSpace(raw[0])
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 || n > maxWaitSec {
			errors.WriteHTTP(w, errors.New("SV_REQ102").WithDetail("wait must be an integer 0..api.events_long_poll_sec"))
			return
		}
		waitSec = n
	} else if hasAfter {
		// after present: long-poll up to api.events_long_poll_sec.
		waitSec = maxWaitSec
	}
	in.Wait = time.Duration(waitSec) * time.Second

	res, e := h.core.EventsPage(r.Context(), in)
	if e != nil {
		errors.WriteHTTP(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, res)
}
