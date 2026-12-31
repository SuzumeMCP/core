package httpapi

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
)

// Profile lifecycle status values (docs/suzumemcp-profile-schema-draft.json).
const (
	// StatusRecommended is the normal status of a supported Profile.
	StatusRecommended = "recommended"
	// StatusDeprecated means the Profile is still served but scheduled for
	// removal: from deprecated_at on, every response carries Deprecation and
	// (when sunset_at is set) Sunset headers.
	StatusDeprecated = "deprecated"
)

// LifecycleState is the lifecycle of one Profile. DeprecatedAt and SunsetAt
// are interpreted only when Status is StatusDeprecated.
type LifecycleState struct {
	Status       string
	DeprecatedAt *time.Time
	SunsetAt     *time.Time
}

// clone returns a deep copy so callers cannot mutate registry state through
// the returned pointers.
func (s LifecycleState) clone() LifecycleState {
	out := LifecycleState{Status: s.Status}
	if s.DeprecatedAt != nil {
		t := *s.DeprecatedAt
		out.DeprecatedAt = &t
	}
	if s.SunsetAt != nil {
		t := *s.SunsetAt
		out.SunsetAt = &t
	}
	return out
}

// LifecycleRegistry holds the mutable lifecycle state of the four Profiles.
// Production builds it from the Profile manifests; tests (and a future admin
// API) switch a Profile to deprecated or past its sunset_at with Set. It is
// safe for concurrent use.
type LifecycleRegistry struct {
	mu     sync.RWMutex
	states map[ProfileID]LifecycleState
}

// NewLifecycleRegistry returns a registry seeded with defaults. Profiles not
// present in defaults start as StatusRecommended with no dates. A nil defaults
// map yields all-recommended Profiles.
func NewLifecycleRegistry(defaults map[ProfileID]LifecycleState) *LifecycleRegistry {
	r := &LifecycleRegistry{states: make(map[ProfileID]LifecycleState, len(AllProfiles()))}
	for _, p := range AllProfiles() {
		r.states[p] = LifecycleState{Status: StatusRecommended}
	}
	for p, st := range defaults {
		if !p.Valid() {
			continue
		}
		r.states[p] = st.clone()
	}
	return r
}

// Get returns the current lifecycle state of p (StatusRecommended for an
// unknown Profile).
func (r *LifecycleRegistry) Get(p ProfileID) LifecycleState {
	if r == nil {
		return LifecycleState{Status: StatusRecommended}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	st, ok := r.states[p]
	if !ok {
		return LifecycleState{Status: StatusRecommended}
	}
	return st.clone()
}

// Set replaces the lifecycle state of p. An unknown Profile is ignored.
func (r *LifecycleRegistry) Set(p ProfileID, st LifecycleState) {
	if r == nil || !p.Valid() {
		return
	}
	if st.Status == "" {
		st.Status = StatusRecommended
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states[p] = st.clone()
}

// Reset returns p to StatusRecommended with no dates.
func (r *LifecycleRegistry) Reset(p ProfileID) {
	r.Set(p, LifecycleState{Status: StatusRecommended})
}

// DeprecationHeaderValue formats t as an RFC 9745 Structured Field Date for
// the Deprecation header: "@<unix-seconds>".
func DeprecationHeaderValue(t time.Time) string {
	return "@" + strconv.FormatInt(t.Unix(), 10)
}

// SunsetHeaderValue formats t as the RFC 8594 Sunset header value: an
// IMF-fixdate HTTP-date in GMT, e.g. "Fri, 01 Jan 2027 00:00:00 GMT".
func SunsetHeaderValue(t time.Time) string {
	return t.UTC().Format(http.TimeFormat)
}

// deprecationSunset is middleware 4 of §1.6: the Profile lifecycle.
//
// For a request under a Profile base path (ProfileOfPath):
//
//   - When status is "deprecated" and deprecated_at <= now, every response
//     under that Profile carries
//     "Deprecation: @<deprecated_at unix seconds>" (RFC 9745) and, when
//     sunset_at is set, "Sunset: <IMF-fixdate>" (RFC 8594) as advance notice.
//   - When sunset_at is set and sunset_at <= now, every request under that
//     Profile is answered 410 SV_REQ303 (PROFILE_SUNSET) with the same
//     Deprecation and Sunset headers, without invoking the handler.
//   - Without sunset_at, only the Deprecation header is sent and the Profile
//     keeps working while deprecated.
//   - A deprecated_at in the future sends no headers yet.
//
// Requests outside every Profile base path (discovery, /.well-known/*,
// /profiles/*, /errors/*) are not affected; their documents report the
// lifecycle in the manifest itself.
func deprecationSunset(reg *LifecycleRegistry, clock platform.Clock) middleware {
	if clock == nil {
		clock = platform.RealClock{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := ProfileOfPath(r.URL.Path)
			if p == "" {
				next.ServeHTTP(w, r)
				return
			}
			st := reg.Get(p)
			if st.Status != StatusDeprecated {
				next.ServeHTTP(w, r)
				return
			}
			now := clock.Now()
			deprecated := st.DeprecatedAt != nil && !now.Before(*st.DeprecatedAt)
			if !deprecated {
				next.ServeHTTP(w, r)
				return
			}
			h := w.Header()
			h.Set("Deprecation", DeprecationHeaderValue(*st.DeprecatedAt))
			if st.SunsetAt != nil {
				h.Set("Sunset", SunsetHeaderValue(*st.SunsetAt))
				if !now.Before(*st.SunsetAt) {
					// The 410 is written here, before the SecurityHeaders
					// middleware runs, so apply the Profile's policy directly.
					setSecurityHeaders(h, SecurityPolicyFor(p))
					errors.WriteHTTP(w, errors.New("SV_REQ303").WithDetail("profile "+string(p)+" has reached sunset_at"))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
