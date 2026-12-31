package httpapi

import (
	"net/http"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
)

// Gate is the Profile half of the experimental.enabled two-stage gate
// (implementation-plan §1.3 rule 7, §1.6 item 6). The four standard Profiles
// (mcp, console, api, board) are mandatory and always enabled; a Profile
// registered as experimental is enabled only when config.FeatureView reports
// its toggle as effectively enabled, i.e. the experimental.enabled master
// switch is ON and the individual toggle is true.
//
// The same Gate answers both the ProfileGate middleware (403 SV_AUT204 for a
// disabled experimental Profile) and the "enabled" flag of each entry in
// GET /.well-known/suzume-mcp, so the listing and the enforcement can never
// disagree.
type Gate struct {
	view         *config.FeatureView
	experimental map[ProfileID]string // profile -> experimental feature key
}

// NewGate builds a Gate from the runtime FeatureView. experimental maps an
// experimental Profile to the config.Experimental.Features key that enables it
// (for example ProfileID("probe") -> "profile.probe"). A nil map means every
// Profile is a standard, non-experimental Profile. A nil view behaves as a
// closed master switch (every experimental Profile disabled).
func NewGate(view *config.FeatureView, experimental map[ProfileID]string) *Gate {
	g := &Gate{view: view}
	if len(experimental) > 0 {
		g.experimental = make(map[ProfileID]string, len(experimental))
		for p, key := range experimental {
			g.experimental[p] = key
		}
	}
	return g
}

// ProfileEnabled reports whether Profile p is enabled right now.
//
//   - A standard Profile (Valid and not registered as experimental) is enabled.
//   - An experimental Profile is enabled only when FeatureView.IsEnabled(key)
//     is true (master switch ON and toggle true).
//   - Anything else is not enabled.
func (g *Gate) ProfileEnabled(p ProfileID) bool {
	if g == nil {
		return p.Valid()
	}
	if key, ok := g.experimental[p]; ok {
		return g.view.IsEnabled(key)
	}
	return p.Valid()
}

// IsExperimental reports whether p is registered as an experimental Profile.
func (g *Gate) IsExperimental(p ProfileID) bool {
	if g == nil {
		return false
	}
	_, ok := g.experimental[p]
	return ok
}

// profileGate is middleware 6 of §1.6: a request under a disabled Profile is
// refused with 403 SV_AUT204 FEATURE_DISABLED (layer "disabled") before it
// reaches any handler. Standard Profiles are never affected.
func profileGate(gate *Gate) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := ProfileOfPath(r.URL.Path)
			if p != "" && !gate.ProfileEnabled(p) {
				errors.WriteHTTP(w, errors.New("SV_AUT204").WithDetail("profile "+string(p)+" is disabled"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
