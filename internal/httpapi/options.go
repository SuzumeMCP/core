package httpapi

import (
	"io"
	"log/slog"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/platform"
)

// Options configures the middleware chain and router. Zero values are
// replaced by safe defaults (default configuration, real clock, discarding
// logger, all-recommended lifecycle registry, standard gates).
type Options struct {
	// Config supplies the trusted-proxy list, the pre-signature body limit and
	// the FeatureView used by the profile gate. nil means config.Default().
	Config *config.Config
	// Clock is the time source for the Deprecation/Sunset middleware.
	Clock platform.Clock
	// Logger receives access and lifecycle records. It should be built with
	// platform.NewLogger so sensitive attribute keys are redacted; the HTTP
	// shell itself logs only non-secret fields (method, path without query,
	// status, duration, request id, client IP).
	Logger *slog.Logger
	// Lifecycle holds the per-Profile lifecycle state (status, deprecated_at,
	// sunset_at). nil means every Profile is "recommended".
	Lifecycle *LifecycleRegistry
	// Gate decides which Profiles are enabled (experimental.enabled two-stage
	// gate). nil means the gate built from Config.FeatureView() with no
	// experimental Profile.
	Gate *Gate
	// BoardSchemaVersion returns the current Board schema version put in the
	// X-Suzume-Schema-Version header of every /board/v0 response (including
	// errors and 404/405). nil uses DefaultBoardSchemaVersion.
	BoardSchemaVersion func() string
}

// withDefaults returns a copy of o with nil fields replaced.
func (o Options) withDefaults() Options {
	if o.Config == nil {
		o.Config = config.Default()
	}
	if o.Clock == nil {
		o.Clock = platform.RealClock{}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.Lifecycle == nil {
		o.Lifecycle = NewLifecycleRegistry(nil)
	}
	if o.Gate == nil {
		o.Gate = NewGate(o.Config.FeatureView(), nil)
	}
	return o
}
