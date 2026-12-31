package httpapi

import (
	"io"
	"log/slog"

	"github.com/SuzumeMCP/server/internal/platform"
)

// newTestLogger returns a platform redacting logger writing text records to w.
func newTestLogger(w io.Writer) *slog.Logger {
	return platform.NewLogger(w, "json", slog.LevelDebug)
}
