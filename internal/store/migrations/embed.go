// Package migrations embeds the forward-only SQLite schema migrations applied
// by internal/store. Files are named NNNN_short_description.sql and are
// embedded into the binary; there are no down migrations (plan §2.2).
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
