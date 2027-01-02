package store

import (
	"context"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

// TestBoardEventsMigration0009FreshAndUpgrade checks the PR-14 migration:
// fresh databases get all nine tables of §2.3.8/§2.3.9 plus the seeded
// board_schema row, and an existing v8 database upgrades to v9 without losing
// data (with a pre-migration backup).
func TestBoardEventsMigration0009FreshAndUpgrade(t *testing.T) {
	ctx := context.Background()
	tables := []string{
		"board_schema", "board_threads", "board_posts", "mail_messages", "attachments",
		"stream_state", "events", "event_cursors", "rate_counters",
	}

	// Fresh database -> latest (v14) with every table and the initial schema row.
	st := openMigratedStore(t)
	if got := schemaVersion(t, st); got != 15 {
		t.Fatalf("fresh schema version = %d, want 15", got)
	}
	for _, tbl := range tables {
		if !tableExists(t, st, tbl) {
			t.Errorf("fresh database is missing table %q", tbl)
		}
	}
	var schemaName, schemaVersion string
	if err := st.read.QueryRow(`SELECT schema_name, schema_version FROM board_schema WHERE id = 1`).Scan(&schemaName, &schemaVersion); err != nil {
		t.Fatalf("initial board_schema row: %v", err)
	}
	if schemaName != "suzumemcp.board/1" || schemaVersion != "2026-12-31" {
		t.Fatalf("initial board_schema = %q %q, want suzumemcp.board/1 2026-12-31", schemaName, schemaVersion)
	}

	// Upgrade path: apply 0001..0008 only, store data, then migrate to v9.
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	dir := t.TempDir()
	st2, err := Open(dir, Options{Clock: clock})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	list := mustEmbedded(t)
	if len(list) < 9 {
		t.Fatalf("embedded migrations = %d, want at least 9", len(list))
	}
	if res, err := st2.MigrateWith(ctx, list[:8]); err != nil || res.CurrentVersion != 8 {
		t.Fatalf("migrate to v8: %+v %v", res, err)
	}
	if _, err := st2.write.ExecContext(ctx,
		`INSERT INTO server_state (key, value, updated_at) VALUES ('keep_me', 'v8-data', 1)`); err != nil {
		t.Fatalf("seed v8 row: %v", err)
	}
	if tableExists(t, st2, "events") {
		t.Fatalf("events table exists before 0009")
	}
	res, err := st2.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade to v9: %v", err)
	}
	if res.PreviousVersion != 8 || res.CurrentVersion != 15 || len(res.Applied) != 7 || res.Applied[0].Name != "board_events" {
		t.Fatalf("upgrade result = %+v", res)
	}
	if res.BackupPath == "" {
		t.Fatalf("upgrade must write a pre-migration backup")
	}
	for _, tbl := range tables {
		if !tableExists(t, st2, tbl) {
			t.Errorf("upgraded database is missing table %q", tbl)
		}
	}
	var kept string
	if err := st2.read.QueryRow(`SELECT value FROM server_state WHERE key = 'keep_me'`).Scan(&kept); err != nil || kept != "v8-data" {
		t.Fatalf("v8 data lost: %q %v", kept, err)
	}
	var seeded string
	if err := st2.read.QueryRow(`SELECT schema_version FROM board_schema WHERE id = 1`).Scan(&seeded); err != nil || seeded != "2026-12-31" {
		t.Fatalf("upgraded board_schema = %q %v", seeded, err)
	}
	// events.type CHECK accepts exactly the five catalogued event types.
	for _, typ := range []string{"mail.received", "board.updated", "approval.resolved", "job.finished", "schema.changed"} {
		if _, err := st2.write.ExecContext(ctx,
			`INSERT INTO events (seq, stream_epoch, type, visibility_json, payload_json, created_at) VALUES (?, 'ep_x', ?, '{"all":true}', '{}', 1)`,
			typIndex(typ), typ); err != nil {
			t.Errorf("events.type %q rejected: %v", typ, err)
		}
	}
	if _, err := st2.write.ExecContext(ctx,
		`INSERT INTO events (seq, stream_epoch, type, visibility_json, payload_json, created_at) VALUES (99, 'ep_x', 'unknown.event', '{}', '{}', 1)`); err == nil {
		t.Errorf("unknown event type was accepted by the CHECK constraint")
	}
}

func typIndex(s string) int {
	switch s {
	case "mail.received":
		return 1
	case "board.updated":
		return 2
	case "approval.resolved":
		return 3
	case "job.finished":
		return 4
	default:
		return 5
	}
}
