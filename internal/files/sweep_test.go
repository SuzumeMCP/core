package files

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/store"
)

// TestExpireUploadsReleasesReservationAndRemovesTempFiles is the H-02
// requirement for uploads: the expired open upload's temporary part files are
// actually removed from disk and its reserved_bytes leave the quota
// calculation, so the quota is available again.
func TestExpireUploadsReleasesReservationAndRemovesTempFiles(t *testing.T) {
	e := newTestEnv(t)
	e.putSettings(`{"storage_max_bytes":100}`)

	upA, er := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: 80})
	if er != nil {
		t.Fatalf("CreateUpload A: %v", er)
	}
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{
		UploadID: upA.ID, PartNo: 1, ContentLength: 3, Body: strings.NewReader("abc"),
	}); er != nil {
		t.Fatalf("PutUploadPart A: %v", er)
	}
	uploadDir := filepath.Join(e.svc.uplDir, upA.ID)
	if _, err := os.Stat(uploadDir); err != nil {
		t.Fatalf("expected temp upload dir before expiry: %v", err)
	}
	// The reservation fills the 100-byte quota: a second upload is refused.
	if _, er := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: 80}); er == nil || er.Code != "SV_FIL501" {
		t.Fatalf("CreateUpload B over quota = %v, want SV_FIL501", er)
	}
	st0, er := e.svc.Stats(e.ctx)
	if er != nil {
		t.Fatalf("Stats: %v", er)
	}
	if st0.UploadReservedBytes != 80 || st0.OpenUploadCount != 1 {
		t.Fatalf("stats before expiry = %+v, want reserved 80 / open 1", st0)
	}

	// Past the 24 h upload TTL.
	e.clock.Advance(24*time.Hour + time.Second)
	expired, er := e.svc.ExpireUploads(e.ctx)
	if er != nil {
		t.Fatalf("ExpireUploads: %v", er)
	}
	if len(expired) != 1 || expired[0] != upA.ID {
		t.Fatalf("expired ids = %v, want [%s]", expired, upA.ID)
	}
	uv, er := e.svc.GetUpload(e.ctx, upA.ID)
	if er != nil {
		t.Fatalf("GetUpload: %v", er)
	}
	if uv.Status != "expired" {
		t.Fatalf("upload after expiry = %+v, want status expired", uv)
	}
	// The part file and its directory are gone from disk and the DB row is gone.
	if _, err := os.Stat(uploadDir); !os.IsNotExist(err) {
		t.Fatalf("temp upload dir still exists after expiry: %v", err)
	}
	var parts int
	if err := e.st.WithDomainRead(e.ctx, func(rx *store.DomainRead) error {
		_, qerr := rx.QueryRow(e.ctx, `SELECT COUNT(*) FROM upload_parts WHERE upload_id = ?`, []any{upA.ID}, &parts)
		return qerr
	}); err != nil {
		t.Fatalf("count upload_parts: %v", err)
	}
	if parts != 0 {
		t.Fatalf("upload_parts rows remain: %d", parts)
	}
	// The quota is free again: reserved bytes dropped and a new upload fits.
	st1, er := e.svc.Stats(e.ctx)
	if er != nil {
		t.Fatalf("Stats: %v", er)
	}
	if st1.UploadReservedBytes != 0 || st1.OpenUploadCount != 0 {
		t.Fatalf("stats after expiry = %+v, want reserved 0 / open 0", st1)
	}
	upB, er := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: 80})
	if er != nil {
		t.Fatalf("CreateUpload B after release: %v", er)
	}
	// An in-window upload survives another sweep.
	if _, er := e.svc.ExpireUploads(e.ctx); er != nil {
		t.Fatalf("ExpireUploads (2nd): %v", er)
	}
	uvB, er := e.svc.GetUpload(e.ctx, upB.ID)
	if er != nil {
		t.Fatalf("GetUpload B: %v", er)
	}
	if uvB.Status != "open" {
		t.Fatalf("in-window upload B status = %q, want open", uvB.Status)
	}
}

// TestPruneShareHitWindows verifies share_hit_windows rows older than the
// 60 s window retention are removed while current windows stay.
func TestPruneShareHitWindows(t *testing.T) {
	e := newTestEnv(t)
	now := e.clock.Now().Unix()
	seed := func(windowStart int64, ua string) {
		t.Helper()
		if err := e.st.WithDomainTx(e.ctx, func(tx *store.DomainTx) error {
			_, xerr := tx.Exec(e.ctx, sqlShareWindowInsert, "tok_hash", "ip_hash", ua, windowStart, now)
			return xerr
		}); err != nil {
			t.Fatalf("seed share_hit_windows: %v", err)
		}
	}
	seed(now-61, "ua_old")     // window_start < now - 60 -> deleted
	seed(now-60, "ua_edge")    // exactly at the boundary -> kept
	seed(now-30, "ua_current") // current window -> kept
	deleted, er := e.svc.PruneShareHitWindows(e.ctx)
	if er != nil {
		t.Fatalf("PruneShareHitWindows: %v", er)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want 1", deleted)
	}
	var oldCount, keptCount int
	if err := e.st.WithDomainRead(e.ctx, func(rx *store.DomainRead) error {
		if _, qerr := rx.QueryRow(e.ctx, `SELECT COUNT(*) FROM share_hit_windows WHERE ua_hash = ?`, []any{"ua_old"}, &oldCount); qerr != nil {
			return qerr
		}
		_, qerr := rx.QueryRow(e.ctx, `SELECT COUNT(*) FROM share_hit_windows WHERE ua_hash IN ('ua_edge','ua_current')`, nil, &keptCount)
		return qerr
	}); err != nil {
		t.Fatalf("count share_hit_windows: %v", err)
	}
	if oldCount != 0 || keptCount != 2 {
		t.Fatalf("share_hit_windows old=%d kept=%d, want 0/2", oldCount, keptCount)
	}
	// Nil service is a safe no-op (core sweep skips unwired files anyway).
	var nilSvc *Service
	if n, ner := nilSvc.PruneShareHitWindows(context.Background()); n != 0 || ner != nil {
		t.Fatalf("nil Service PruneShareHitWindows = (%d, %v), want (0, nil)", n, ner)
	}
}
