package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

type testEnv struct {
	t     *testing.T
	ctx   context.Context
	clock *platform.FakeClock
	st    *store.Store
	cfg   *config.Config
	svc   *Service
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1800000000, 0).UTC())
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	cfg := config.Default()
	trust, err := platform.NewProxyTrust(nil)
	if err != nil {
		t.Fatalf("NewProxyTrust: %v", err)
	}
	svc, err := New(Options{
		Store: st, Clock: clock, Config: cfg, Authz: authz.New(st, clock),
		IPHashSalt: bytes.Repeat([]byte{0x5a}, 32), Trust: trust,
	})
	if err != nil {
		t.Fatalf("files.New: %v", err)
	}
	return &testEnv{t: t, ctx: ctx, clock: clock, st: st, cfg: cfg, svc: svc}
}

func (e *testEnv) putSettings(doc string) {
	e.t.Helper()
	cur, err := e.st.ConfigDocGet(e.ctx, "settings")
	if err != nil {
		e.t.Fatalf("ConfigDocGet: %v", err)
	}
	if _, err := e.st.ConfigDocPut(e.ctx, "settings", doc, cur.ETag, "test", e.clock.Now().Unix()); err != nil {
		e.t.Fatalf("ConfigDocPut settings: %v", err)
	}
}

func (e *testEnv) mustWrite(principal, path, content string) File {
	e.t.Helper()
	f, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: principal, Path: path, Content: []byte(content)})
	if er != nil {
		e.t.Fatalf("WriteFile(%s): %v", path, er)
	}
	return f
}

func errCodeOf(t *testing.T, e *errors.Error) string {
	t.Helper()
	if e == nil {
		t.Fatalf("expected an error, got nil")
	}
	return e.Code
}

func TestValidatePathFailClosed(t *testing.T) {
	bad := []string{
		"",
		"/server/a\x00b",
		"/server/a\x01b",
		"/server/a\x7fb",
		string([]byte{'/', 's', 0xff, 0xfe}),
		"/server/../etc/passwd",
		"/server/..",
		"..",
		"/server/%2e%2e/etc",
		"/server/%2E%2E/etc",
		"/server/a%2fb",
		"/server/a%5cb",
		"/server/%252e%252e/etc",
		"/server/%252f",
		"/server/%zz",
		`\\.\C:\Windows`,
		`\\.\PhysicalDrive0`,
		`\foo\bar`,
		`C:foo\bar`,
		"C:foo",
		"/server/file:stream",
		"/server/::$DATA",
		"/server/CON",
		"/server/con.txt",
		"/server/PRN",
		"/server/AUX",
		"/server/NUL",
		"/server/COM1",
		"/server/com9.log",
		"/server/LPT1",
		"/server/lpt9.txt",
		"/server/a.",
		"/server/a ",
		"/server/dir./file",
		"/server/dir /file",
		"/" + strings.Repeat("a", 5000),
	}
	for _, raw := range bad {
		if got, e := ValidatePath(raw, PathInput{Mode: "posix"}); e == nil {
			t.Errorf("ValidatePath(%q) = %q, want SV_FIL101", raw, got)
		} else if e.Code != "SV_FIL101" {
			t.Errorf("ValidatePath(%q) code = %s (%s), want SV_FIL101", raw, e.Code, e.Detail)
		}
	}
	// Native-mode-only failures.
	for _, raw := range []string{`C:foo`, `C:`, `\\server\share\x`, `\foo\bar`} {
		if _, e := ValidatePath(raw, PathInput{Mode: "native", NodeID: "node_1", PathStyle: "windows"}); e == nil || e.Code != "SV_FIL101" {
			t.Errorf("native ValidatePath(%q) = %v, want SV_FIL101", raw, e)
		}
	}
	// Native drive-relative path is also rejected in posix mode.
	if _, e := ValidatePath("C:foo", PathInput{}); e == nil || e.Code != "SV_FIL101" {
		t.Errorf("posix C:foo = %v, want SV_FIL101", e)
	}

	good := map[string]string{
		"/server/docs/a.txt":    "/server/docs/a.txt",
		"/server/docs/../a.txt": "",
		"/server/日本語/ファイル.txt":  "/server/日本語/ファイル.txt",
		"/server/a/b/./c":       "/server/a/b/c",
	}
	for raw, want := range good {
		got, e := ValidatePath(raw, PathInput{Mode: "posix"})
		if want == "" {
			if e == nil || e.Code != "SV_FIL101" {
				t.Errorf("ValidatePath(%q) = %q,%v want SV_FIL101", raw, got, e)
			}
			continue
		}
		if e != nil || got != want {
			t.Errorf("ValidatePath(%q) = %q,%v want %q", raw, got, e, want)
		}
	}
	// Native windows absolute path normalizes to the drive-rooted form.
	got, e := ValidatePath(`C:\Work\File.txt`, PathInput{Mode: "native", NodeID: "node_1", PathStyle: "windows", CaseSensitive: true})
	if e != nil || got != "C:/Work/File.txt" {
		t.Errorf("native windows path = %q,%v", got, e)
	}
	// Case-insensitive mount folds the path.
	got, e = ValidatePath("/Server/Docs/A.TXT", PathInput{Mode: "posix", CaseSensitive: false})
	if e != nil || got != "/server/docs/a.txt" {
		t.Errorf("case-insensitive path = %q,%v", got, e)
	}
	// Unknown mode is SV_FIL102.
	if _, e := ValidatePath("/server/a", PathInput{Mode: "weird"}); e == nil || e.Code != "SV_FIL102" {
		t.Errorf("unknown mode = %v, want SV_FIL102", e)
	}
}

func TestPathModeNativeRequiresNodeID(t *testing.T) {
	if _, e := ValidatePath("/c/work/a.txt", PathInput{Mode: "native"}); e == nil || e.Code != "SV_FIL102" {
		t.Fatalf("native without node_id = %v, want SV_FIL102", e)
	}
	if _, e := ValidatePath("/c/work/a.txt", PathInput{Mode: "native", NodeID: "node_x"}); e != nil {
		t.Fatalf("native with node_id = %v, want ok", e)
	}
	if got := ResolvePathMode("native", "posix", "posix"); got != "posix" {
		t.Errorf("explicit argument must win: %s", got)
	}
	if got := ResolvePathMode("native", "posix", ""); got != "posix" {
		t.Errorf("profile must beat setting: %s", got)
	}
	if got := ResolvePathMode("native", "", ""); got != "native" {
		t.Errorf("setting fallback: %s", got)
	}
	if got := ResolvePathMode("", "", ""); got != "posix" {
		t.Errorf("default must be posix: %s", got)
	}
}

func (e *testEnv) seedNode(id string, mounts []store.NodeMount) {
	e.t.Helper()
	now := e.clock.Now().Unix()
	ctx := e.ctx
	if err := e.st.PairingCreate(ctx, store.Pairing{
		PairingID: "pair_" + id, NodeCommit: "commit", NodeNonce: "nn", ServerNonce: "sn",
		ServerKeyID: "kid", Status: store.PairingCommitted, CreatedAt: now, ExpiresAt: now + 600, Name: id,
	}); err != nil {
		e.t.Fatalf("PairingCreate: %v", err)
	}
	if ok, err := e.st.PairingMarkRevealed(ctx, "pair_"+id, "a2V5", "nn", now); err != nil || !ok {
		e.t.Fatalf("PairingMarkRevealed: %v %v", ok, err)
	}
	spki := make([]byte, 91)
	spki[0] = 0x30
	if err := e.st.CreateNodeFromPairing(ctx, store.ApproveNodeParams{
		PairingID: "pair_" + id, NodeID: id, Name: id, KeyID: "kid_" + id, JKT: "jkt_" + id,
		PublicKeySPKI: spki, ApprovedBy: "owner", Now: now,
	}); err != nil {
		e.t.Fatalf("CreateNodeFromPairing: %v", err)
	}
	if len(mounts) > 0 {
		for i := range mounts {
			mounts[i].NodeID = id
			mounts[i].DeclaredAt = now
		}
		if err := e.st.NodeManifestPut(ctx, store.ManifestPutParams{
			NodeID: id, ManifestHash: "sha256:m", RawJSON: `{}`, DocsJSON: `{}`, Now: now, Mounts: mounts,
		}); err != nil {
			e.t.Fatalf("NodeManifestPut: %v", err)
		}
	}
}

func TestMountResolution(t *testing.T) {
	e := newTestEnv(t)
	e.seedNode("node_m", []store.NodeMount{
		{Mount: "/c", PathStyle: "windows", CaseSensitive: false, Access: "rw", SupportsIfMatch: false},
		{Mount: "/photos", PathStyle: "posix", CaseSensitive: true, Access: "ro", SupportsIfMatch: true},
	})
	// Longest/mount-prefix match + case folding driven by case_sensitive.
	res, er := e.svc.ResolveMount(e.ctx, "/nodes/node_m/c/Users/File.txt")
	if er != nil {
		t.Fatalf("ResolveMount: %v", er)
	}
	if res.RelPath != "/users/file.txt" || res.CaseSensitive || res.ReadOnly {
		t.Fatalf("mount res = %+v", res)
	}
	// supports_if_match=false + if_match -> NP_OPS718.
	if ce := CheckMountWrite(res, true); ce == nil || ce.Code != "NP_OPS718" {
		t.Fatalf("if_match on unsupported mount = %v, want NP_OPS718", ce)
	}
	if ce := CheckMountWrite(res, false); ce != nil {
		t.Fatalf("write on rw mount = %v", ce)
	}
	// ro mount write -> NP_OPS715.
	res2, er := e.svc.ResolveMount(e.ctx, "/nodes/node_m/photos/a.jpg")
	if er != nil {
		t.Fatalf("ResolveMount photos: %v", er)
	}
	if !res2.ReadOnly || !res2.CaseSensitive || res2.RelPath != "/a.jpg" {
		t.Fatalf("photos mount = %+v", res2)
	}
	if ce := CheckMountWrite(res2, false); ce == nil || ce.Code != "NP_OPS715" {
		t.Fatalf("ro write = %v, want NP_OPS715", ce)
	}
	// Path under an undeclared mount is rejected.
	if _, er := e.svc.ResolveMount(e.ctx, "/nodes/node_m/other/x"); er == nil {
		t.Fatalf("undeclared mount accepted")
	}
	// WriteFile to a ro node path reports NP_OPS715 and to if_match-unsupported NP_OPS718.
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "p", Path: "/nodes/node_m/photos/a.jpg", Content: []byte("x")}); er == nil || er.Code != "NP_OPS715" {
		t.Fatalf("ro WriteFile = %v, want NP_OPS715", er)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "p", Path: "/nodes/node_m/c/a.txt", Content: []byte("x"), IfMatch: "x"}); er == nil || er.Code != "NP_OPS718" {
		t.Fatalf("if_match WriteFile = %v, want NP_OPS718", er)
	}
}

func TestCASDedupeVersionsAndDelete(t *testing.T) {
	e := newTestEnv(t)
	f1 := e.mustWrite("ai_1", "/server/docs/a.txt", "same content")
	f2 := e.mustWrite("ai_1", "/server/docs/b.txt", "same content")
	if f1.BlobSHA256 != f2.BlobSHA256 {
		t.Fatalf("same content should share a blob: %s vs %s", f1.BlobSHA256, f2.BlobSHA256)
	}
	st, er := e.svc.Stats(e.ctx)
	if er != nil {
		t.Fatalf("Stats: %v", er)
	}
	if st.BlobCount != 1 || st.BlobBytes != int64(len("same content")) {
		t.Fatalf("dedupe stats = %+v, want 1 blob counted once", st)
	}
	if st.FileCount != 2 || st.VersionCount != 2 {
		t.Fatalf("file counts = %d/%d, want 2/2", st.FileCount, st.VersionCount)
	}
	if f1.ID != f1.LogicalID || f1.Version != 1 || !f1.IsLatest {
		t.Fatalf("v1 = %+v", f1)
	}

	// New version of a.txt.
	f3, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/docs/a.txt", Content: []byte("version two"), IfMatch: f1.ETag()})
	if er != nil {
		t.Fatalf("write v2: %v", er)
	}
	if f3.LogicalID != f1.LogicalID || f3.Version != 2 || f3.ID == f1.ID || !f3.IsLatest {
		t.Fatalf("v2 = %+v, want same logical_id new id version 2", f3)
	}
	old, er := e.svc.GetFile(e.ctx, f1.ID)
	if er != nil || old.IsLatest {
		t.Fatalf("old version is_latest = %v (%v)", old.IsLatest, er)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/docs/a.txt", Content: []byte("x"), IfMatch: "wrong"}); er == nil || er.Code != "SV_FIL402" {
		t.Fatalf("if_match mismatch = %v, want SV_FIL402", er)
	}

	// Restore old generation -> new version (v3) with the old blob.
	r, er := e.svc.Restore(e.ctx, f1.ID, "owner")
	if er != nil {
		t.Fatalf("Restore: %v", er)
	}
	if r.LogicalID != f1.LogicalID || r.Version != 3 || r.ID == f1.ID || r.BlobSHA256 != f1.BlobSHA256 || !r.IsLatest {
		t.Fatalf("restored = %+v", r)
	}
	vs, er := e.svc.Versions(e.ctx, f1.ID)
	if er != nil || len(vs) != 3 {
		t.Fatalf("versions = %d %v, want 3", len(vs), er)
	}
	// Latest uniqueness: only one latest row per (folder,name).
	latestCount := 0
	for _, v := range vs {
		if v.IsLatest {
			latestCount++
		}
	}
	if latestCount != 1 || !vs[0].IsLatest || vs[0].Version != 3 {
		t.Fatalf("latest invariant broken: %+v", vs)
	}

	// Logical delete keeps the generations and hides the file from the list.
	if er := e.svc.DeleteFile(e.ctx, r.ID); er != nil {
		t.Fatalf("DeleteFile: %v", er)
	}
	got, er := e.svc.GetFile(e.ctx, r.ID)
	if er != nil || got.DeletedAt == nil || got.IsLatest {
		t.Fatalf("deleted row = %+v (%v)", got, er)
	}
	list, er := e.svc.ListFiles(e.ctx, ListFilter{})
	if er != nil || len(list) != 1 || list[0].ID != f2.ID {
		t.Fatalf("list after delete = %+v (%v)", list, er)
	}
	if vs, er := e.svc.Versions(e.ctx, f1.ID); er != nil || len(vs) != 3 {
		t.Fatalf("versions after delete = %d (%v), want 3 kept", len(vs), er)
	}
	// Restoring a deleted file creates a new latest version again.
	back, er := e.svc.Restore(e.ctx, f1.ID, "owner")
	if er != nil || !back.IsLatest || back.Version != 4 {
		t.Fatalf("restore deleted = %+v (%v)", back, er)
	}
}

func TestQuotaAndUploadReservation(t *testing.T) {
	e := newTestEnv(t)
	e.putSettings(`{"storage_max_bytes":20}`)
	e.mustWrite("ai_1", "/server/a.txt", "12345") // 5 bytes
	// Same content in a second file dedupes: no extra quota.
	e.mustWrite("ai_1", "/server/b.txt", "12345")
	// Different content 15 bytes fits exactly (5+15=20).
	e.mustWrite("ai_1", "/server/c.txt", strings.Repeat("x", 15))
	// One more byte exceeds -> 507 SV_FIL501.
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/d.txt", Content: []byte("y")}); er == nil || er.Code != "SV_FIL501" || er.HTTPStatus != 507 {
		t.Fatalf("quota overflow = %v, want 507 SV_FIL501", er)
	}

	// Reservation accounting: fresh service with 20 bytes.
	e2 := newTestEnv(t)
	e2.putSettings(`{"storage_max_bytes":20}`)
	e2.mustWrite("ai_1", "/server/a.txt", "12345") // 5 used
	up, er := e2.svc.CreateUpload(e2.ctx, UploadCreateInput{PrincipalID: "ai_1", DeclaredSize: 10})
	if er != nil {
		t.Fatalf("CreateUpload: %v", er)
	}
	st, er := e2.svc.Stats(e2.ctx)
	if er != nil || st.UploadReservedBytes != 10 || st.StorageUsedBytes != 15 {
		t.Fatalf("stats after reservation = %+v (%v), want used 15", st, er)
	}
	// A 6-byte write now exceeds (5 + 10 reserved + 6 > 20).
	if _, er := e2.svc.WriteFile(e2.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/b.txt", Content: []byte("123456")}); er == nil || er.Code != "SV_FIL501" {
		t.Fatalf("write with reservation = %v, want SV_FIL501", er)
	}
	// Creating an upload whose declaration cannot fit is refused too.
	if _, er := e2.svc.CreateUpload(e2.ctx, UploadCreateInput{PrincipalID: "ai_1", DeclaredSize: 16}); er == nil || er.Code != "SV_FIL501" {
		t.Fatalf("CreateUpload over quota = %v, want SV_FIL501", er)
	}
	// Aborting releases the reservation.
	ab, er := e2.svc.AbortUpload(e2.ctx, up.ID)
	if er != nil || ab.Status != "aborted" {
		t.Fatalf("AbortUpload = %+v (%v)", ab, er)
	}
	st, _ = e2.svc.Stats(e2.ctx)
	if st.UploadReservedBytes != 0 || st.StorageUsedBytes != 5 {
		t.Fatalf("stats after abort = %+v", st)
	}
}

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestShareTTLAndValidation(t *testing.T) {
	e := newTestEnv(t)
	f := e.mustWrite("ai_1", "/server/a.txt", "0123456789")
	if _, er := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f.ID, MaxHits: 4}); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("max_hits over share_max_hits = %v, want SV_REQ102", er)
	}
	if _, er := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f.ID, TTLSec: 86401}); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("ttl over share_ttl_sec = %v, want SV_REQ102", er)
	}
	sh, er := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f.ID, TTLSec: 10, MaxHits: 1, CreatedBy: "ai_1"})
	if er != nil || sh.Token == "" || len(sh.Token) < 32 || sh.MaxTotalBytes != 10 {
		t.Fatalf("CreateShare = %+v (%v)", sh, er)
	}
	if MaskToken(sh.Token) == sh.Token || strings.Contains(sh.TokenHashPrefix, sh.Token) {
		t.Fatalf("token leaked in masked view")
	}
	e.clock.Advance(11 * time.Second)
	if _, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh.Token, Method: "GET", Status: 200, SegLen: 1, RemoteAddr: "203.0.113.1:1", UserAgent: "ua"}); er == nil || er.Code != "SV_SHR302" {
		t.Fatalf("expired share = %v, want SV_SHR302", er)
	}
	// Revoked share.
	sh2, _ := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f.ID, MaxHits: 1, CreatedBy: "ai_1"})
	if _, er := e.svc.RevokeShare(e.ctx, sh2.ID); er != nil {
		t.Fatalf("RevokeShare: %v", er)
	}
	if _, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh2.Token, Method: "GET", Status: 200, SegLen: 1, RemoteAddr: "203.0.113.1:1", UserAgent: "ua"}); er == nil || er.Code != "SV_SHR303" {
		t.Fatalf("revoked share = %v, want SV_SHR303", er)
	}
	if _, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: "nope", Method: "GET", Status: 200, RemoteAddr: "203.0.113.1:1"}); er == nil || er.Code != "SV_SHR301" {
		t.Fatalf("unknown share = %v, want SV_SHR301", er)
	}
	// Disabled feature -> SV_AUT204.
	e.putSettings(`{"share_enabled":false}`)
	if _, er := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f.ID}); er == nil || er.Code != "SV_AUT204" {
		t.Fatalf("share disabled create = %v, want SV_AUT204", er)
	}
	if _, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh2.Token, Method: "GET", Status: 200, RemoteAddr: "203.0.113.1:1"}); er == nil || er.Code != "SV_AUT204" {
		t.Fatalf("share disabled hit = %v, want SV_AUT204", er)
	}
	// ListShares never exposes a plaintext token.
	list, er := e.svc.ListShares(e.ctx)
	if er != nil || len(list) != 2 {
		t.Fatalf("ListShares = %d (%v)", len(list), er)
	}
	for _, v := range list {
		if v.Token != "" {
			t.Fatalf("list leaked token: %+v", v)
		}
	}
}

func TestShareTwoLayerCounting(t *testing.T) {
	e := newTestEnv(t)
	f := e.mustWrite("ai_1", "/server/ten.txt", "0123456789") // 10 bytes
	sh, er := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f.ID, MaxHits: 3, CreatedBy: "ai_1"})
	if er != nil {
		t.Fatalf("CreateShare: %v", er)
	}
	hit := func(method string, status int, seg int64, ip, ua string, xff ...string) (ShareHitResult, *errors.Error) {
		return e.svc.CountShareHit(e.ctx, ShareHitInput{
			Token: sh.Token, Method: method, Status: status, SegLen: seg,
			RemoteAddr: ip, UserAgent: ua, XForwardedFor: xff,
		})
	}
	// Same (token, IP, UA) within 30s: two GETs = 1 hit.
	r1, e1 := hit("GET", 200, 4, "203.0.113.5:1234", "UA1")
	if e1 != nil || !r1.Counted || r1.Hits != 1 || r1.TransferredBytes != 4 {
		t.Fatalf("first GET = %+v (%v)", r1, e1)
	}
	r2, e2 := hit("GET", 200, 4, "203.0.113.5:1234", "UA1")
	if e2 != nil || r2.Counted || r2.Hits != 1 || r2.TransferredBytes != 8 {
		t.Fatalf("same window GET = %+v (%v)", r2, e2)
	}
	// Different UA in the same window adds a hit.
	r3, e3 := hit("GET", 200, 4, "203.0.113.5:1234", "UA2")
	if e3 != nil || !r3.Counted || r3.Hits != 2 || r3.TransferredBytes != 12 {
		t.Fatalf("different UA = %+v (%v)", r3, e3)
	}
	// Different IP adds a hit.
	r4, e4 := hit("GET", 200, 4, "203.0.113.6:9999", "UA1")
	if e4 != nil || !r4.Counted || r4.Hits != 3 || r4.TransferredBytes != 16 {
		t.Fatalf("different IP = %+v (%v)", r4, e4)
	}
	// max_hits reached: a new 30s window is refused (SV_SHR304).
	e.clock.Advance(31 * time.Second)
	if _, er := hit("GET", 200, 1, "203.0.113.5:1234", "UA1"); er == nil || er.Code != "SV_SHR304" {
		t.Fatalf("hits exceeded = %v, want SV_SHR304", er)
	}
	// HEAD / 304 / 416 never count.
	before := 3
	for _, tc := range []struct {
		m   string
		s   int
		seg int64
	}{{"HEAD", 200, 0}, {"GET", 304, 0}, {"GET", 416, 0}, {"GET", 500, 0}} {
		r, er := hit(tc.m, tc.s, tc.seg, "198.51.100.9:1", "UA9")
		if er != nil && tc.s < 400 {
			t.Fatalf("%s/%d returned %v", tc.m, tc.s, er)
		}
		if er == nil && (r.Counted || r.Hits != before) {
			t.Fatalf("%s/%d counted: %+v", tc.m, tc.s, r)
		}
	}
	// Byte budget: file 4 bytes × max_hits 3 = 12 bytes.
	f2 := e.mustWrite("ai_1", "/server/four.txt", "1234")
	sh2, er := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f2.ID, MaxHits: 3, CreatedBy: "ai_1"})
	if er != nil || sh2.MaxTotalBytes != 12 {
		t.Fatalf("share2 = %+v (%v)", sh2, er)
	}
	b1, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh2.Token, Method: "GET", Status: 200, SegLen: 8, RemoteAddr: "203.0.113.7:1", UserAgent: "U"})
	if er != nil || b1.TransferredBytes != 8 || b1.Hits != 1 {
		t.Fatalf("budget first = %+v (%v)", b1, er)
	}
	// Same window: +5 would exceed 12 -> SV_SHR304 and no bytes counted.
	if _, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh2.Token, Method: "GET", Status: 200, SegLen: 5, RemoteAddr: "203.0.113.7:1", UserAgent: "U"}); er == nil || er.Code != "SV_SHR304" {
		t.Fatalf("budget overflow = %v, want SV_SHR304", er)
	}
	b3, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh2.Token, Method: "GET", Status: 200, SegLen: 4, RemoteAddr: "203.0.113.7:1", UserAgent: "U"})
	if er != nil || b3.TransferredBytes != 12 {
		t.Fatalf("budget fill = %+v (%v)", b3, er)
	}
	if _, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh2.Token, Method: "GET", Status: 200, SegLen: 1, RemoteAddr: "203.0.113.7:1", UserAgent: "U"}); er == nil || er.Code != "SV_SHR304" {
		t.Fatalf("budget exhausted = %v, want SV_SHR304", er)
	}
}

func TestShareXForwardedForTrustedProxyOnly(t *testing.T) {
	e := newTestEnv(t)
	e.putSettings(`{"share_max_hits":5}`)
	f := e.mustWrite("ai_1", "/server/a.txt", "0123456789")
	sh, er := e.svc.CreateShare(e.ctx, ShareCreateInput{FileID: f.ID, MaxHits: 5, CreatedBy: "ai_1"})
	if er != nil {
		t.Fatalf("CreateShare: %v", er)
	}
	// Default trust list is empty: X-Forwarded-For is ignored, so two
	// different XFF values from the same peer share the same (IP, UA) window.
	r1, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh.Token, Method: "GET", Status: 200, SegLen: 1,
		RemoteAddr: "10.0.0.1:5000", XForwardedFor: []string{"198.51.100.7"}, UserAgent: "UA"})
	if er != nil || r1.Hits != 1 {
		t.Fatalf("untrusted first = %+v (%v)", r1, er)
	}
	r2, er := e.svc.CountShareHit(e.ctx, ShareHitInput{Token: sh.Token, Method: "GET", Status: 200, SegLen: 1,
		RemoteAddr: "10.0.0.1:5000", XForwardedFor: []string{"198.51.100.8"}, UserAgent: "UA"})
	if er != nil || r2.Hits != 1 || r2.Counted {
		t.Fatalf("untrusted XFF must be ignored: %+v (%v)", r2, er)
	}
	// With 10.0.0.0/8 trusted, the XFF client IPs become distinct buckets.
	trust, err := platform.NewProxyTrust([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewProxyTrust: %v", err)
	}
	svc2, err := New(Options{Store: e.st, Clock: e.clock, Config: e.cfg, Trust: trust, IPHashSalt: bytes.Repeat([]byte{0x5a}, 32)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t1, er := svc2.CountShareHit(e.ctx, ShareHitInput{Token: sh.Token, Method: "GET", Status: 200, SegLen: 1,
		RemoteAddr: "10.0.0.1:5000", XForwardedFor: []string{"198.51.100.7"}, UserAgent: "UA"})
	if er != nil || t1.Hits != 2 || !t1.Counted {
		t.Fatalf("trusted XFF first = %+v (%v)", t1, er)
	}
	t2, er := svc2.CountShareHit(e.ctx, ShareHitInput{Token: sh.Token, Method: "GET", Status: 200, SegLen: 1,
		RemoteAddr: "10.0.0.1:5000", XForwardedFor: []string{"198.51.100.8"}, UserAgent: "UA"})
	if er != nil || t2.Hits != 3 || !t2.Counted {
		t.Fatalf("trusted XFF second = %+v (%v)", t2, er)
	}
	// Same trusted client again within the window does not count again.
	t3, er := svc2.CountShareHit(e.ctx, ShareHitInput{Token: sh.Token, Method: "GET", Status: 200, SegLen: 1,
		RemoteAddr: "10.0.0.1:5000", XForwardedFor: []string{"198.51.100.7"}, UserAgent: "UA"})
	if er != nil || t3.Hits != 3 || t3.Counted {
		t.Fatalf("trusted XFF repeat = %+v (%v)", t3, er)
	}
}

var _ = json.Marshal
var _ = os.Remove
