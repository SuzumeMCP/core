package files

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/store"
)

func (e *testEnv) grant(principalID, rules string) {
	e.t.Helper()
	if _, err := e.st.GetPrincipal(e.ctx, principalID); err != nil {
		now := e.clock.Now().Unix()
		if cerr := e.st.CreatePrincipal(e.ctx, store.Principal{
			ID: principalID, Kind: "ai", Name: principalID, Status: "active", CreatedAt: now, UpdatedAt: now,
		}); cerr != nil {
			e.t.Fatalf("CreatePrincipal: %v", cerr)
		}
	}
	etag := `"1"`
	if cur, gerr := e.st.GetPrincipalGrants(e.ctx, principalID); gerr == nil {
		etag = cur.ETag
	}
	_, changed, err := e.st.PutPrincipalGrants(e.ctx, store.PrincipalGrants{
		PrincipalID: principalID, RulesJSON: rules, UpdatedAt: e.clock.Now().Unix(),
	}, etag)
	if err != nil || !changed {
		e.t.Fatalf("PutPrincipalGrants: changed=%v err=%v", changed, err)
	}
}

func TestUploadMultipartFlow(t *testing.T) {
	e := newTestEnv(t)
	content := "hello world"
	up, er := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: int64(len(content)), SHA256: shaHex(content)})
	if er != nil {
		t.Fatalf("CreateUpload: %v", er)
	}
	if up.Status != "open" || up.ReservedBytes != 11 || up.NextPart != 1 {
		t.Fatalf("upload = %+v", up)
	}
	// Out of order part 2 first -> AP_UPL101.
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 2, ContentLength: 5, Body: strings.NewReader("world")}); er == nil || er.Code != "AP_UPL101" {
		t.Fatalf("out of order = %v, want AP_UPL101", er)
	}
	// Wrong offset -> AP_UPL101.
	badOff := int64(1)
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 1, Offset: &badOff, ContentLength: 6, Body: strings.NewReader("hello ")}); er == nil || er.Code != "AP_UPL101" {
		t.Fatalf("bad offset = %v, want AP_UPL101", er)
	}
	off0 := int64(0)
	v1, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 1, Offset: &off0, ContentLength: 6, Body: strings.NewReader("hello ")})
	if er != nil || v1.ReceivedBytes != 6 || v1.NextPart != 2 {
		t.Fatalf("part 1 = %+v (%v)", v1, er)
	}
	v2, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 2, ContentLength: 5, Body: strings.NewReader("world")})
	if er != nil || v2.ReceivedBytes != 11 || v2.NextPart != 3 {
		t.Fatalf("part 2 = %+v (%v)", v2, er)
	}
	// A third part exceeds declared_size -> AP_UPL101.
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 3, ContentLength: 1, Body: strings.NewReader("!")}); er == nil || er.Code != "AP_UPL101" {
		t.Fatalf("extra part = %v, want AP_UPL101", er)
	}
	res, er := e.svc.CompleteUpload(e.ctx, up.ID)
	if er != nil {
		t.Fatalf("CompleteUpload: %v", er)
	}
	if res.SHA256 != shaHex(content) || res.Size != 11 || res.Status != "completed" {
		t.Fatalf("result = %+v", res)
	}
	st, _ := e.svc.Stats(e.ctx)
	if st.BlobCount != 1 || st.BlobBytes != 11 || st.UploadReservedBytes != 0 || st.OpenUploadCount != 0 {
		t.Fatalf("stats after complete = %+v", st)
	}
	if _, err := os.Stat(filepath.Join(e.svc.uplDir, up.ID)); !os.IsNotExist(err) {
		t.Fatalf("upload temp dir was not removed: %v", err)
	}
	// Completing again is idempotent.
	again, er := e.svc.CompleteUpload(e.ctx, up.ID)
	if er != nil || again.SHA256 != res.SHA256 {
		t.Fatalf("idempotent complete = %+v (%v)", again, er)
	}
}

func TestUploadSHA256MismatchAndCleanup(t *testing.T) {
	e := newTestEnv(t)
	up, er := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: 5, SHA256: shaHex("abcde")})
	if er != nil {
		t.Fatalf("CreateUpload: %v", er)
	}
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 1, ContentLength: 5, Body: strings.NewReader("fghij")}); er != nil {
		t.Fatalf("PutUploadPart: %v", er)
	}
	if _, er := e.svc.CompleteUpload(e.ctx, up.ID); er == nil || er.Code != "AP_UPL401" {
		t.Fatalf("checksum mismatch = %v, want AP_UPL401", er)
	}
	got, er := e.svc.GetUpload(e.ctx, up.ID)
	if er != nil || got.Status != "aborted" {
		t.Fatalf("upload after mismatch = %+v (%v), want aborted", got, er)
	}
	if _, err := os.Stat(filepath.Join(e.svc.uplDir, up.ID)); !os.IsNotExist(err) {
		t.Fatalf("temp files were not removed after mismatch: %v", err)
	}
	st, _ := e.svc.Stats(e.ctx)
	if st.BlobCount != 0 || st.UploadReservedBytes != 0 {
		t.Fatalf("stats after mismatch = %+v", st)
	}
}

func TestUploadExpiryAndAbort(t *testing.T) {
	e := newTestEnv(t)
	up, er := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: 4})
	if er != nil {
		t.Fatalf("CreateUpload: %v", er)
	}
	e.clock.Advance(25 * time.Hour)
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 1, ContentLength: 4, Body: strings.NewReader("abcd")}); er == nil || er.Code != "AP_UPL302" {
		t.Fatalf("expired part = %v, want AP_UPL302", er)
	}
	got, _ := e.svc.GetUpload(e.ctx, up.ID)
	if got.Status != "expired" {
		t.Fatalf("status after expiry = %q", got.Status)
	}
	// Expired complete -> AP_UPL302 too.
	if _, er := e.svc.CompleteUpload(e.ctx, up.ID); er == nil || er.Code != "AP_UPL302" {
		t.Fatalf("expired complete = %v, want AP_UPL302", er)
	}
	// Abort releases reservation and removes temp files.
	up2, _ := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: 6})
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up2.ID, PartNo: 1, ContentLength: 2, Body: strings.NewReader("he")}); er != nil {
		t.Fatalf("part before abort: %v", er)
	}
	ab, er := e.svc.AbortUpload(e.ctx, up2.ID)
	if er != nil || ab.Status != "aborted" {
		t.Fatalf("AbortUpload = %+v (%v)", ab, er)
	}
	if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up2.ID, PartNo: 2, ContentLength: 1, Body: strings.NewReader("x")}); er == nil {
		t.Fatalf("put after abort should fail")
	}
	if _, err := os.Stat(filepath.Join(e.svc.uplDir, up2.ID)); !os.IsNotExist(err) {
		t.Fatalf("temp dir not removed after abort: %v", err)
	}
	if _, er := e.svc.CompleteUpload(e.ctx, up2.ID); er == nil || er.Code != "AP_UPL301" {
		t.Fatalf("complete after abort = %v, want AP_UPL301", er)
	}
}

func TestAppendPreservesCharsetBOMAndCRLF(t *testing.T) {
	e := newTestEnv(t)
	// UTF-8 BOM + CRLF.
	bomFile := append([]byte{0xEF, 0xBB, 0xBF}, []byte("あ\r\nい\r\n")...)
	f1, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/bom.txt", Content: bomFile})
	if er != nil {
		t.Fatalf("write bom: %v", er)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/bom.txt", Content: []byte("う\n"), Append: true, IfMatch: f1.ETag()}); er != nil {
		t.Fatalf("append bom: %v", er)
	}
	got := e.latestContent("/server/bom.txt")
	want := append([]byte{0xEF, 0xBB, 0xBF}, []byte("あ\r\nい\r\nう\r\n")...)
	if !bytes.Equal(got, want) {
		t.Fatalf("BOM/CRLF append = %q, want %q", got, want)
	}

	// CP932 (Shift-JIS) file appended with UTF-8 input stays CP932 + CRLF.
	sjis, cerr := cp932Encode("テスト\r\n")
	if cerr != nil {
		t.Fatalf("cp932Encode: %v", cerr)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/sjis.txt", Content: sjis}); er != nil {
		t.Fatalf("write sjis: %v", er)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/sjis.txt", Content: []byte("追加\n"), Append: true}); er != nil {
		t.Fatalf("append sjis: %v", er)
	}
	gotSJIS := e.latestContent("/server/sjis.txt")
	decoded, derr := cp932Decode(gotSJIS)
	if derr != nil || decoded != "テスト\r\n追加\r\n" {
		t.Fatalf("CP932 append = %q (%v), want テスト\\r\\n追加\\r\\n", decoded, derr)
	}
	if DetectCharset(gotSJIS) != CharsetCP932 {
		t.Fatalf("cp932 charset redetected as %s", DetectCharset(gotSJIS))
	}

	// UTF-16LE with BOM.
	u16 := append([]byte{0xFF, 0xFE}, encodeUTF16([]byte("A\r\n"), binary.LittleEndian)...)
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/u16.txt", Content: u16}); er != nil {
		t.Fatalf("write utf16: %v", er)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/u16.txt", Content: []byte("B\n"), Append: true}); er != nil {
		t.Fatalf("append utf16: %v", er)
	}
	gotU16 := e.latestContent("/server/u16.txt")
	text, derr := decodeTextToUTF8(gotU16, CharsetUTF16LE)
	if derr != nil || string(text) != "A\r\nB\r\n" {
		t.Fatalf("UTF-16 append = %q (%v)", text, derr)
	}

	// Size limit is checked before any read: an append over storage_max_bytes
	// is SV_FIL501 and creates no new version.
	e2 := newTestEnv(t)
	e2.putSettings(`{"storage_max_bytes":10}`)
	ff := e2.mustWrite("ai_1", "/server/lim.txt", "12345")
	if _, er := e2.svc.WriteFile(e2.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/lim.txt", Content: []byte("123456"), Append: true}); er == nil || er.Code != "SV_FIL501" {
		t.Fatalf("append over quota = %v, want SV_FIL501", er)
	}
	if f, _ := e2.svc.GetFile(e2.ctx, ff.ID); f.IsLatest != true {
		t.Fatalf("failed append changed latest: %+v", f)
	}
}

func (e *testEnv) latestContent(path string) []byte {
	e.t.Helper()
	norm, er := ValidatePath(path, PathInput{Mode: "posix"})
	if er != nil {
		e.t.Fatalf("ValidatePath: %v", er)
	}
	folder, name, _ := parentAndBase(norm)
	var id string
	txe := e.svc.withTx(e.ctx, func(tx *store.DomainTx) error {
		f, found, err := txFileOne(e.ctx, tx, sqlFileLatestByName, []any{folder, name})
		if err != nil || !found {
			return errCode("SV_FIL301", "missing")
		}
		id = f.ID
		return nil
	})
	if txe != nil {
		e.t.Fatalf("latestContent(%s): %v", path, txe)
	}
	data, _, re := e.svc.ReadFile(e.ctx, id, 0)
	if re != nil {
		e.t.Fatalf("ReadFile: %v", re)
	}
	return data
}

func TestSuzumeRefResolution(t *testing.T) {
	e := newTestEnv(t)
	f := e.mustWrite("ai_ref", "/server/data.txt", "0123456789")
	sha := f.BlobSHA256

	// Disallowed schemes are refused before any authorization lookup.
	for _, raw := range []string{"http://example.com/x", "https://example.com/x", "file:///etc/passwd", "ftp://host/x", "data:text/plain,x"} {
		if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{raw}}); er == nil || er.Code != "SV_REQ102" {
			t.Errorf("ref %q = %v, want SV_REQ102", raw, er)
		}
	}
	// command_run never expands $suzume_ref, even for a valid cas ref.
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "command_run", Refs: []string{"cas:" + sha}}); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("command_run ref = %v, want SV_REQ102", er)
	}
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "std.shell.exec", Refs: []string{"cas:" + sha}}); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("std.shell.exec ref = %v, want SV_REQ102", er)
	}
	if _, er := e.svc.ResolveRefJSON(e.ctx, "ai_ref", "command_run", []byte(`{"args":{"$suzume_ref":"cas:`+sha+`"}}`), 0); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("ResolveRefJSON command_run = %v, want SV_REQ102", er)
	}

	// Without a grant the default-deny policy rejects resolution (SV_AUT201).
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"cas:" + sha}}); er == nil || er.Code != "SV_AUT201" {
		t.Fatalf("cas ref without grant = %v, want SV_AUT201", er)
	}
	// Granting server_file.read under /server/** allows the cas ref.
	e.grant("ai_ref", `[{"resource":"server_file.read","pattern":"/server/**","effect":"allow"}]`)
	res, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"cas:" + sha}})
	if er != nil || len(res) != 1 || res[0].Scheme != "cas" || res[0].Size != 10 || res[0].SHA256 != sha {
		t.Fatalf("cas ref = %+v (%v)", res, er)
	}
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"cas:" + strings.Repeat("0", 64)}}); er == nil || er.Code != "SV_FIL301" {
		t.Fatalf("missing blob ref = %v, want SV_FIL301", er)
	}
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"cas:notahash"}}); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("bad cas ref = %v, want SV_REQ102", er)
	}

	// node:// refs re-evaluate the caller's grants for the target node path.
	e.seedNode("node_r", nil)
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"node://node_r/c/work/a.txt"}}); er == nil || er.Code != "SV_AUT201" {
		t.Fatalf("node ref without node grant = %v, want SV_AUT201", er)
	}
	e.grant("ai_ref", `[{"resource":"server_file.read","pattern":"/server/**","effect":"allow"},{"resource":"node_file.read","pattern":"/nodes/node_r/**","effect":"allow"}]`)
	nres, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"node://node_r/c/work/a.txt"}})
	if er != nil || len(nres) != 1 || nres[0].NodeID != "node_r" || nres[0].Path != "/c/work/a.txt" || nres[0].FullPath != "/nodes/node_r/c/work/a.txt" {
		t.Fatalf("node ref = %+v (%v)", nres, er)
	}
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"node://node_missing/c/a"}}); er == nil || er.Code != "SV_FIL301" {
		t.Fatalf("unknown node ref = %v, want SV_FIL301", er)
	}
	// A stop for the operation rejects resolution even with grants.
	if err := e.st.StopCreate(e.ctx, store.Stop{
		ID: "stop_ref", Scope: store.StopScopeOperation, TargetID: "file_write", Reason: "freeze",
		CreatedAt: e.clock.Now().Unix(), CreatedBy: "owner",
	}); err != nil {
		t.Fatalf("StopCreate: %v", err)
	}
	if _, er := e.svc.ResolveRefs(e.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"cas:" + sha}}); er == nil {
		t.Fatalf("ref with active stop should be denied")
	}

	// Total size limit across refs.
	e2 := newTestEnv(t)
	e2.grant("ai_ref", `[{"resource":"server_file.read","pattern":"/server/**","effect":"allow"}]`)
	fa := e2.mustWrite("ai_ref", "/server/a.bin", "0123456789")
	fb := e2.mustWrite("ai_ref", "/server/b.bin", "abcdefghij")
	if _, er := e2.svc.ResolveRefs(e2.ctx, RefResolveInput{PrincipalID: "ai_ref", Operation: "file_write", Refs: []string{"cas:" + fa.BlobSHA256, "cas:" + fb.BlobSHA256}, MaxTotalBytes: 15}); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("total size limit = %v, want SV_REQ102", er)
	}
	// Cycle and nesting depth limits in ResolveRefJSON.
	cyc := `{"$suzume_ref":"cas:` + fa.BlobSHA256 + `","nested":{"$suzume_ref":"cas:` + fa.BlobSHA256 + `"}}`
	if _, er := e2.svc.ResolveRefJSON(e2.ctx, "ai_ref", "file_write", []byte(cyc), 0); er == nil || er.Code != "SV_REQ102" || !strings.Contains(er.Detail, "cyclic") {
		t.Fatalf("cyclic ref = %v, want cyclic SV_REQ102", er)
	}
	deep := `{"$suzume_ref":"cas:` + fa.BlobSHA256 + `"}`
	for i := 0; i < maxRefDepth+1; i++ {
		deep = `{"x":` + deep + `}`
	}
	if _, er := e2.svc.ResolveRefJSON(e2.ctx, "ai_ref", "file_write", []byte(deep), 0); er == nil || er.Code != "SV_REQ102" {
		t.Fatalf("deep ref = %v, want SV_REQ102", er)
	}
}

func makeZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestArchiveExtractSearchProbe(t *testing.T) {
	e := newTestEnv(t)
	e.mustWrite("ai_1", "/server/docs/alpha.txt", "alpha\nline2\n")
	e.mustWrite("ai_1", "/server/docs/beta.txt", "bravo")
	// Search.
	hits, er := e.svc.Search(e.ctx, SearchInput{Query: "alpha"})
	if er != nil || len(hits) != 1 || hits[0].Name != "alpha.txt" {
		t.Fatalf("Search = %+v (%v)", hits, er)
	}
	// Probe text.
	fa := hits[0]
	pr, er := e.svc.Probe(e.ctx, fa.BlobSHA256)
	if er != nil || pr.Kind != "text" || pr.LineCount == nil || *pr.LineCount != 2 || pr.Charset != "utf-8" {
		t.Fatalf("Probe text = %+v (%v)", pr, er)
	}
	// Probe image (2x3 PNG).
	img := image.NewRGBA(image.Rect(0, 0, 2, 3))
	var pbuf bytes.Buffer
	if err := png.Encode(&pbuf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	fpng, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/pic.png", Content: pbuf.Bytes()})
	if er != nil {
		t.Fatalf("write png: %v", er)
	}
	pi, er := e.svc.Probe(e.ctx, fpng.BlobSHA256)
	if er != nil || pi.Kind != "image" || pi.Width != 2 || pi.Height != 3 || pi.Format != "png" {
		t.Fatalf("Probe png = %+v (%v)", pi, er)
	}
	// Probe media needs ffprobe -> SV_FIL901.
	fmp3, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/song.mp3", Content: []byte("ID3fake")})
	if er != nil {
		t.Fatalf("write mp3: %v", er)
	}
	if _, er := e.svc.Probe(e.ctx, fmp3.BlobSHA256); er == nil || er.Code != "SV_FIL901" {
		t.Fatalf("Probe mp3 = %v, want SV_FIL901", er)
	}

	// Archive /server/docs, then extract into /server/extracted.
	ar, er := e.svc.Archive(e.ctx, ArchiveInput{PrincipalID: "ai_1", Paths: []string{"/server/docs"}})
	if er != nil || ar.Entries != 2 || ar.Size == 0 || !validSHA256Hex(ar.SHA256) {
		t.Fatalf("Archive = %+v (%v)", ar, er)
	}
	ex, er := e.svc.Extract(e.ctx, ExtractInput{PrincipalID: "ai_1", SHA256: ar.SHA256})
	if er != nil || len(ex.Files) != 2 || ex.TotalBytes != int64(len("alpha\nline2\n")+len("bravo")) {
		t.Fatalf("Extract = %+v (%v)", ex, er)
	}
	byName := map[string]File{}
	for _, f := range ex.Files {
		byName[f.Name] = f
	}
	if f, ok := byName["alpha.txt"]; !ok || f.Path != "/server/extracted/docs/alpha.txt" {
		t.Fatalf("extracted alpha = %+v (%v)", f, ok)
	}
	if data := e.latestContent("/server/extracted/docs/alpha.txt"); string(data) != "alpha\nline2\n" {
		t.Fatalf("extracted alpha content = %q", data)
	}
	if data := e.latestContent("/server/extracted/docs/beta.txt"); string(data) != "bravo" {
		t.Fatalf("extracted beta content = %q", data)
	}

	// Zip Slip entries are rejected SV_FIL103.
	for _, name := range []string{"../evil.txt", "/abs.txt", "C:/evil.txt", "a/../../evil.txt", `..\evil.txt`} {
		z := makeZip(t, map[string]string{name: "x"})
		fz, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/slip.zip", Content: z})
		if er != nil {
			t.Fatalf("write slip zip: %v", er)
		}
		if _, er := e.svc.Extract(e.ctx, ExtractInput{PrincipalID: "ai_1", SHA256: fz.BlobSHA256, Folder: "/server/slipout"}); er == nil || er.Code != "SV_FIL103" {
			t.Errorf("zip slip %q = %v, want SV_FIL103", name, er)
		}
	}
	// Symlink entry is rejected SV_FIL103.
	var sbuf bytes.Buffer
	szw := zip.NewWriter(&sbuf)
	fh := &zip.FileHeader{Name: "link"}
	fh.SetMode(os.ModeSymlink | 0o777)
	sw, err := szw.CreateHeader(fh)
	if err != nil {
		t.Fatalf("CreateHeader: %v", err)
	}
	_, _ = sw.Write([]byte("target"))
	_ = szw.Close()
	fsy, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/symlink.zip", Content: sbuf.Bytes()})
	if er != nil {
		t.Fatalf("write symlink zip: %v", er)
	}
	if _, er := e.svc.Extract(e.ctx, ExtractInput{PrincipalID: "ai_1", SHA256: fsy.BlobSHA256, Folder: "/server/symout"}); er == nil || er.Code != "SV_FIL103" {
		t.Fatalf("symlink zip = %v, want SV_FIL103", er)
	}
	// Zip Bomb: 1 MiB of 'A' deflates to a tiny entry with a ratio > 100.
	var bbuf bytes.Buffer
	bzw := zip.NewWriter(&bbuf)
	bw, _ := bzw.Create("bomb.txt")
	_, _ = bw.Write(bytes.Repeat([]byte("A"), 1<<20))
	_ = bzw.Close()
	fbomb, er := e.svc.WriteFile(e.ctx, WriteInput{PrincipalID: "ai_1", Path: "/server/bomb.zip", Content: bbuf.Bytes()})
	if er != nil {
		t.Fatalf("write bomb zip: %v", er)
	}
	if _, er := e.svc.Extract(e.ctx, ExtractInput{PrincipalID: "ai_1", SHA256: fbomb.BlobSHA256, Folder: "/server/bombout"}); er == nil || er.Code != "SV_FIL103" {
		t.Fatalf("zip bomb = %v, want SV_FIL103", er)
	}
	// Nothing was written for the rejected archives.
	if list, _ := e.svc.Search(e.ctx, SearchInput{Folder: "/server/slipout"}); len(list) != 0 {
		t.Fatalf("zip slip wrote files: %+v", list)
	}
	if list, _ := e.svc.Search(e.ctx, SearchInput{Folder: "/server/bombout"}); len(list) != 0 {
		t.Fatalf("zip bomb wrote files: %+v", list)
	}
}

func TestScreenshotAreaDedicatedQuotaAndLRU(t *testing.T) {
	e := newTestEnv(t)
	e.putSettings(`{"screenshot_max_count":2,"screenshot_ttl_sec":60,"storage_max_bytes":1000000}`)
	s1, er := e.svc.SaveScreenshot(e.ctx, "node_s", "shot1.png", []byte("AAA"))
	if er != nil {
		t.Fatalf("SaveScreenshot 1: %v", er)
	}
	e.clock.Advance(time.Second)
	if _, er := e.svc.SaveScreenshot(e.ctx, "node_s", "shot2.png", []byte("BBBB")); er != nil {
		t.Fatalf("SaveScreenshot 2: %v", er)
	}
	e.clock.Advance(time.Second)
	if _, er := e.svc.SaveScreenshot(e.ctx, "node_s", "shot3.png", []byte("CCCCC")); er != nil {
		t.Fatalf("SaveScreenshot 3: %v", er)
	}
	list, er := e.svc.ScreenshotList(e.ctx)
	if er != nil || len(list) != 2 {
		t.Fatalf("after LRU = %d (%v), want 2", len(list), er)
	}
	names := map[string]bool{}
	for _, m := range list {
		names[m.Name] = true
		if m.SHA256 == s1.SHA256 {
			t.Fatalf("oldest screenshot should have been evicted")
		}
	}
	if !names["shot2.png"] || !names["shot3.png"] {
		t.Fatalf("LRU kept %v, want shot2+shot3", names)
	}
	// Dedicated quota: the normal storage quota is untouched.
	st, _ := e.svc.Stats(e.ctx)
	if st.BlobBytes != 0 || st.StorageUsedBytes != 0 || st.ScreenshotCount != 2 || st.ScreenshotBytes != 9 {
		t.Fatalf("stats after screenshots = %+v", st)
	}
	// Touch shot2 so shot3 becomes the LRU victim on the next save.
	e.clock.Advance(time.Second)
	if er := e.svc.TouchScreenshot("node_s", s1.SHA256); er != nil {
		// shot1 was evicted; touching it fails.
	} else {
		t.Fatalf("touch of evicted screenshot should fail")
	}
	list, _ = e.svc.ScreenshotList(e.ctx)
	var shot2SHA string
	for _, m := range list {
		if m.Name == "shot2.png" {
			shot2SHA = m.SHA256
		}
	}
	if er := e.svc.TouchScreenshot("node_s", shot2SHA); er != nil {
		t.Fatalf("TouchScreenshot: %v", er)
	}
	e.clock.Advance(time.Second)
	if _, er := e.svc.SaveScreenshot(e.ctx, "node_s", "shot4.png", []byte("DDDD")); er != nil {
		t.Fatalf("SaveScreenshot 4: %v", er)
	}
	list, _ = e.svc.ScreenshotList(e.ctx)
	names = map[string]bool{}
	for _, m := range list {
		names[m.Name] = true
	}
	if len(list) != 2 || !names["shot2.png"] || !names["shot4.png"] {
		t.Fatalf("after touch LRU = %v", names)
	}
	// TTL sweep removes everything older than 60 seconds.
	e.clock.Advance(61 * time.Second)
	e.svc.PruneScreenshots(e.ctx)
	if list, _ = e.svc.ScreenshotList(e.ctx); len(list) != 0 {
		t.Fatalf("TTL sweep left %d screenshots", len(list))
	}
	// Path traversal in the screenshot name is rejected.
	if _, er := e.svc.SaveScreenshot(e.ctx, "node_s", "../evil.png", []byte("x")); er == nil || er.Code != "SV_FIL101" {
		t.Fatalf("traversal screenshot = %v, want SV_FIL101", er)
	}
	// Dedicated byte quota.
	svc2, err := New(Options{Store: e.st, Clock: e.clock, Config: e.cfg, ScreenshotMaxBytes: 4, IPHashSalt: []byte("salt")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, er := svc2.SaveScreenshot(e.ctx, "node_s", "big.png", []byte("12345")); er == nil || er.Code != "SV_FIL501" {
		t.Fatalf("screenshot byte quota = %v, want SV_FIL501", er)
	}
}

var _ = context.Background
