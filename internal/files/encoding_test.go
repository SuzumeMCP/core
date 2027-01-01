package files

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

func cp932Bytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := cp932Encode(s)
	if err != nil {
		t.Fatalf("cp932Encode(%q): %v", s, err)
	}
	return b
}

func utf16Bytes(s string, order binary.ByteOrder, bom []byte) []byte {
	u := utf16.Encode([]rune(s))
	out := append([]byte(nil), bom...)
	for _, v := range u {
		var pair [2]byte
		order.PutUint16(pair[:], v)
		out = append(out, pair[0], pair[1])
	}
	return out
}

func TestParseContentEncoding(t *testing.T) {
	ok := map[string]ContentEncoding{
		"":           EncodingDefault,
		"utf8":       EncodingUTF8,
		"UTF-8":      EncodingUTF8,
		"utf8_bom":   EncodingUTF8BOM,
		"utf16le":    EncodingUTF16LE,
		"utf16be":    EncodingUTF16BE,
		"cp932":      EncodingCP932,
		"shift_jis":  EncodingCP932,
		"Shift_JIS ": EncodingCP932,
		"base64":     EncodingBase64,
	}
	for in, want := range ok {
		got, e := ParseContentEncoding(in)
		if e != nil || got != want {
			t.Fatalf("ParseContentEncoding(%q) = %q, %v; want %q", in, got, e, want)
		}
	}
	for _, bad := range []string{"latin1", "euc-jp", "utf32", "ascii", "utf-9"} {
		if _, e := ParseContentEncoding(bad); e == nil || e.Code != "NP_ENC401" || e.HTTPStatus != 415 {
			t.Fatalf("ParseContentEncoding(%q) = %v, want NP_ENC401/415", bad, e)
		}
	}
}

func TestContentEncodingRoundTrip(t *testing.T) {
	text := "こんにちは world\r\n2行目\n"
	cases := []struct {
		enc     ContentEncoding
		encoded []byte
	}{
		{EncodingUTF8, []byte(text)},
		{EncodingUTF8BOM, append([]byte{0xEF, 0xBB, 0xBF}, []byte(text)...)},
		{EncodingUTF16LE, utf16Bytes(text, binary.LittleEndian, []byte{0xFF, 0xFE})},
		{EncodingUTF16BE, utf16Bytes(text, binary.BigEndian, []byte{0xFE, 0xFF})},
		{EncodingCP932, cp932Bytes(t, text)},
		{EncodingShiftJIS, cp932Bytes(t, text)},
	}
	for _, tc := range cases {
		// Encode from UTF-8 text into the charset.
		got, e := EncodeContentFromText([]byte(text), tc.enc)
		if e != nil {
			t.Fatalf("EncodeContentFromText(%s): %v", tc.enc, e)
		}
		if !bytes.Equal(got, tc.encoded) {
			t.Fatalf("EncodeContentFromText(%s) = %x, want %x", tc.enc, got, tc.encoded)
		}
		// Decode the charset bytes back to UTF-8 text.
		back, de := DecodeContentToText(tc.encoded, tc.enc)
		if de != nil {
			t.Fatalf("DecodeContentToText(%s): %v", tc.enc, de)
		}
		if string(back) != text {
			t.Fatalf("DecodeContentToText(%s) = %q, want %q", tc.enc, back, text)
		}
	}
	// shift_jis is an alias of cp932: both decode the same bytes.
	if a, e1 := ParseContentEncoding("shift_jis"); e1 != nil || a != EncodingCP932 {
		t.Fatalf("shift_jis alias = %q %v", a, e1)
	}
}

func TestContentEncodingStrictFailures(t *testing.T) {
	// Invalid UTF-8 bytes under utf8 -> NP_ENC402.
	if _, e := DecodeContentToText([]byte{0x82, 0xA0, 0xFF}, EncodingUTF8); e == nil || e.Code != "NP_ENC402" || e.HTTPStatus != 422 {
		t.Fatalf("invalid utf8 = %v, want NP_ENC402/422", e)
	}
	// CP932 bytes under utf8 -> NP_ENC402 (not silently replaced).
	if _, e := DecodeContentToText(cp932Bytes(t, "あいう"), EncodingUTF8); e == nil || e.Code != "NP_ENC402" {
		t.Fatalf("cp932 bytes as utf8 = %v, want NP_ENC402", e)
	}
	// Invalid CP932 bytes -> NP_ENC402.
	if _, e := DecodeContentToText([]byte{0x81, 0x00}, EncodingCP932); e == nil || e.Code != "NP_ENC402" {
		t.Fatalf("invalid cp932 = %v, want NP_ENC402", e)
	}
	// Odd byte count / unpaired surrogate in UTF-16 -> NP_ENC402.
	if _, e := DecodeContentToText([]byte{0x41, 0x00, 0x42}, EncodingUTF16LE); e == nil || e.Code != "NP_ENC402" {
		t.Fatalf("odd utf16le = %v, want NP_ENC402", e)
	}
	if _, e := DecodeContentToText([]byte{0x00, 0xD8, 0x41, 0x00}, EncodingUTF16LE); e == nil || e.Code != "NP_ENC402" {
		t.Fatalf("unpaired surrogate = %v, want NP_ENC402", e)
	}
	// A rune that CP932 cannot represent -> NP_ENC402 on encode.
	if _, e := EncodeContentFromText([]byte("emoji 😀"), EncodingCP932); e == nil || e.Code != "NP_ENC402" {
		t.Fatalf("emoji cp932 = %v, want NP_ENC402", e)
	}
	// Base64 text is not a text charset for conversion.
	if _, e := DecodeContentToText([]byte("aGk="), EncodingBase64); e == nil || e.Code != "NP_ENC401" {
		t.Fatalf("decode as base64 = %v, want NP_ENC401", e)
	}
	if _, e := EncodeContentFromText([]byte("hi"), EncodingBase64); e == nil || e.Code != "NP_ENC401" {
		t.Fatalf("encode as base64 = %v, want NP_ENC401", e)
	}
}

func TestDecodeContentBytesBase64(t *testing.T) {
	// base64 content is decoded to raw bytes; invalid base64 is NP_ENC402.
	raw := []byte{0x00, 0xFF, 0x10, 0x80, 'a', '\n'}
	got, ce := DecodeContentBytes("AP8QgGEK", EncodingBase64)
	if ce != nil || !bytes.Equal(got, raw) {
		t.Fatalf("base64 decode = %x, %v; want %x", got, ce, raw)
	}
	// Whitespace is ignored, unpadded input is accepted.
	if got, ce := DecodeContentBytes("AP8Q\ngGEK", EncodingBase64); ce != nil || !bytes.Equal(got, raw) {
		t.Fatalf("base64 with whitespace = %x %v", got, ce)
	}
	if got, ce := DecodeContentBytes("aGk", EncodingBase64); ce != nil || string(got) != "hi" {
		t.Fatalf("unpadded base64 = %x %v", got, ce)
	}
	if _, ce := DecodeContentBytes("!!!not-base64!!!", EncodingBase64); ce == nil || ce.Code != "NP_ENC402" {
		t.Fatalf("invalid base64 = %v, want NP_ENC402", ce)
	}
	// Text encodings turn the UTF-8 content into that charset's bytes.
	if got, ce := DecodeContentBytes("あ", EncodingCP932); ce != nil || !bytes.Equal(got, cp932Bytes(t, "あ")) {
		t.Fatalf("cp932 write bytes = %x %v", got, ce)
	}
	if _, ce := DecodeContentBytes("😀", EncodingCP932); ce == nil || ce.Code != "NP_ENC402" {
		t.Fatalf("cp932 unrepresentable = %v, want NP_ENC402", ce)
	}
	// Default keeps the bytes unchanged.
	if got, ce := DecodeContentBytes("plain", EncodingDefault); ce != nil || string(got) != "plain" {
		t.Fatalf("default write bytes = %q %v", got, ce)
	}
}

func TestSliceLinesBoundaries(t *testing.T) {
	text := []byte("line1\nline2\nline3\n")
	// line_start=1, no count -> whole text.
	ls := SliceLines(text, 1, 0, false)
	if string(ls.Content) != "line1\nline2\nline3\n" || ls.LineCount != 3 || ls.Total != 3 || !ls.EOF {
		t.Fatalf("start=1 all = %+v", ls)
	}
	// line_start=1, line_count=1 -> first line with its newline.
	ls = SliceLines(text, 1, 1, true)
	if string(ls.Content) != "line1\n" || ls.LineCount != 1 || ls.EOF {
		t.Fatalf("start=1 count=1 = %+v", ls)
	}
	// last line (line_start=3).
	ls = SliceLines(text, 3, 1, true)
	if string(ls.Content) != "line3\n" || ls.LineCount != 1 || !ls.EOF || ls.Total != 3 {
		t.Fatalf("last line = %+v", ls)
	}
	// last line with a larger count is clamped to the end.
	ls = SliceLines(text, 2, 10, true)
	if string(ls.Content) != "line2\nline3\n" || ls.LineCount != 2 || !ls.EOF {
		t.Fatalf("last two lines = %+v", ls)
	}
	// out of range -> empty content, no lines, EOF.
	ls = SliceLines(text, 4, 1, true)
	if len(ls.Content) != 0 || ls.LineCount != 0 || !ls.EOF || ls.Total != 3 {
		t.Fatalf("out of range = %+v", ls)
	}
	// without a trailing newline the last line still counts.
	ls = SliceLines([]byte("a\nb"), 2, 1, true)
	if string(ls.Content) != "b" || ls.LineCount != 1 || !ls.EOF || ls.Total != 2 {
		t.Fatalf("no trailing newline = %+v", ls)
	}
	// empty text.
	ls = SliceLines(nil, 1, 1, true)
	if len(ls.Content) != 0 || ls.LineCount != 0 || !ls.EOF || ls.Total != 0 {
		t.Fatalf("empty = %+v", ls)
	}
	// CRLF lines keep their "\r\n".
	ls = SliceLines([]byte("a\r\nb\r\n"), 1, 1, true)
	if string(ls.Content) != "a\r\n" {
		t.Fatalf("crlf = %q", ls.Content)
	}
}

func TestMimeAllowed(t *testing.T) {
	cases := []struct {
		patterns []string
		mime     string
		want     bool
	}{
		{nil, "image/png", true},
		{[]string{}, "application/octet-stream", true},
		{[]string{"*/*"}, "anything/at-all", true},
		{[]string{"text/*"}, "text/plain; charset=utf-8", true},
		{[]string{"text/*"}, "image/png", false},
		{[]string{"IMAGE/PNG"}, "image/png", true},
		{[]string{"image/png"}, "image/png; charset=binary", true},
		{[]string{"image/png"}, "image/jpeg", false},
		{[]string{"text/*", "image/*"}, "image/gif", true},
		{[]string{"text/*"}, "", false},
		{[]string{"text/*"}, "garbage", false},
	}
	for _, tc := range cases {
		if got := MimeAllowed(tc.patterns, tc.mime); got != tc.want {
			t.Fatalf("MimeAllowed(%v, %q) = %v, want %v", tc.patterns, tc.mime, got, tc.want)
		}
	}
}

func TestParseAllowedMime(t *testing.T) {
	if p, ok := ParseAllowedMime(""); !ok || len(p) != 0 {
		t.Fatalf("empty = %v %v", p, ok)
	}
	if p, ok := ParseAllowedMime(`["text/*","image/png"]`); !ok || len(p) != 2 || p[0] != "text/*" {
		t.Fatalf("valid = %v %v", p, ok)
	}
	if _, ok := ParseAllowedMime(`not-json`); ok {
		t.Fatal("invalid JSON must fail closed")
	}
}

func TestMimeSnifferAcrossChunks(t *testing.T) {
	s := &mimeSniffer{validUTF8: true}
	txt := []byte("日本語のテキストです")
	// Split a multi-byte rune across chunks.
	if _, err := s.Write(txt[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(txt[2:]); err != nil {
		t.Fatal(err)
	}
	if got := s.mimeType(); got != "text/plain; charset=utf-8" {
		t.Fatalf("text mime = %q", got)
	}
	bin := &mimeSniffer{validUTF8: true}
	_, _ = bin.Write([]byte{0x89, 'P', 'N', 'G', 0x00})
	if got := bin.mimeType(); got != "application/octet-stream" {
		t.Fatalf("binary mime = %q", got)
	}
	bad := &mimeSniffer{validUTF8: true}
	_, _ = bad.Write([]byte("abc\xff"))
	if got := bad.mimeType(); got != "application/octet-stream" {
		t.Fatalf("invalid utf8 mime = %q", got)
	}
}

// TestAllowedMimeServerWrites covers settings.allowed_mime on /server writes:
// a disallowed MIME type is 415 SV_FIL104 and an allowed one passes.
func TestAllowedMimeServerWrites(t *testing.T) {
	e := newTestEnv(t)
	e.putSettings(`{"allowed_mime":["text/*","image/png"]}`)

	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/note.txt", Content: []byte("hello"),
	}); er != nil {
		t.Fatalf("allowed text write: %v", er)
	}
	// A binary payload (detected application/octet-stream) is refused.
	bin := []byte{0x89, 'P', 'N', 'G', 0x00, 0xFF}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/blob.bin", Content: bin,
	}); er == nil || er.Code != "SV_FIL104" || er.HTTPStatus != 415 {
		t.Fatalf("disallowed write = %v, want SV_FIL104/415", er)
	}
	// Explicit mime_type overrides are checked too.
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/note.html", Content: []byte("<p>hi</p>"), MimeType: "application/x-msdownload",
	}); er == nil || er.Code != "SV_FIL104" {
		t.Fatalf("disallowed override = %v, want SV_FIL104", er)
	}
	// image/png is on the list.
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/pic.png", Content: bin,
	}); er != nil {
		t.Fatalf("allowed image write: %v", er)
	}
	// Append on a file whose MIME is allowed passes; after narrowing the list
	// the same append is refused.
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/note.txt", Content: []byte(" more"), Append: true,
	}); er != nil {
		t.Fatalf("allowed append: %v", er)
	}
	e.putSettings(`{"allowed_mime":["image/*"]}`)
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/note.txt", Content: []byte(" again"), Append: true,
	}); er == nil || er.Code != "SV_FIL104" {
		t.Fatalf("disallowed append = %v, want SV_FIL104", er)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/note.txt", Content: []byte("new"),
	}); er == nil || er.Code != "SV_FIL104" || er.HTTPStatus != 415 {
		t.Fatalf("disallowed overwrite = %v, want SV_FIL104/415", er)
	}
	// The refused writes did not create files.
	if _, found, er := e.svc.LatestByPath(e.ctx, "/server/docs/blob.bin"); er != nil || found {
		t.Fatalf("refused file exists: found=%v err=%v", found, er)
	}
}

// TestAllowedMimeMountWrites covers the node mount allowed_mime list
// (node_mounts.allowed_mime): a disallowed MIME type is SV_FIL104 before the
// later-release NP_OPS709 write dispatch.
func TestAllowedMimeMountWrites(t *testing.T) {
	e := newTestEnv(t)
	e.seedNode("node_am", []store.NodeMount{
		{Mount: "/docs", PathStyle: "posix", CaseSensitive: true, Access: "rw", SupportsIfMatch: true, AllowedMime: `["text/*"]`},
		{Mount: "/all", PathStyle: "posix", CaseSensitive: true, Access: "rw", SupportsIfMatch: true, AllowedMime: `["*/*"]`},
	})
	res, er := e.svc.ResolveMount(e.ctx, "/nodes/node_am/docs/a.txt")
	if er != nil {
		t.Fatalf("ResolveMount: %v", er)
	}
	if ce := CheckMountMime(res, "text/plain; charset=utf-8"); ce != nil {
		t.Fatalf("allowed mount mime: %v", ce)
	}
	if ce := CheckMountMime(res, "application/octet-stream"); ce == nil || ce.Code != "SV_FIL104" || ce.HTTPStatus != 415 {
		t.Fatalf("disallowed mount mime = %v, want SV_FIL104/415", ce)
	}
	// WriteFile on the restricted mount: allowed passes to the existing
	// NP_OPS709 dispatch, disallowed is SV_FIL104.
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "p", Path: "/nodes/node_am/docs/a.txt", Content: []byte("hello"),
	}); er == nil || er.Code != "NP_OPS709" {
		t.Fatalf("allowed node write = %v, want NP_OPS709", er)
	}
	if _, er := e.svc.WriteFile(e.ctx, WriteInput{
		PrincipalID: "p", Path: "/nodes/node_am/docs/a.bin", Content: []byte{0x00, 0xFF, 0x01},
	}); er == nil || er.Code != "SV_FIL104" {
		t.Fatalf("disallowed node write = %v, want SV_FIL104", er)
	}
	res2, er := e.svc.ResolveMount(e.ctx, "/nodes/node_am/all/a.bin")
	if er != nil {
		t.Fatalf("ResolveMount /all: %v", er)
	}
	if ce := CheckMountMime(res2, "application/octet-stream"); ce != nil {
		t.Fatalf("wildcard mount mime: %v", ce)
	}
	// A broken allow-list fails closed.
	broken := res
	broken.Mount.AllowedMime = "{not json"
	if ce := CheckMountMime(broken, "text/plain"); ce == nil || ce.Code != "SV_FIL104" {
		t.Fatalf("broken allow-list = %v, want SV_FIL104", ce)
	}
}

// TestAllowedMimeUploadCompletion covers settings.allowed_mime at
// /api/v0/uploads completion time.
func TestAllowedMimeUploadCompletion(t *testing.T) {
	e := newTestEnv(t)
	e.putSettings(`{"allowed_mime":["text/*"]}`)
	upload := func(content string) (UploadCompleteResult, *errors.Error) {
		t.Helper()
		up, er := e.svc.CreateUpload(e.ctx, UploadCreateInput{PrincipalID: "ai_u", DeclaredSize: int64(len(content))})
		if er != nil {
			t.Fatalf("CreateUpload: %v", er)
		}
		if _, er := e.svc.PutUploadPart(e.ctx, UploadPartInput{UploadID: up.ID, PartNo: 1, ContentLength: int64(len(content)), Body: strings.NewReader(content)}); er != nil {
			t.Fatalf("PutUploadPart: %v", er)
		}
		return e.svc.CompleteUpload(e.ctx, up.ID)
	}
	// UTF-8 text upload passes.
	if res, err := upload("hello upload"); err != nil || res.Status != "completed" {
		t.Fatalf("text upload = %+v (%v)", res, err)
	}
	// Binary upload is refused with SV_FIL104 and the upload is aborted.
	binContent := string([]byte{0x89, 'P', 'N', 'G', 0x00, 0xFF})
	if _, err := upload(binContent); err == nil || err.Code != "SV_FIL104" || err.HTTPStatus != 415 {
		t.Fatalf("binary upload = %v, want SV_FIL104/415", err)
	}
	// The refused upload is aborted (no reservation left behind).
	st, _ := e.svc.Stats(e.ctx)
	if st.OpenUploadCount != 0 || st.UploadReservedBytes != 0 {
		t.Fatalf("stats after SV_FIL104 = %+v, want no open uploads", st)
	}
	list, le := e.svc.ListUploads(e.ctx, "aborted")
	if le != nil || len(list) != 1 {
		t.Fatalf("aborted uploads = %+v (%v), want 1", list, le)
	}
	if st.BlobCount != 1 {
		t.Fatalf("blob count after refused upload = %d, want 1 (only the text upload)", st.BlobCount)
	}
}
