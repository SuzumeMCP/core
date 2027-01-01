package mcpentry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/jobs"
)

// prd1Read calls file_read and decodes the tool result JSON.
func prd1Read(t *testing.T, e *mcpEnv, args map[string]any) map[string]any {
	t.Helper()
	rec, env := e.modernCall("ai_1", "file_read", args, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("file_read %v: %d %s", args, rec.Code, rec.Body.String())
	}
	var out map[string]any
	parseToolJSON(t, env, &out)
	return out
}

// prd1Seed writes raw bytes directly through the files domain.
func prd1Seed(t *testing.T, e *mcpEnv, path string, content []byte, mime string) {
	t.Helper()
	if _, fe := e.core.Files().WriteFile(e.ctx, files.WriteInput{
		PrincipalID: "ai_1", Path: path, Content: content, MimeType: mime,
		Mode: "posix", CaseSensitive: true,
	}); fe != nil {
		t.Fatalf("seed %s: %v", path, fe)
	}
}

// TestFileReadLineSlicing covers PR-D1 line_start/line_count boundaries and the
// exclusivity with offset/length (400 SV_REQ102).
func TestFileReadLineSlicing(t *testing.T) {
	e := newMCPEnv(t)
	prd1Seed(t, e, "/server/docs/lines.txt", []byte("l1\nl2\nl3\n"), "text/plain; charset=utf-8")
	prd1Seed(t, e, "/server/docs/noeol.txt", []byte("a\nb"), "text/plain; charset=utf-8")

	// line_start=1 with no count -> the whole file.
	out := prd1Read(t, e, map[string]any{"path": "/server/docs/lines.txt", "line_start": 1})
	if out["content"] != "l1\nl2\nl3\n" || out["line_start"] != float64(1) || out["line_count"] != float64(3) ||
		out["total_lines"] != float64(3) || out["eof"] != true || out["encoding"] != "utf8" {
		t.Fatalf("line_start=1 = %v", out)
	}
	// First line only.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/lines.txt", "line_start": 1, "line_count": 1})
	if out["content"] != "l1\n" || out["line_count"] != float64(1) || out["eof"] != false {
		t.Fatalf("line_start=1 count=1 = %v", out)
	}
	// Last line.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/lines.txt", "line_start": 3})
	if out["content"] != "l3\n" || out["line_count"] != float64(1) || out["eof"] != true || out["total_lines"] != float64(3) {
		t.Fatalf("last line = %v", out)
	}
	// Count past the end is clamped to the last line.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/lines.txt", "line_start": 2, "line_count": 9})
	if out["content"] != "l2\nl3\n" || out["line_count"] != float64(2) || out["eof"] != true {
		t.Fatalf("count past end = %v", out)
	}
	// line_count without line_start starts at line 1.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/lines.txt", "line_count": 2})
	if out["content"] != "l1\nl2\n" || out["line_start"] != float64(1) || out["eof"] != false {
		t.Fatalf("line_count only = %v", out)
	}
	// Out of range: empty content, zero lines, eof.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/lines.txt", "line_start": 4})
	if out["content"] != "" || out["line_count"] != float64(0) || out["eof"] != true || out["total_lines"] != float64(3) {
		t.Fatalf("out of range = %v", out)
	}
	// A file without a trailing newline: the last line still counts.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/noeol.txt", "line_start": 2})
	if out["content"] != "b" || out["total_lines"] != float64(2) || out["eof"] != true {
		t.Fatalf("no trailing newline = %v", out)
	}

	// Boundary violations -> result.isError with SV_REQ102.
	bad := []map[string]any{
		{"path": "/server/docs/lines.txt", "line_start": 0},
		{"path": "/server/docs/lines.txt", "line_start": -1},
		{"path": "/server/docs/lines.txt", "line_count": 0},
		{"path": "/server/docs/lines.txt", "line_count": -5},
		{"path": "/server/docs/lines.txt", "line_start": 0, "line_count": 1},
		{"path": "/server/docs/lines.txt", "line_start": 1, "offset": 0},
		{"path": "/server/docs/lines.txt", "line_start": 1, "length": 2},
		{"path": "/server/docs/lines.txt", "line_count": 1, "offset": 0},
		{"path": "/server/docs/lines.txt", "line_count": 1, "length": 2},
		{"path": "/server/docs/lines.txt", "line_start": 1, "encoding": "base64"},
	}
	for _, args := range bad {
		_, env := e.modernCall("ai_1", "file_read", args, nil)
		if code := toolErrorCode(t, env); code != "SV_REQ102" {
			t.Fatalf("file_read %v = %s, want SV_REQ102", args, code)
		}
	}
	// The core use case rejects the same boundaries even when called directly
	// (bypassing the JSON-RPC layer).
	coreBad := []struct {
		args map[string]any
		code string
	}{
		{map[string]any{"path": "/server/docs/lines.txt", "line_start": 0}, "SV_REQ102"},
		{map[string]any{"path": "/server/docs/lines.txt", "line_start": -4}, "SV_REQ102"},
		{map[string]any{"path": "/server/docs/lines.txt", "line_start": 1, "offset": 0}, "SV_REQ102"},
		{map[string]any{"path": "/server/docs/lines.txt", "line_start": 1, "length": 2}, "SV_REQ102"},
		{map[string]any{"path": "/server/docs/lines.txt", "offset": -1}, "SV_REQ102"},
		{map[string]any{"path": "/server/docs/lines.txt", "length": 0}, "SV_REQ102"},
		{map[string]any{"path": "/server/docs/lines.txt", "encoding": "latin1"}, "NP_ENC401"},
	}
	for _, tc := range coreBad {
		_, ee := e.core.MCPCallTool(context.Background(), "ai_1", "file_read", tc.args)
		if ee == nil || ee.Code != tc.code {
			t.Fatalf("core file_read %v = %v, want %s", tc.args, ee, tc.code)
		}
	}
	// Byte-range reads are unchanged (offset/length still work).
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/lines.txt", "offset": 3, "length": 2})
	if out["content"] != "l2" || out["offset"] != float64(3) || out["length"] != float64(2) || out["eof"] != false {
		t.Fatalf("byte range = %v", out)
	}
}

// TestFileReadEncoding covers explicit content encodings, NP_ENC401/402 and
// base64 raw passthrough.
func TestFileReadEncoding(t *testing.T) {
	e := newMCPEnv(t)
	cp932Text := "こんにちは\n二行目\n"
	cp932Data, ee := files.EncodeContentFromText([]byte(cp932Text), files.EncodingCP932)
	if ee != nil {
		t.Fatalf("EncodeContentFromText: %v", ee)
	}
	prd1Seed(t, e, "/server/docs/sjis.txt", cp932Data, "text/plain; charset=cp932")
	utf16Data, _ := files.EncodeContentFromText([]byte(cp932Text), files.EncodingUTF16LE)
	prd1Seed(t, e, "/server/docs/u16.txt", utf16Data, "text/plain; charset=utf-16le")
	bomData := append([]byte{0xEF, 0xBB, 0xBF}, []byte("bom text")...)
	prd1Seed(t, e, "/server/docs/bom.txt", bomData, "text/plain; charset=utf-8")
	bin := []byte{0x89, 'P', 'N', 'G', 0x00, 0xFF, 0x10}
	prd1Seed(t, e, "/server/docs/pic.bin", bin, "application/octet-stream")

	// cp932 and its shift_jis alias decode to UTF-8 text.
	for _, encName := range []string{"cp932", "shift_jis"} {
		out := prd1Read(t, e, map[string]any{"path": "/server/docs/sjis.txt", "encoding": encName})
		if out["content"] != cp932Text || out["encoding"] != "cp932" {
			t.Fatalf("read %s = %v", encName, out)
		}
		if _, has := out["content_base64"]; has {
			t.Fatalf("read %s returned content_base64: %v", encName, out)
		}
	}
	// shift_jis alias also works for line slicing.
	out := prd1Read(t, e, map[string]any{"path": "/server/docs/sjis.txt", "encoding": "shift_jis", "line_start": 2})
	if out["content"] != "二行目\n" || out["encoding"] != "cp932" || out["eof"] != true {
		t.Fatalf("line read shift_jis = %v", out)
	}
	// utf16le with BOM.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/u16.txt", "encoding": "utf16le", "line_start": 1, "line_count": 1})
	if out["content"] != "こんにちは\n" || out["encoding"] != "utf16le" || out["eof"] != false {
		t.Fatalf("utf16le line read = %v", out)
	}
	// Line slicing without an explicit encoding auto-detects UTF-16LE.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/u16.txt", "line_start": 2})
	if out["content"] != "二行目\n" || out["encoding"] != "utf16le" || out["total_lines"] != float64(2) {
		t.Fatalf("auto-detected utf16le = %v", out)
	}
	// utf8_bom strips the BOM; plain utf8 keeps it.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/bom.txt", "encoding": "utf8_bom"})
	if out["content"] != "bom text" || out["encoding"] != "utf8_bom" {
		t.Fatalf("utf8_bom read = %v", out)
	}
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/bom.txt", "encoding": "utf8"})
	if out["content"] != "\ufeffbom text" {
		t.Fatalf("utf8 read with BOM = %q", out["content"])
	}
	// base64 is raw byte passthrough: no conversion, content_base64 carries
	// the exact bytes.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/sjis.txt", "encoding": "base64"})
	if out["encoding"] != "base64" || out["content_base64"] != base64.StdEncoding.EncodeToString(cp932Data) {
		t.Fatalf("base64 read = %v", out)
	}
	if _, has := out["content"]; has {
		t.Fatalf("base64 read must not return content: %v", out)
	}
	// base64 with a byte range.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/pic.bin", "encoding": "base64", "offset": 1, "length": 3})
	raw, _ := base64.StdEncoding.DecodeString(out["content_base64"].(string))
	if string(raw) != "PNG" {
		t.Fatalf("base64 slice = %x", raw)
	}
	// Unsupported charset -> NP_ENC401.
	for _, bad := range []string{"latin1", "euc-jp", "utf32", "foo"} {
		_, env := e.modernCall("ai_1", "file_read", map[string]any{"path": "/server/docs/sjis.txt", "encoding": bad}, nil)
		if code := toolErrorCode(t, env); code != "NP_ENC401" {
			t.Fatalf("encoding=%s = %s, want NP_ENC401", bad, code)
		}
	}
	// Strict conversion failures -> NP_ENC402: cp932 bytes read as utf8,
	// UTF-16LE read as utf8, and line slicing of a binary file.
	_, env := e.modernCall("ai_1", "file_read", map[string]any{"path": "/server/docs/sjis.txt", "encoding": "utf8"}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("cp932 as utf8 = %s, want NP_ENC402", code)
	}
	_, env = e.modernCall("ai_1", "file_read", map[string]any{"path": "/server/docs/u16.txt", "encoding": "utf8"}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("utf16 as utf8 = %s, want NP_ENC402", code)
	}
	_, env = e.modernCall("ai_1", "file_read", map[string]any{"path": "/server/docs/pic.bin", "line_start": 1}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("line read of binary = %s, want NP_ENC402", code)
	}
	// The default read of a binary file is unchanged: content_base64.
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/pic.bin"})
	if out["content_base64"] != base64.StdEncoding.EncodeToString(bin) {
		t.Fatalf("default binary read = %v", out)
	}
}

// TestFileWriteAndEditEncoding covers the encoding argument of file_write and
// file_edit on /server paths, including the strict NP_ENC401/402 mappings.
func TestFileWriteAndEditEncoding(t *testing.T) {
	e := newMCPEnv(t)
	text := "あいう\nabc\n"
	for _, enc := range []string{"utf8", "utf8_bom", "utf16le", "utf16be", "cp932", "shift_jis"} {
		path := "/server/docs/enc-" + enc + ".txt"
		rec, env := e.modernCall("ai_1", "file_write", map[string]any{"path": path, "content": text, "encoding": enc}, nil)
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("file_write %s: %d %s", enc, rec.Code, rec.Body.String())
		}
		var fw struct {
			ID      string `json:"id"`
			Version int    `json:"version"`
		}
		parseToolJSON(t, env, &fw)
		if fw.ID == "" || fw.Version != 1 {
			t.Fatalf("file_write %s = %+v", enc, fw)
		}
		// Round trip through file_read with the same encoding.
		out := prd1Read(t, e, map[string]any{"path": path, "encoding": enc})
		if out["content"] != text {
			t.Fatalf("round trip %s = %q, want %q", enc, out["content"], text)
		}
		// The stored bytes are in the requested charset (not UTF-8 unless
		// asked for), verified through a base64 raw read.
		want, we := files.EncodeContentFromText([]byte(text), files.ContentEncoding(enc))
		if we != nil {
			t.Fatalf("EncodeContentFromText(%s): %v", enc, we)
		}
		raw := prd1Read(t, e, map[string]any{"path": path, "encoding": "base64"})
		if raw["content_base64"] != base64.StdEncoding.EncodeToString(want) {
			t.Fatalf("stored bytes %s = %v, want base64 of charset bytes", enc, raw["content_base64"])
		}
		if mt, _ := out["mime_type"].(string); !strings.HasPrefix(mt, "text/plain; charset=") {
			t.Fatalf("mime %s = %q", enc, mt)
		}
	}
	// Unsupported encoding -> NP_ENC401.
	_, env := e.modernCall("ai_1", "file_write", map[string]any{"path": "/server/docs/x.txt", "content": "x", "encoding": "latin1"}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC401" {
		t.Fatalf("write latin1 = %s, want NP_ENC401", code)
	}
	// Strict conversion failure -> NP_ENC402 (emoji is not representable in CP932).
	_, env = e.modernCall("ai_1", "file_write", map[string]any{"path": "/server/docs/emoji.txt", "content": "emoji 😀", "encoding": "cp932"}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("write emoji cp932 = %s, want NP_ENC402", code)
	}
	// base64 write: content is base64 text decoded to raw bytes.
	rawBytes := []byte{0x00, 0xFF, 0x10, 0x80, 'a', '\n'}
	rec, env := e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/server/docs/raw.bin", "content": base64.StdEncoding.EncodeToString(rawBytes), "encoding": "base64",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("base64 write: %d %s", rec.Code, rec.Body.String())
	}
	out := prd1Read(t, e, map[string]any{"path": "/server/docs/raw.bin", "encoding": "base64"})
	if out["content_base64"] != base64.StdEncoding.EncodeToString(rawBytes) {
		t.Fatalf("base64 write round trip = %v", out)
	}
	// Invalid base64 -> NP_ENC402.
	_, env = e.modernCall("ai_1", "file_write", map[string]any{"path": "/server/docs/bad.bin", "content": "!!!", "encoding": "base64"}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("write invalid base64 = %s, want NP_ENC402", code)
	}
	// mode=append keeps the existing charset, so an explicit encoding is
	// refused with SV_REQ102 (append without encoding still works).
	_, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/server/docs/enc-cp932.txt", "content": "x", "mode": "append", "encoding": "cp932",
	}, nil)
	if code := toolErrorCode(t, env); code != "SV_REQ102" {
		t.Fatalf("append with encoding = %s, want SV_REQ102", code)
	}
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/server/docs/append.txt", "content": "one\n",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("append seed: %d %s", rec.Code, rec.Body.String())
	}
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/server/docs/append.txt", "content": "two\n", "mode": "append",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("append: %d %s", rec.Code, rec.Body.String())
	}
	if out := prd1Read(t, e, map[string]any{"path": "/server/docs/append.txt"}); out["content"] != "one\ntwo\n" {
		t.Fatalf("append content = %v", out["content"])
	}

	// file_edit with encoding=cp932 keeps the charset.
	editEnc := func(args map[string]any) rpcEnvelope {
		t.Helper()
		rec, env := e.modernCall("ai_1", "file_edit", args, nil)
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("file_edit %v: %d %s", args, rec.Code, rec.Body.String())
		}
		return env
	}
	var ev struct {
		Version int `json:"version"`
	}
	parseToolJSON(t, editEnc(map[string]any{
		"path": "/server/docs/enc-cp932.txt", "old_string": "abc", "new_string": "xyz", "encoding": "cp932",
	}), &ev)
	if ev.Version != 2 {
		t.Fatalf("cp932 edit version = %d, want 2", ev.Version)
	}
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/enc-cp932.txt", "encoding": "cp932"})
	if out["content"] != "あいう\nxyz\n" {
		t.Fatalf("cp932 edit result = %q", out["content"])
	}
	raw := prd1Read(t, e, map[string]any{"path": "/server/docs/enc-cp932.txt", "encoding": "base64"})
	wantBytes, _ := files.EncodeContentFromText([]byte("あいう\nxyz\n"), files.EncodingCP932)
	if raw["content_base64"] != base64.StdEncoding.EncodeToString(wantBytes) {
		t.Fatalf("cp932 edit did not keep the charset")
	}
	// utf16le edit.
	parseToolJSON(t, editEnc(map[string]any{
		"path": "/server/docs/enc-utf16le.txt", "old_string": "abc", "new_string": "日本", "encoding": "utf16le",
	}), &ev)
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/enc-utf16le.txt", "encoding": "utf16le"})
	if out["content"] != "あいう\n日本\n" {
		t.Fatalf("utf16le edit result = %q", out["content"])
	}
	// Editing a cp932 file as utf8 fails the strict decode -> NP_ENC402.
	_, env = e.modernCall("ai_1", "file_edit", map[string]any{
		"path": "/server/docs/enc-cp932.txt", "old_string": "xyz", "new_string": "q", "encoding": "utf8",
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("utf8 edit of cp932 file = %s, want NP_ENC402", code)
	}
	// An unrepresentable replacement rune -> NP_ENC402.
	_, env = e.modernCall("ai_1", "file_edit", map[string]any{
		"path": "/server/docs/enc-cp932.txt", "old_string": "xyz", "new_string": "😀", "encoding": "cp932",
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("unrepresentable cp932 edit = %s, want NP_ENC402", code)
	}
	// Unsupported encoding on file_edit -> NP_ENC401.
	_, env = e.modernCall("ai_1", "file_edit", map[string]any{
		"path": "/server/docs/enc-cp932.txt", "old_string": "xyz", "new_string": "q", "encoding": "latin1",
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC401" {
		t.Fatalf("file_edit latin1 = %s, want NP_ENC401", code)
	}
	// base64 edit: old_string / new_string are base64-encoded raw bytes.
	parseToolJSON(t, editEnc(map[string]any{
		"path": "/server/docs/raw.bin", "encoding": "base64",
		"old_string": base64.StdEncoding.EncodeToString([]byte{0x10, 0x80}), "new_string": base64.StdEncoding.EncodeToString([]byte{0xAA}),
	}), &ev)
	if ev.Version != 2 {
		t.Fatalf("base64 edit version = %d, want 2", ev.Version)
	}
	out = prd1Read(t, e, map[string]any{"path": "/server/docs/raw.bin", "encoding": "base64"})
	if out["content_base64"] != base64.StdEncoding.EncodeToString([]byte{0x00, 0xFF, 0xAA, 'a', '\n'}) {
		t.Fatalf("base64 edit result = %v", out["content_base64"])
	}
}

// TestAllowedMimeRejectsMCPServerWrite covers settings.allowed_mime on the MCP
// /server write path: a disallowed MIME type is SV_FIL104, an allowed one
// passes, and file_edit enforces the policy on the existing MIME type too.
func TestAllowedMimeRejectsMCPServerWrite(t *testing.T) {
	e := newMCPEnv(t)
	now := e.clock.Now().Unix()
	if _, err := e.st.ConfigDocPut(e.ctx, "settings", `{"allowed_mime":["text/*"]}`, `"0"`, "owner", now); err != nil {
		t.Fatalf("ConfigDocPut settings: %v", err)
	}
	// Allowed: detected text/plain.
	rec, env := e.modernCall("ai_1", "file_write", map[string]any{"path": "/server/docs/mime.txt", "content": "hello"}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("allowed file_write: %d %s", rec.Code, rec.Body.String())
	}
	// Disallowed: explicit mime_type outside the allow-list.
	_, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/server/docs/mime.bin", "content": "hello", "mime_type": "application/octet-stream",
	}, nil)
	if code := toolErrorCode(t, env); code != "SV_FIL104" {
		t.Fatalf("disallowed file_write = %s, want SV_FIL104", code)
	}
	// Narrow the list to images: editing the text file is now refused too.
	cur, gerr := e.st.ConfigDocGet(e.ctx, "settings")
	if gerr != nil {
		t.Fatalf("ConfigDocGet settings: %v", gerr)
	}
	if _, err := e.st.ConfigDocPut(e.ctx, "settings", `{"allowed_mime":["image/*"]}`, cur.ETag, "owner", now+1); err != nil {
		t.Fatalf("ConfigDocPut settings 2: %v", err)
	}
	_, env = e.modernCall("ai_1", "file_edit", map[string]any{
		"path": "/server/docs/mime.txt", "old_string": "hello", "new_string": "bye",
	}, nil)
	if code := toolErrorCode(t, env); code != "SV_FIL104" {
		t.Fatalf("disallowed file_edit = %s, want SV_FIL104", code)
	}
	_, env = e.modernCall("ai_1", "file_write", map[string]any{"path": "/server/docs/mime.txt", "content": "again"}, nil)
	if code := toolErrorCode(t, env); code != "SV_FIL104" {
		t.Fatalf("disallowed overwrite = %s, want SV_FIL104", code)
	}
}

// TestNodeFileEditReadDiffWrite drives the Node file_edit continuation end to
// end with the existing job infrastructure: file_edit enqueues std.fs.read
// with a download content descriptor, the Node delivers content and posts a
// succeeded result, and the Server applies the diff and enqueues
// std.fs.write with if_mode=if_match and if_match = the SHA-256 it read.
func TestNodeFileEditReadDiffWrite(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	rec, env := e.modernCall("ai_1", "file_edit", map[string]any{
		"path": "/nodes/node_n1/docs/note.txt", "old_string": "world", "new_string": "suzume",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_edit: %d %s", rec.Code, rec.Body.String())
	}
	var phase nodeEditPhaseResp
	parseToolJSON(t, env, &phase)
	if phase.Phase != "stat" || phase.Job.Operation != "std.fs.stat" || phase.Job.ID == "" || phase.Job.State != "queued" {
		t.Fatalf("phase 1 = %+v", phase)
	}
	original := []byte("hello world\nsecond line\n")
	origSHA := e5SHA(original)
	// The std.fs.stat job carries only the path_ref (no content descriptor).
	batch, de := e.jobs.Deliver(ctx, "node_n1")
	if de != nil || len(batch.Jobs) != 1 || batch.Jobs[0].ID != phase.Job.ID {
		t.Fatalf("stat delivery batch = %+v (%v)", batch, de)
	}
	statArgs := e5JobArgs(t, batch.Jobs[0].Args)
	if statArgs["mount"] != "/docs" || statArgs["path"] != "/note.txt" || statArgs["path_mode"] != "posix" {
		t.Fatalf("stat args = %v", statArgs)
	}
	if _, has := statArgs["content"]; has {
		t.Fatalf("stat args must not carry a content descriptor: %v", statArgs)
	}
	if _, ae := e.jobs.Ack(ctx, "node_n1", phase.Job.ID, jobs.AckInput{Accepted: true}); ae != nil {
		t.Fatalf("Ack stat: %v", ae)
	}
	statResult := `{"state":"succeeded","exists":true,"kind":"file","size":` + strconv.Itoa(len(original)) + `,"sha256":"sha256:` + origSHA + `"}`
	if re := e.jobs.Result(ctx, "node_n1", phase.Job.ID, []byte(statResult)); re != nil {
		t.Fatalf("Result stat: %v", re)
	}

	// The continuation enqueued std.fs.read with a schema-valid download
	// descriptor built from the stat result (content_ref requires size/sha256).
	readJob := e5FindJob(t, e, "std.fs.read")
	if readJob == nil || readJob.State != "queued" {
		t.Fatalf("no queued std.fs.read job after the stat result: %+v", readJob)
	}
	rargs := e5JobArgs(t, readJob.Args)
	rc, _ := rargs["content"].(map[string]any)
	if rc["direction"] != "download" || rc["size"] != float64(len(original)) || rc["sha256"] != "sha256:"+origSHA || rc["mime_type"] != "application/octet-stream" {
		t.Fatalf("read content descriptor = %v", rargs["content"])
	}
	if rargs["mount"] != "/docs" || rargs["path"] != "/note.txt" || rargs["path_mode"] != "posix" {
		t.Fatalf("read args path ref = %v", rargs)
	}
	// The Node delivers the whole file and posts a succeeded read result.
	e5CompleteRead(t, e, readJob.ID, original)

	// The Server-side continuation enqueued std.fs.write + if_match and staged
	// the edited bytes as the job's /content payload.
	writeJob := e5FindJob(t, e, "std.fs.write")
	if writeJob == nil || writeJob.State != "queued" {
		t.Fatalf("no std.fs.write job after the read result: %+v", writeJob)
	}
	wargs := e5JobArgs(t, writeJob.Args)
	if wargs["if_mode"] != "if_match" || wargs["if_match"] != "sha256:"+origSHA {
		t.Fatalf("write args if_match = %v / %v", wargs["if_mode"], wargs["if_match"])
	}
	if wargs["path"] != "/note.txt" || wargs["mount"] != "/docs" || wargs["path_mode"] != "posix" {
		t.Fatalf("write args path = %v", wargs)
	}
	edited := []byte("hello suzume\nsecond line\n")
	editedSHA := e5SHA(edited)
	wc, _ := wargs["content"].(map[string]any)
	if wc["direction"] != "upload" || wc["size"] != float64(len(edited)) || wc["sha256"] != "sha256:"+editedSHA || wc["mime_type"] != "text/plain; charset=utf-8" {
		t.Fatalf("write args content = %v", wargs["content"])
	}
	sl, ce := e.jobs.ContentGet(ctx, "node_n1", writeJob.ID, nil)
	if ce != nil || string(sl.Data) != string(edited) {
		t.Fatalf("staged write content = %q (%v), want %q", string(sl.Data), ce, edited)
	}
	cs, he := e.jobs.ContentHead(ctx, "node_n1", writeJob.ID)
	if he != nil || !cs.Complete || cs.Direction != "upload" || cs.Total != int64(len(edited)) || cs.Received != int64(len(edited)) {
		t.Fatalf("write content head = %+v (%v)", cs, he)
	}
	if n := e.core.PendingNodeFileEditCount(); n != 0 {
		t.Fatalf("pending node edits after the write enqueue = %d, want 0", n)
	}
	// The Node completes the write job.
	e5DeliverAck(t, e, writeJob.ID)
	if re := e.jobs.Result(ctx, "node_n1", writeJob.ID, []byte(`{"state":"succeeded","output":{"size":27}}`)); re != nil {
		t.Fatalf("write Result: %v", re)
	}

	// A failed metadata result drops the pending tree: no read or write job
	// is added.
	rec, env = e.modernCall("ai_1", "file_edit", map[string]any{
		"path": "/nodes/node_n1/docs/note.txt", "old_string": "world", "new_string": "x",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_edit 2: %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &phase)
	e5DeliverAck(t, e, phase.Job.ID)
	if re := e.jobs.Result(ctx, "node_n1", phase.Job.ID, []byte(`{"state":"failed","error":{"code":"OPS716"}}`)); re != nil {
		t.Fatalf("Result failed: %v", re)
	}
	if got := e5CountJobs(t, e, "std.fs.read"); got != 1 {
		t.Fatalf("std.fs.read jobs after failed stat = %d, want 1", got)
	}
	if got := e5CountJobs(t, e, "std.fs.write"); got != 1 {
		t.Fatalf("std.fs.write jobs after failed stat = %d, want 1", got)
	}
	if n := e.core.PendingNodeFileEditCount(); n != 0 {
		t.Fatalf("pending node edits after failed stat = %d, want 0", n)
	}
}

// TestNodeFileEditApplyGuards covers the guards of the Server-side diff phase:
// if_match mismatch (SV_FIL402), non-matching old_string (MC_TOL401), an
// encoding error (NP_ENC401) and a job that is not a succeeded std.fs.read.
func TestNodeFileEditApplyGuards(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	original := []byte("hello world\n")
	readJobID := e5SeedReadJob(t, e, "/note.txt", "/docs", original)
	// The recorded if_match does not match the content the Node returned: the
	// Node-path wording of the CAS mismatch is NP_DAT603 (not SV_FIL402).
	if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readJobID, coreNodeEdit("world", "suzume", "", e5SHA([]byte("other")))); ee == nil || ee.Code != "NP_DAT603" {
		t.Fatalf("if_match mismatch = %v, want NP_DAT603", ee)
	}
	// old_string must not be empty and must match exactly once.
	if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readJobID, coreNodeEdit("", "x", "", "")); ee == nil || ee.Code != "MC_TOL101" {
		t.Fatalf("empty old_string = %v, want MC_TOL101", ee)
	}
	if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readJobID, coreNodeEdit("absent", "x", "", "")); ee == nil || ee.Code != "MC_TOL401" {
		t.Fatalf("no occurrence = %v, want MC_TOL401", ee)
	}
	if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readJobID, coreNodeEdit("l", "x", "", "")); ee == nil || ee.Code != "MC_TOL401" {
		t.Fatalf("multiple occurrences = %v, want MC_TOL401", ee)
	}
	// Unknown encoding -> NP_ENC401.
	if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readJobID, coreNodeEdit("world", "x", "latin1", "")); ee == nil || ee.Code != "NP_ENC401" {
		t.Fatalf("bad encoding = %v, want NP_ENC401", ee)
	}
	// Another principal cannot use the read job.
	if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_2", readJobID, coreNodeEdit("world", "x", "", "")); ee == nil || ee.Code != "SV_FIL301" {
		t.Fatalf("other principal = %v, want SV_FIL301", ee)
	}
	// A successful direct call enqueues the write job with the canonical
	// "sha256:<hex>" if_match and the staged upload content.
	res, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readJobID, coreNodeEdit("world", "suzume", "utf8", ""))
	if ee != nil || res == nil || res.Job.Operation != "std.fs.write" {
		t.Fatalf("ApplyNodeFileEdit = %+v (%v)", res, ee)
	}
	wargs := e5JobArgs(t, res.Job.Args)
	if wargs["if_mode"] != "if_match" || wargs["if_match"] != "sha256:"+e5SHA(original) {
		t.Fatalf("write args if_match = %v / %v", wargs["if_mode"], wargs["if_match"])
	}
	edited := []byte("hello suzume\n")
	sl, ce := e.jobs.ContentGet(ctx, "node_n1", res.Job.ID, nil)
	if ce != nil || string(sl.Data) != string(edited) {
		t.Fatalf("staged write content = %q (%v), want %q", string(sl.Data), ce, edited)
	}
	// A job that is not std.fs.read is rejected.
	if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", res.Job.ID, coreNodeEdit("world", "x", "", "")); ee == nil || ee.Code != "MC_TOL101" {
		t.Fatalf("non-read job = %v, want MC_TOL101", ee)
	}
}

// TestNodeFileWriteReadEncodingArgs covers the encoding argument on Node
// paths: file_write encodes the content before describing it to std.fs.write,
// and file_read refuses Server-side line slicing / text conversion (SV_REQ102)
// while keeping offset/length and encoding=base64 on the existing job path.
func TestNodeFileWriteReadEncodingArgs(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	cp932Text := "日本語"
	wantBytes, _ := files.EncodeContentFromText([]byte(cp932Text), files.EncodingCP932)
	rec, env := e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/a.txt", "content": cp932Text, "encoding": "shift_jis",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_write: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Status string `json:"status"`
		Job    struct {
			ID        string `json:"id"`
			Operation string `json:"operation"`
		} `json:"job"`
	}
	parseToolJSON(t, env, &out)
	if out.Status != "queued" || out.Job.Operation != "std.fs.write" {
		t.Fatalf("node file_write result = %+v", out)
	}
	list, _ := e.core.ListJobs(ctx, "", "node_n1", "ai_1", 5)
	var args map[string]any
	for _, j := range list {
		if j.ID == out.Job.ID {
			_ = json.Unmarshal(j.Args, &args)
		}
	}
	sum := sha256.Sum256(wantBytes)
	wc, _ := args["content"].(map[string]any)
	if wc["size"] != float64(len(wantBytes)) || wc["sha256"] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("node write content descriptor = %v, want size %d and the shift_jis bytes digest", args["content"], len(wantBytes))
	}
	if args["charset_hint"] != "cp932" {
		t.Fatalf("charset_hint = %v, want cp932", args["charset_hint"])
	}
	// The shift_jis bytes are staged as the write job's upload content.
	if sl, ce := e.jobs.ContentGet(ctx, "node_n1", out.Job.ID, nil); ce != nil || string(sl.Data) != string(wantBytes) {
		t.Fatalf("staged node write content = %q (%v), want the shift_jis bytes %q", string(sl.Data), ce, wantBytes)
	}
	// Unsupported encoding -> NP_ENC401; unrepresentable rune -> NP_ENC402.
	_, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/a.txt", "content": "x", "encoding": "latin1",
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC401" {
		t.Fatalf("node write latin1 = %s, want NP_ENC401", code)
	}
	_, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/a.txt", "content": "😀", "encoding": "cp932",
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_ENC402" {
		t.Fatalf("node write emoji cp932 = %s, want NP_ENC402", code)
	}

	// Node file_read: byte range and encoding=base64 keep the job contract.
	rec, env = e.modernCall("ai_1", "file_read", map[string]any{
		"path": "/nodes/node_n1/docs/a.txt", "offset": 0, "length": 4, "encoding": "base64",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_read: %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &out)
	if out.Job.Operation != "std.fs.read" {
		t.Fatalf("node file_read job = %+v", out)
	}
	// Line ranges and text encodings are refused (SV_REQ102) instead of being
	// silently ignored.
	for _, args := range []map[string]any{
		{"path": "/nodes/node_n1/docs/a.txt", "line_start": 1},
		{"path": "/nodes/node_n1/docs/a.txt", "line_count": 2},
		{"path": "/nodes/node_n1/docs/a.txt", "encoding": "cp932"},
		{"path": "/nodes/node_n1/docs/a.txt", "encoding": "utf16le"},
	} {
		_, env := e.modernCall("ai_1", "file_read", args, nil)
		if code := toolErrorCode(t, env); code != "SV_REQ102" {
			t.Fatalf("node file_read %v = %s, want SV_REQ102", args, code)
		}
	}
}

// nodeEditPhaseResp decodes the phase-1 response of a Node file_edit.
type nodeEditPhaseResp struct {
	Status   string `json:"status"`
	Phase    string `json:"phase"`
	FollowUp string `json:"follow_up"`
	Job      struct {
		ID             string `json:"id"`
		Operation      string `json:"operation"`
		State          string `json:"state"`
		ResultState    string `json:"result_state"`
		IdempotencyKey string `json:"idempotency_key"`
	} `json:"job"`
}

// TestNodeFileEditIdempotencyKeyDoesNotConflict is the NG-1 regression test:
// a Node file_edit carrying an idempotency_key must still deliver exactly one
// std.fs.write job (the phase-1 std.fs.read and phase-2 std.fs.write used to
// share the key, so the write failed with SV_REQ401 and the edit was lost),
// and retrying the same key after the read job finished must replay safely
// without re-registering the terminal job in the pending registry.
func TestNodeFileEditIdempotencyKeyDoesNotConflict(t *testing.T) {
	e := newMCPEnv(t)
	args := map[string]any{
		"path": "/nodes/node_n1/docs/note.txt", "old_string": "world", "new_string": "suzume",
		"idempotency_key": "edit-key-1",
	}
	rec, env := e.modernCall("ai_1", "file_edit", args, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_edit: %d %s", rec.Code, rec.Body.String())
	}
	var phase nodeEditPhaseResp
	parseToolJSON(t, env, &phase)
	if phase.Phase != "stat" || phase.Job.Operation != "std.fs.stat" || phase.Job.ID == "" || phase.Job.State != "queued" {
		t.Fatalf("phase 1 = %+v", phase)
	}
	if phase.Job.IdempotencyKey != "edit-key-1" {
		t.Fatalf("stat job idempotency_key = %q, want edit-key-1", phase.Job.IdempotencyKey)
	}
	if n := e.core.PendingNodeFileEditCount(); n != 1 {
		t.Fatalf("pending node edits after phase 1 = %d, want 1", n)
	}
	original := []byte("hello world\nsecond line\n")
	e5CompleteStat(t, e, phase.Job.ID, original)
	readJob := e5FindJob(t, e, "std.fs.read")
	if readJob == nil || readJob.State != "queued" || readJob.IdempotencyKey != "" {
		t.Fatalf("continuation std.fs.read job = %+v", readJob)
	}
	if n := e.core.PendingNodeFileEditCount(); n != 1 {
		t.Fatalf("pending node edits after stat = %d, want 1 (the read stage)", n)
	}
	e5CompleteRead(t, e, readJob.ID, original)

	writeJob := e5FindJob(t, e, "std.fs.write")
	if writeJob == nil {
		t.Fatalf("no std.fs.write job after the read result")
	}
	if writeJob.IdempotencyKey != "" {
		t.Fatalf("phase-2 std.fs.write idempotency_key = %q, want empty", writeJob.IdempotencyKey)
	}
	if writeJob.ErrorCode != "" || writeJob.State == jobs.StateFailed {
		t.Fatalf("phase-2 std.fs.write failed: %+v", writeJob)
	}
	if writes := e5CountJobs(t, e, "std.fs.write"); writes != 1 {
		t.Fatalf("std.fs.write jobs after the read result = %d, want 1", writes)
	}
	if n := e.core.PendingNodeFileEditCount(); n != 0 {
		t.Fatalf("pending node edits after the continuation = %d, want 0", n)
	}

	// Retry with the same idempotency_key: the finished stat job is replayed
	// and no zombie pending continuation is registered for it.
	rec, env = e.modernCall("ai_1", "file_edit", args, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_edit retry: %d %s", rec.Code, rec.Body.String())
	}
	var replay nodeEditPhaseResp
	parseToolJSON(t, env, &replay)
	if replay.Status != "replayed" {
		t.Fatalf("retry status = %q, want replayed", replay.Status)
	}
	if replay.Job.ID != phase.Job.ID {
		t.Fatalf("retry job id = %q, want %q", replay.Job.ID, phase.Job.ID)
	}
	if replay.Job.State != jobs.StateSucceeded || replay.Job.ResultState != jobs.ResultSucceeded {
		t.Fatalf("retry job state = %q/%q, want succeeded/succeeded", replay.Job.State, replay.Job.ResultState)
	}
	if n := e.core.PendingNodeFileEditCount(); n != 0 {
		t.Fatalf("pending node edits after the retry = %d, want 0 (zombie registration)", n)
	}
	if e5CountJobs(t, e, "std.fs.stat") != 1 || e5CountJobs(t, e, "std.fs.read") != 1 || e5CountJobs(t, e, "std.fs.write") != 1 {
		t.Fatalf("jobs after the retry changed: stat=%d read=%d write=%d",
			e5CountJobs(t, e, "std.fs.stat"), e5CountJobs(t, e, "std.fs.read"), e5CountJobs(t, e, "std.fs.write"))
	}
}

// TestFileReadHugeLengthDoesNotBypassWindow is the NG-2 regression test:
// offset+window used to overflow int64 for a huge length, so the 8 MiB read
// window was not applied and the whole 9 MiB file came back.
func TestFileReadHugeLengthDoesNotBypassWindow(t *testing.T) {
	e := newMCPEnv(t)
	const maxReadWindow = int64(8 << 20)
	payload := bytes.Repeat([]byte("A"), 9<<20)
	prd1Seed(t, e, "/server/docs/big.txt", payload, "text/plain; charset=utf-8")
	args := map[string]any{
		"path": "/server/docs/big.txt", "offset": int64(2000), "length": int64(9223372036854774784),
	}
	out, ee := e.core.MCPCallTool(context.Background(), "ai_1", "file_read", args)
	if ee != nil {
		t.Fatalf("core file_read huge length: %v", ee)
	}
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("file_read result type = %T", out)
	}
	length, ok := m["length"].(int)
	if !ok {
		t.Fatalf("file_read length type = %T (%v)", m["length"], m["length"])
	}
	if int64(length) <= 0 || int64(length) > maxReadWindow {
		t.Fatalf("returned length = %d, want 1..%d (maxReadWindow)", length, maxReadWindow)
	}
	if int64(length) != maxReadWindow-2000 {
		t.Fatalf("returned length = %d, want %d (maxReadWindow - offset)", length, maxReadWindow-2000)
	}
	content, _ := m["content"].(string)
	if int64(len(content)) != int64(length) {
		t.Fatalf("content bytes = %d, want length %d", len(content), length)
	}
	if m["eof"] != false {
		t.Fatalf("eof = %v, want false (8 MiB window < 9 MiB file)", m["eof"])
	}

	// The same huge integer survives the JSON-RPC argument path. The result is
	// too large to inline, so the entry point spills it to a $suzume_ref whose
	// payload size stays inside the 8 MiB window instead of the 9 MiB file.
	rec, env := e.modernCall("ai_1", "file_read", args, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("file_read huge length over JSON-RPC: %d %s", rec.Code, rec.Body.String())
	}
	var ref struct {
		Ref  string `json:"$suzume_ref"`
		Size int    `json:"size"`
		Path string `json:"path"`
	}
	parseToolJSON(t, env, &ref)
	if !strings.HasPrefix(ref.Ref, "cas:") || ref.Path == "" {
		t.Fatalf("spilled file_read ref = %+v", ref)
	}
	if ref.Size <= int(maxReadWindow-2000) || ref.Size >= len(payload) {
		t.Fatalf("spilled result size = %d, want the 8 MiB window plus a small envelope, below the %d-byte file", ref.Size, len(payload))
	}
}

// TestNodeFileEditIfMatchRejectsVersionZero is the NG-3 regression test:
// Node file_edit has no Server-side version number, so if_match: "0" (which
// files.MatchIfMatch with version 0 accepted unconditionally) must be refused
// with SV_FIL402, while the SHA-256 / ETag of the read content is accepted.
func TestNodeFileEditIfMatchRejectsVersionZero(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	// MCP: Node files have no Server-side version number, so version-style
	// and wildcard if_match values are refused synchronously with NP_DAT603
	// (result.isError: true) and no job is enqueued.
	for _, im := range []string{"0", "1", "*", "not-a-sha"} {
		_, env := e.modernCall("ai_1", "file_edit", map[string]any{
			"path": "/nodes/node_n1/docs/note.txt", "old_string": "world", "new_string": "suzume", "if_match": im,
		}, nil)
		if code := toolErrorCode(t, env); code != "NP_DAT603" {
			t.Fatalf("file_edit if_match %q = %s, want NP_DAT603", im, code)
		}
	}
	if got := e5CountJobs(t, e, "std.fs.stat"); got != 0 {
		t.Fatalf("jobs enqueued for invalid if_match = %d, want 0", got)
	}

	// Direct continuation guards: version-style and wildcard values never
	// match on a Node path; a wrong SHA-256 digest is also NP_DAT603.
	original := []byte("hello world\n")
	sha := e5SHA(original)
	for _, im := range []string{"0", "1", "*", strings.Repeat("a", 64)} {
		readID := e5SeedReadJob(t, e, "/note.txt", "/docs", original)
		if _, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readID, coreNodeEdit("world", "suzume", "", im)); ee == nil || ee.Code != "NP_DAT603" {
			t.Fatalf("ApplyNodeFileEdit if_match %q = %v, want NP_DAT603", im, ee)
		}
	}
	// The SHA-256 digest ("sha256:"-prefixed or bare) and its ETag spellings
	// of the read content pass.
	for _, im := range []string{sha, "sha256:" + sha, `"` + sha + `"`, `W/"` + sha + `"`} {
		readID := e5SeedReadJob(t, e, "/note.txt", "/docs", original)
		res, ee := e.core.ApplyNodeFileEdit(ctx, "ai_1", readID, coreNodeEdit("world", "suzume", "", im))
		if ee != nil || res == nil || res.Job.Operation != "std.fs.write" {
			t.Fatalf("ApplyNodeFileEdit if_match %q: res=%+v err=%v", im, res, ee)
		}
	}
}

// coreNodeEdit builds NodeFileEditInput for the direct ApplyNodeFileEdit calls.
func coreNodeEdit(oldS, newS, enc, ifMatch string) core.NodeFileEditInput {
	return core.NodeFileEditInput{OldString: oldS, NewString: newS, Encoding: enc, IfMatch: ifMatch}
}
