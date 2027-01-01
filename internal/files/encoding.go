package files

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	stderrors "errors"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/errors"
)

// ContentEncoding is the explicit content encoding of the MCP file tools
// (file_read / file_write / file_edit `encoding` argument).
//
// The accepted names are:
//
//	utf8, utf8_bom, utf16le, utf16be, cp932, shift_jis (alias of cp932),
//	base64 (raw byte passthrough, no text conversion)
//
// The zero value (EncodingDefault) keeps the legacy behaviour: bytes are
// returned / stored as they are and the text-or-base64 decision of
// file_read is made by UTF-8 validity.
type ContentEncoding string

// Supported ContentEncoding values.
const (
	EncodingDefault  ContentEncoding = ""
	EncodingUTF8     ContentEncoding = "utf8"
	EncodingUTF8BOM  ContentEncoding = "utf8_bom"
	EncodingUTF16LE  ContentEncoding = "utf16le"
	EncodingUTF16BE  ContentEncoding = "utf16be"
	EncodingCP932    ContentEncoding = "cp932"
	EncodingShiftJIS ContentEncoding = "shift_jis"
	EncodingBase64   ContentEncoding = "base64"
)

// IsText reports whether enc names a text charset (not the default and not
// the base64 raw passthrough).
func (enc ContentEncoding) IsText() bool {
	switch enc {
	case EncodingUTF8, EncodingUTF8BOM, EncodingUTF16LE, EncodingUTF16BE, EncodingCP932, EncodingShiftJIS:
		return true
	}
	return false
}

// Charset maps a text encoding to the charset used by the CAS helpers.
func (enc ContentEncoding) Charset() Charset {
	switch enc {
	case EncodingUTF8:
		return CharsetUTF8
	case EncodingUTF8BOM:
		return CharsetUTF8BOM
	case EncodingUTF16LE:
		return CharsetUTF16LE
	case EncodingUTF16BE:
		return CharsetUTF16BE
	case EncodingCP932, EncodingShiftJIS:
		return CharsetCP932
	}
	return ""
}

// IANA returns the charset parameter used in text MIME types.
func (enc ContentEncoding) IANA() string {
	switch enc {
	case EncodingUTF8, EncodingUTF8BOM:
		return "utf-8"
	case EncodingUTF16LE:
		return "utf-16le"
	case EncodingUTF16BE:
		return "utf-16be"
	case EncodingCP932, EncodingShiftJIS:
		return "cp932"
	}
	return ""
}

// ContentEncodingOf maps a detected Charset back to its ContentEncoding name.
func ContentEncodingOf(c Charset) (ContentEncoding, bool) {
	switch c {
	case CharsetUTF8:
		return EncodingUTF8, true
	case CharsetUTF8BOM:
		return EncodingUTF8BOM, true
	case CharsetUTF16LE:
		return EncodingUTF16LE, true
	case CharsetUTF16BE:
		return EncodingUTF16BE, true
	case CharsetCP932:
		return EncodingCP932, true
	}
	return EncodingDefault, false
}

// ParseContentEncoding validates the `encoding` argument. An unknown name is
// NP_ENC401 UNSUPPORTED_CHARSET; shift_jis is normalised to cp932.
func ParseContentEncoding(name string) (ContentEncoding, *errors.Error) {
	v := strings.ToLower(strings.TrimSpace(name))
	switch v {
	case "":
		return EncodingDefault, nil
	case "utf8", "utf-8":
		return EncodingUTF8, nil
	case "utf8_bom", "utf-8-bom":
		return EncodingUTF8BOM, nil
	case "utf16le", "utf-16le":
		return EncodingUTF16LE, nil
	case "utf16be", "utf-16be":
		return EncodingUTF16BE, nil
	case "cp932", "shift_jis", "shift-jis", "sjis", "windows-31j":
		return EncodingCP932, nil
	case "base64":
		return EncodingBase64, nil
	default:
		return EncodingDefault, errCode("NP_ENC401", "unsupported charset")
	}
}

// errInvalidTextEncoding is the strict-conversion failure sentinel (mapped to
// NP_ENC402 INVALID_ENCODING).
var errInvalidTextEncoding = stderrors.New("files: content cannot be converted with the requested encoding")

// mapCharsetError maps the charset conversion errors to the catalog:
// errUnsupportedTextEncoding -> NP_ENC401, any other conversion failure ->
// NP_ENC402.
func mapCharsetError(err error) *errors.Error {
	if err == nil {
		return nil
	}
	if stderrors.Is(err, errUnsupportedTextEncoding) {
		return errCode("NP_ENC401", "unsupported charset")
	}
	return errCode("NP_ENC402", "content cannot be strictly converted with the requested encoding; use encoding=base64 for raw bytes")
}

// decodeStrict converts b in charset c to UTF-8 text. Unlike
// decodeTextToUTF8 it never substitutes replacement characters: invalid
// sequences are an error (NP_ENC402).
func decodeStrict(b []byte, c Charset) ([]byte, error) {
	switch c {
	case CharsetUTF8:
		if !utf8.Valid(b) {
			return nil, errInvalidTextEncoding
		}
		return b, nil
	case CharsetUTF8BOM:
		b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
		if !utf8.Valid(b) {
			return nil, errInvalidTextEncoding
		}
		return b, nil
	case CharsetUTF16LE:
		return decodeUTF16Strict(b, binary.LittleEndian, []byte{0xFF, 0xFE})
	case CharsetUTF16BE:
		return decodeUTF16Strict(b, binary.BigEndian, []byte{0xFE, 0xFF})
	case CharsetCP932:
		s, err := cp932Decode(b)
		if err != nil {
			return nil, errInvalidTextEncoding
		}
		return []byte(s), nil
	default:
		return nil, errUnsupportedTextEncoding
	}
}

// decodeUTF16Strict decodes UTF-16 (after an optional BOM) and rejects an odd
// byte count and unpaired surrogates.
func decodeUTF16Strict(b []byte, order binary.ByteOrder, bom []byte) ([]byte, error) {
	b = bytes.TrimPrefix(b, bom)
	if len(b)%2 != 0 {
		return nil, errInvalidTextEncoding
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, order.Uint16(b[i:i+2]))
	}
	for i := 0; i < len(u); i++ {
		v := u[i]
		if v >= 0xD800 && v <= 0xDBFF {
			if i+1 >= len(u) || u[i+1] < 0xDC00 || u[i+1] > 0xDFFF {
				return nil, errInvalidTextEncoding
			}
			i++
		} else if v >= 0xDC00 && v <= 0xDFFF {
			return nil, errInvalidTextEncoding
		}
	}
	return []byte(string(utf16.Decode(u))), nil
}

// encodeStrict converts UTF-8 text into charset c (BOM-carrying charsets get
// their BOM; an existing BOM in text is not duplicated). A rune that cannot be
// represented is errInvalidTextEncoding (NP_ENC402).
func encodeStrict(text []byte, c Charset) ([]byte, error) {
	if !utf8.Valid(text) {
		return nil, errInvalidTextEncoding
	}
	switch c {
	case CharsetUTF8:
		return text, nil
	case CharsetUTF8BOM:
		text = bytes.TrimPrefix(text, []byte{0xEF, 0xBB, 0xBF})
		return append([]byte{0xEF, 0xBB, 0xBF}, text...), nil
	case CharsetUTF16LE:
		text = bytes.TrimPrefix(text, []byte{0xEF, 0xBB, 0xBF})
		return append([]byte{0xFF, 0xFE}, encodeUTF16(text, binary.LittleEndian)...), nil
	case CharsetUTF16BE:
		text = bytes.TrimPrefix(text, []byte{0xEF, 0xBB, 0xBF})
		return append([]byte{0xFE, 0xFF}, encodeUTF16(text, binary.BigEndian)...), nil
	case CharsetCP932:
		out, err := cp932Encode(string(text))
		if err != nil {
			return nil, errInvalidTextEncoding
		}
		return out, nil
	default:
		return nil, errUnsupportedTextEncoding
	}
}

// DecodeContentToText decodes raw bytes into UTF-8 text under an explicit text
// encoding. NP_ENC401 for a non-text/unknown encoding, NP_ENC402 when the
// bytes cannot be strictly converted.
func DecodeContentToText(b []byte, enc ContentEncoding) ([]byte, *errors.Error) {
	if !enc.IsText() {
		return nil, errCode("NP_ENC401", "unsupported charset")
	}
	out, err := decodeStrict(b, enc.Charset())
	if err != nil {
		return nil, mapCharsetError(err)
	}
	return out, nil
}

// EncodeContentFromText encodes UTF-8 text into an explicit text encoding.
// NP_ENC401 for a non-text/unknown encoding, NP_ENC402 when a rune cannot be
// represented in that encoding.
func EncodeContentFromText(text []byte, enc ContentEncoding) ([]byte, *errors.Error) {
	if !enc.IsText() {
		return nil, errCode("NP_ENC401", "unsupported charset")
	}
	out, err := encodeStrict(text, enc.Charset())
	if err != nil {
		return nil, mapCharsetError(err)
	}
	return out, nil
}

// DecodeContentBytes converts the payload of file_write into the bytes stored
// in the file: for base64 the content is base64 text decoded to raw bytes, for
// a text encoding the UTF-8 content is encoded into that charset. The default
// encoding returns the content unchanged.
func DecodeContentBytes(content string, enc ContentEncoding) ([]byte, *errors.Error) {
	switch enc {
	case EncodingDefault:
		return []byte(content), nil
	case EncodingBase64:
		return DecodeBase64Content(content)
	default:
		return EncodeContentFromText([]byte(content), enc)
	}
}

// DecodeBase64Content decodes base64 text (whitespace ignored, standard
// alphabet, padded or unpadded). Invalid base64 is NP_ENC402.
func DecodeBase64Content(s string) ([]byte, *errors.Error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(clean); err == nil {
		return b, nil
	}
	return nil, errCode("NP_ENC402", "content is not valid base64; use encoding=base64 only for base64-encoded bytes")
}

// LineSlice is the outcome of a 1-based line selection on decoded text.
type LineSlice struct {
	// Content is the selected text (each line keeps its terminating '\n'
	// exactly as it appears in the file).
	Content []byte
	// LineCount is the number of lines returned (0 when start is past the
	// last line).
	LineCount int
	// Total is the number of lines in the whole text.
	Total int
	// EOF reports that the returned range reaches the last line.
	EOF bool
}

// SliceLines selects lines [start, start+count) from text (1-based). A line
// includes its terminating '\n' when present; the last line may have none.
// When hasCount is false (or count <= 0) the range runs to the end of text.
// A start past the last line returns an empty selection with EOF=true.
func SliceLines(text []byte, start, count int, hasCount bool) LineSlice {
	total := lineCountOf(text)
	out := LineSlice{Total: total}
	if total == 0 || start > total {
		out.EOF = true
		return out
	}
	if start < 1 {
		start = 1
	}
	idx := 0
	for line := 1; line < start; line++ {
		nl := bytes.IndexByte(text[idx:], '\n')
		if nl < 0 {
			idx = len(text)
			break
		}
		idx += nl + 1
	}
	begin := idx
	lines := 0
	for idx < len(text) {
		if hasCount && count > 0 && lines == count {
			break
		}
		nl := bytes.IndexByte(text[idx:], '\n')
		if nl < 0 {
			idx = len(text)
			lines++
			break
		}
		idx += nl + 1
		lines++
	}
	out.Content = text[begin:idx]
	out.LineCount = lines
	out.EOF = start-1+lines >= total
	return out
}

// MimeAllowed reports whether mimeType is permitted by an allowed_mime
// allow-list of case-insensitive type/subtype patterns with '*' wildcards
// ("*/*", "text/*", "image/png"). Parameters after ';' are ignored. An empty
// list allows every type (the catalogue default is ["*/*"]).
func MimeAllowed(patterns []string, mimeType string) bool {
	if len(patterns) == 0 {
		return true
	}
	mt := normalizeMime(mimeType)
	if mt == "" {
		mt = "application/octet-stream"
	}
	mtt, mts, ok := strings.Cut(mt, "/")
	if !ok {
		return false
	}
	for _, p := range patterns {
		pat := normalizeMime(p)
		if pat == "" {
			continue
		}
		if pat == "*/*" || pat == "*" {
			return true
		}
		pt, ps, pok := strings.Cut(pat, "/")
		if !pok {
			continue
		}
		if (pt == "*" || pt == mtt) && (ps == "*" || ps == mts) {
			return true
		}
	}
	return false
}

// normalizeMime lowercases a MIME type / pattern and drops its parameters.
func normalizeMime(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}

// ParseAllowedMime decodes the JSON array stored in node_mounts.allowed_mime.
// An empty string means "no restriction" (nil, true). A non-empty value that
// does not parse as a string array returns ok=false so callers fail closed.
func ParseAllowedMime(raw string) ([]string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil, true
	}
	var out []string
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return nil, false
	}
	return out, true
}

// sniffHeadBytes is how much of an assembled upload mimeSniffer keeps.
const sniffHeadBytes = 512

// mimeSniffer is an io.Writer that classifies a byte stream as it is
// assembled: UTF-8 text without NUL bytes is "text/plain; charset=utf-8",
// anything else "application/octet-stream". CompleteUpload uses it to enforce
// settings.allowed_mime without buffering the whole upload in memory.
type mimeSniffer struct {
	head      []byte
	carry     []byte
	validUTF8 bool
	hasNUL    bool
}

// Write consumes one chunk of the stream.
func (m *mimeSniffer) Write(p []byte) (int, error) {
	if len(m.head) < sniffHeadBytes {
		take := sniffHeadBytes - len(m.head)
		if take > len(p) {
			take = len(p)
		}
		m.head = append(m.head, p[:take]...)
	}
	buf := make([]byte, 0, len(m.carry)+len(p))
	buf = append(buf, m.carry...)
	buf = append(buf, p...)
	i := 0
	for i < len(buf) {
		c := buf[i]
		if c == 0 {
			m.hasNUL = true
		}
		if c < utf8.RuneSelf {
			i++
			continue
		}
		if !utf8.FullRune(buf[i:]) {
			break
		}
		r, size := utf8.DecodeRune(buf[i:])
		if r == utf8.RuneError && size == 1 {
			m.validUTF8 = false
			i++
			continue
		}
		i += size
	}
	m.carry = append(m.carry[:0], buf[i:]...)
	return len(p), nil
}

// mimeType returns the MIME type detected from the sniffed stream.
func (m *mimeSniffer) mimeType() string {
	if len(m.head) == 0 || m.hasNUL || !m.validUTF8 || len(m.carry) > 0 {
		return "application/octet-stream"
	}
	return "text/plain; charset=utf-8"
}
