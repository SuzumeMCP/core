package files

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

// Charset is the detected text encoding of a file.
type Charset string

// Supported text charsets.
const (
	CharsetUTF8    Charset = "utf-8"
	CharsetUTF8BOM Charset = "utf-8-bom"
	CharsetUTF16LE Charset = "utf-16le"
	CharsetUTF16BE Charset = "utf-16be"
	CharsetCP932   Charset = "cp932"
)

// DetectCharset heuristically detects the encoding of b: BOMs win, then
// UTF-16 NUL distribution, then valid UTF-8, then CP932 (Shift-JIS/CP932).
// Binary data falls back to UTF-8.
func DetectCharset(b []byte) Charset {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return CharsetUTF8BOM
	}
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return CharsetUTF16LE
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return CharsetUTF16BE
	}
	if c, ok := detectUTF16NoBOM(b); ok {
		return c
	}
	if utf8.Valid(b) {
		return CharsetUTF8
	}
	if len(b) > 0 {
		if _, err := cp932Decode(b); err == nil {
			return CharsetCP932
		}
	}
	return CharsetUTF8
}

func detectUTF16NoBOM(b []byte) (Charset, bool) {
	n := len(b)
	if n < 4 {
		return "", false
	}
	if n > 512 {
		n = 512
	}
	evenZero, oddZero := 0, 0
	pairs := n / 2
	for i := 0; i+1 < n; i += 2 {
		if b[i] == 0 {
			evenZero++
		}
		if b[i+1] == 0 {
			oddZero++
		}
	}
	if pairs == 0 {
		return "", false
	}
	if oddZero*100/pairs >= 30 && evenZero*100/pairs < 5 {
		return CharsetUTF16LE, true
	}
	if evenZero*100/pairs >= 30 && oddZero*100/pairs < 5 {
		return CharsetUTF16BE, true
	}
	return "", false
}

// decodeTextToUTF8 converts b in charset c to UTF-8 bytes.
func decodeTextToUTF8(b []byte, c Charset) ([]byte, error) {
	switch c {
	case CharsetUTF8:
		return b, nil
	case CharsetUTF8BOM:
		return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}), nil
	case CharsetUTF16LE:
		b = bytes.TrimPrefix(b, []byte{0xFF, 0xFE})
		return decodeUTF16(b, binary.LittleEndian), nil
	case CharsetUTF16BE:
		b = bytes.TrimPrefix(b, []byte{0xFE, 0xFF})
		return decodeUTF16(b, binary.BigEndian), nil
	case CharsetCP932:
		s, err := cp932Decode(b)
		if err != nil {
			return nil, err
		}
		return []byte(s), nil
	default:
		return b, nil
	}
}

func decodeUTF16(b []byte, order binary.ByteOrder) []byte {
	if len(b) < 2 {
		return nil
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, order.Uint16(b[i:i+2]))
	}
	return []byte(string(utf16.Decode(u)))
}

// encodeTextFromUTF8 encodes UTF-8 text into charset c, preserving the BOM of
// BOM-carrying charsets (a BOM already present in the UTF-8 input is not
// duplicated).
func encodeTextFromUTF8(text []byte, c Charset) ([]byte, error) {
	switch c {
	case CharsetUTF8:
		return text, nil
	case CharsetUTF8BOM:
		text = bytes.TrimPrefix(text, []byte{0xEF, 0xBB, 0xBF})
		return append([]byte{0xEF, 0xBB, 0xBF}, text...), nil
	case CharsetUTF16LE:
		return append([]byte{0xFF, 0xFE}, encodeUTF16(text, binary.LittleEndian)...), nil
	case CharsetUTF16BE:
		return append([]byte{0xFE, 0xFF}, encodeUTF16(text, binary.BigEndian)...), nil
	case CharsetCP932:
		return cp932Encode(string(text))
	default:
		return text, nil
	}
}

func encodeUTF16(text []byte, order binary.ByteOrder) []byte {
	u := utf16.Encode([]rune(string(text)))
	out := make([]byte, 0, len(u)*2)
	for _, v := range u {
		var pair [2]byte
		order.PutUint16(pair[:], v)
		out = append(out, pair[0], pair[1])
	}
	return out
}

// normalizeNewlines converts a new appended text chunk to the line ending
// style of the existing file: when the existing text uses CRLF, bare LF in
// the new chunk becomes CRLF.
func normalizeNewlines(newText []byte, crlf bool) []byte {
	if !crlf || !bytes.ContainsRune(newText, '\n') {
		return newText
	}
	// The growth capacity is derived only from the already-allocated input
	// length (no sum that could overflow).
	out := make([]byte, 0, len(newText))
	for i := 0; i < len(newText); i++ {
		if newText[i] == '\n' && (i == 0 || newText[i-1] != '\r') {
			out = append(out, '\r')
		}
		out = append(out, newText[i])
	}
	return out
}

// usesCRLF reports whether the UTF-8 prefix contains CRLF line endings.
func usesCRLF(utf8Prefix []byte) bool {
	return bytes.Contains(utf8Prefix, []byte("\r\n"))
}

// prepareAppendChunk converts the UTF-8 new content for appending to a file
// of charset c whose decoded head is existingHead: it preserves CRLF style
// and returns the encoded bytes plus whether the existing encoding was
// recognized. For BOM charsets the resulting chunk carries no BOM (the
// existing file already has it).
func prepareAppendChunk(existingHead []byte, c Charset, newUTF8 []byte) ([]byte, error) {
	headText, err := decodeTextToUTF8(existingHead, c)
	if err != nil {
		headText = existingHead
	}
	chunk := normalizeNewlines(newUTF8, usesCRLF(headText))
	switch c {
	case CharsetUTF8:
		return chunk, nil
	case CharsetUTF8BOM:
		chunk = bytes.TrimPrefix(chunk, []byte{0xEF, 0xBB, 0xBF})
		return chunk, nil
	case CharsetUTF16LE:
		chunk = bytes.TrimPrefix(chunk, []byte{0xEF, 0xBB, 0xBF})
		return encodeUTF16(chunk, binary.LittleEndian), nil
	case CharsetUTF16BE:
		chunk = bytes.TrimPrefix(chunk, []byte{0xEF, 0xBB, 0xBF})
		return encodeUTF16(chunk, binary.BigEndian), nil
	case CharsetCP932:
		return cp932Encode(string(chunk))
	default:
		return chunk, nil
	}
}

// AppendChunkForExisting prepares append content for an existing file's bytes:
// the charset and CRLF convention are detected from the existing head (up to
// 4 KiB is enough for detection) and the UTF-8 new content is normalized and
// encoded to match it. When the conversion fails the UTF-8 bytes are returned
// unchanged, exactly like the Server-side append path.
func AppendChunkForExisting(existingHead, newUTF8 []byte) []byte {
	if len(existingHead) > 4096 {
		existingHead = existingHead[:4096]
	}
	charset := DetectCharset(existingHead)
	if chunk, err := prepareAppendChunk(existingHead, charset, newUTF8); err == nil {
		return chunk
	}
	return newUTF8
}

// lineCountOf counts lines in UTF-8/CP932 text: the number of '\n' bytes plus
// one when the content is non-empty and does not end with a newline.
func lineCountOf(text []byte) int {
	if len(text) == 0 {
		return 0
	}
	n := bytes.Count(text, []byte{'\n'})
	if text[len(text)-1] != '\n' {
		n++
	}
	return n
}

// isTextCharset reports whether c decodes as text for line counting.
func isTextMime(mime string) bool {
	return len(mime) >= 5 && (mime[:5] == "text/" || (len(mime) >= 15 && mime[:15] == "application/jso"))
}

var errUnsupportedTextEncoding = errors.New("files: unsupported text encoding")
