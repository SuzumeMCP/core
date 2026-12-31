package config

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file is a deliberately small TOML reader for config.toml. It supports
// exactly the constructs the configuration schema uses:
//
//   - comments (# to end of line)
//   - bare keys, quoted keys ("..." / '...'), dotted keys (a.b.c)
//   - table headers [a.b] (array-of-tables [[...]] is rejected)
//   - basic strings ("..." with \" \\ \b \t \n \f \r \uXXXX \UXXXXXXXX escapes)
//   - literal strings ('...')
//   - decimal integers with optional sign and underscore separators
//   - booleans true / false
//   - arrays (possibly multi-line, with comments and a trailing comma)
//
// Floats, dates, inline tables and multi-line strings are rejected with a
// CO_CFG101 parse error. Parse errors carry only a line, a column and a fixed
// reason string: the parser never echoes source text, because a syntax error
// could sit on a line that holds a secret value.

// tomlError is a source-positioned parse error with a fixed, value-free reason.
type tomlError struct {
	line   int
	col    int
	reason string
}

func (e *tomlError) Error() string {
	return fmt.Sprintf("line %d, column %d: %s", e.line, e.col, e.reason)
}

type tomlParser struct {
	src  []byte
	pos  int
	line int
	col  int
}

// parseTOML parses data into nested tables: map[string]any where a leaf is a
// string, int64, bool or []any (array of leaves), and a table is map[string]any.
func parseTOML(data []byte) (map[string]any, *tomlError) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	p := &tomlParser{src: data, line: 1, col: 1}
	root := map[string]any{}
	definedTables := map[string]bool{}
	var current []string

	for {
		p.skipTriviaAndNewlines()
		if p.eof() {
			break
		}
		if p.peek() == '[' {
			if p.peekAt(1) == '[' {
				return nil, p.err("array of tables is not supported")
			}
			startLine, startCol := p.line, p.col
			p.advance() // '['
			keys, terr := p.parseKeyPath()
			if terr != nil {
				return nil, terr
			}
			p.skipInlineSpace()
			if p.eof() || p.peek() != ']' {
				return nil, p.err("expected ']' after table name")
			}
			p.advance()
			if terr := p.finishLine(); terr != nil {
				return nil, terr
			}
			if reason := ensureTable(root, keys, definedTables); reason != "" {
				return nil, &tomlError{line: startLine, col: startCol, reason: reason}
			}
			current = keys
			continue
		}

		startLine, startCol := p.line, p.col
		keys, terr := p.parseKeyPath()
		if terr != nil {
			return nil, terr
		}
		p.skipInlineSpace()
		if p.eof() || p.peek() != '=' {
			return nil, &tomlError{line: startLine, col: startCol, reason: "expected '=' after key"}
		}
		p.advance() // '='
		p.skipInlineSpace()
		val, terr := p.parseValue()
		if terr != nil {
			return nil, terr
		}
		if terr := p.finishLine(); terr != nil {
			return nil, terr
		}
		full := make([]string, 0, len(current)+len(keys))
		full = append(full, current...)
		full = append(full, keys...)
		if reason := insertValue(root, full, val); reason != "" {
			return nil, &tomlError{line: startLine, col: startCol, reason: reason}
		}
	}
	return root, nil
}

func (p *tomlParser) eof() bool { return p.pos >= len(p.src) }

func (p *tomlParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.src[p.pos]
}

func (p *tomlParser) peekAt(off int) byte {
	if p.pos+off >= len(p.src) {
		return 0
	}
	return p.src[p.pos+off]
}

func (p *tomlParser) advance() byte {
	b := p.src[p.pos]
	p.pos++
	if b == '\n' {
		p.line++
		p.col = 1
	} else {
		p.col++
	}
	return b
}

func (p *tomlParser) err(reason string) *tomlError {
	return &tomlError{line: p.line, col: p.col, reason: reason}
}

func (p *tomlParser) skipInlineSpace() {
	for !p.eof() {
		if b := p.peek(); b == ' ' || b == '\t' {
			p.advance()
			continue
		}
		return
	}
}

// skipComment consumes a '#' comment up to (not including) the newline.
func (p *tomlParser) skipComment() {
	if p.eof() || p.peek() != '#' {
		return
	}
	for !p.eof() && p.peek() != '\n' && p.peek() != '\r' {
		p.advance()
	}
}

// consumeNewline consumes one LF or CRLF (a lone CR is accepted as a newline).
func (p *tomlParser) consumeNewline() bool {
	if p.eof() {
		return false
	}
	switch p.peek() {
	case '\n':
		p.advance()
		return true
	case '\r':
		p.advance()
		if !p.eof() && p.peek() == '\n' {
			p.advance()
		}
		return true
	}
	return false
}

// skipTriviaAndNewlines skips spaces, tabs, newlines and comments.
func (p *tomlParser) skipTriviaAndNewlines() {
	for !p.eof() {
		c := p.peek()
		switch c {
		case ' ', '\t':
			p.advance()
		case '#':
			p.skipComment()
		case '\n', '\r':
			p.consumeNewline()
		default:
			return
		}
	}
}

// finishLine requires that only spaces and an optional comment remain before
// the newline or end of input.
func (p *tomlParser) finishLine() *tomlError {
	p.skipInlineSpace()
	if !p.eof() && p.peek() == '#' {
		p.skipComment()
	}
	if p.eof() {
		return nil
	}
	if p.consumeNewline() {
		return nil
	}
	return p.err("unexpected characters after value")
}

func isBareKeyChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func (p *tomlParser) parseKeyPath() ([]string, *tomlError) {
	var keys []string
	for {
		p.skipInlineSpace()
		seg, terr := p.parseKeySegment()
		if terr != nil {
			return nil, terr
		}
		keys = append(keys, seg)
		p.skipInlineSpace()
		if !p.eof() && p.peek() == '.' {
			p.advance()
			continue
		}
		break
	}
	return keys, nil
}

func (p *tomlParser) parseKeySegment() (string, *tomlError) {
	if p.eof() {
		return "", p.err("empty key")
	}
	switch p.peek() {
	case '"':
		return p.parseBasicString()
	case '\'':
		return p.parseLiteralString()
	}
	start := p.pos
	for !p.eof() && isBareKeyChar(p.peek()) {
		p.advance()
	}
	if p.pos == start {
		return "", p.err("invalid key")
	}
	return string(p.src[start:p.pos]), nil
}

func (p *tomlParser) parseValue() (any, *tomlError) {
	if p.eof() {
		return nil, p.err("missing value")
	}
	switch p.peek() {
	case '"':
		s, terr := p.parseBasicString()
		if terr != nil {
			return nil, terr
		}
		return s, nil
	case '\'':
		s, terr := p.parseLiteralString()
		if terr != nil {
			return nil, terr
		}
		return s, nil
	case '[':
		return p.parseArray()
	case '{':
		return nil, p.err("inline tables are not supported")
	}
	line, col := p.line, p.col
	switch b := p.peek(); {
	case b == 't' || b == 'f':
		tok := p.readBareValueToken()
		switch tok {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, &tomlError{line: line, col: col, reason: "invalid value syntax"}
	case b == '+' || b == '-' || (b >= '0' && b <= '9'):
		return p.parseInteger()
	default:
		return nil, &tomlError{line: line, col: col, reason: "invalid value syntax"}
	}
}

// readBareValueToken reads a run of token characters so "tru" or "truex" are
// reported as invalid syntax rather than partially matching "true".
func (p *tomlParser) readBareValueToken() string {
	start := p.pos
	for !p.eof() {
		b := p.peek()
		if isBareKeyChar(b) || b == '.' || b == '+' || b == ':' {
			p.advance()
			continue
		}
		break
	}
	return string(p.src[start:p.pos])
}

func (p *tomlParser) parseInteger() (any, *tomlError) {
	line, col := p.line, p.col
	var b strings.Builder
	if p.peek() == '+' || p.peek() == '-' {
		b.WriteByte(p.advance())
	}
	digits := 0
	prevUnderscore := false
	lastUnderscore := false
	for !p.eof() {
		c := p.peek()
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(p.advance())
			digits++
			prevUnderscore = false
			lastUnderscore = false
		case c == '_':
			if digits == 0 || prevUnderscore {
				return nil, &tomlError{line: line, col: col, reason: "invalid number"}
			}
			b.WriteByte(p.advance())
			prevUnderscore = true
			lastUnderscore = true
		default:
			goto done
		}
	}
done:
	if digits == 0 || lastUnderscore {
		return nil, &tomlError{line: line, col: col, reason: "invalid number"}
	}
	if !p.eof() {
		switch p.peek() {
		case '.', 'e', 'E', ':', '-':
			return nil, &tomlError{line: line, col: col, reason: "unsupported value syntax (only integers, strings, booleans and arrays are supported)"}
		}
	}
	clean := strings.ReplaceAll(b.String(), "_", "")
	n, err := strconv.ParseInt(clean, 10, 64)
	if err != nil {
		return nil, &tomlError{line: line, col: col, reason: "integer out of range"}
	}
	return n, nil
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func (p *tomlParser) parseBasicString() (string, *tomlError) {
	line, col := p.line, p.col
	p.advance() // opening '"'
	var b strings.Builder
	for {
		if p.eof() {
			return "", &tomlError{line: line, col: col, reason: "unterminated string"}
		}
		c := p.peek()
		if c == '\n' || c == '\r' {
			return "", &tomlError{line: line, col: col, reason: "unterminated string"}
		}
		if c == '"' {
			p.advance()
			return b.String(), nil
		}
		if c == '\\' {
			p.advance()
			if p.eof() {
				return "", &tomlError{line: line, col: col, reason: "unterminated string"}
			}
			esc := p.advance()
			switch esc {
			case 'b':
				b.WriteByte('\b')
			case 't':
				b.WriteByte('\t')
			case 'n':
				b.WriteByte('\n')
			case 'f':
				b.WriteByte('\f')
			case 'r':
				b.WriteByte('\r')
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case 'u', 'U':
				n := 4
				if esc == 'U' {
					n = 8
				}
				var hex strings.Builder
				for i := 0; i < n; i++ {
					if p.eof() || !isHexDigit(p.peek()) {
						return "", &tomlError{line: line, col: col, reason: "invalid escape sequence"}
					}
					hex.WriteByte(p.advance())
				}
				v, err := strconv.ParseUint(hex.String(), 16, 32)
				if err != nil || v > utf8.MaxRune {
					return "", &tomlError{line: line, col: col, reason: "invalid escape sequence"}
				}
				r := rune(v)
				if !utf8.ValidRune(r) {
					return "", &tomlError{line: line, col: col, reason: "invalid escape sequence"}
				}
				b.WriteRune(r)
			default:
				return "", &tomlError{line: line, col: col, reason: "invalid escape sequence"}
			}
			continue
		}
		if c < 0x20 && c != '\t' {
			return "", &tomlError{line: line, col: col, reason: "control character in string"}
		}
		b.WriteByte(p.advance())
	}
}

func (p *tomlParser) parseLiteralString() (string, *tomlError) {
	line, col := p.line, p.col
	p.advance() // opening '\''
	var b strings.Builder
	for {
		if p.eof() {
			return "", &tomlError{line: line, col: col, reason: "unterminated string"}
		}
		c := p.peek()
		if c == '\n' || c == '\r' {
			return "", &tomlError{line: line, col: col, reason: "unterminated string"}
		}
		if c == '\'' {
			p.advance()
			return b.String(), nil
		}
		if c < 0x20 && c != '\t' {
			return "", &tomlError{line: line, col: col, reason: "control character in string"}
		}
		b.WriteByte(p.advance())
	}
}

func (p *tomlParser) skipArrayTrivia() {
	for !p.eof() {
		p.skipInlineSpace()
		if p.eof() {
			return
		}
		switch p.peek() {
		case '#':
			p.skipComment()
		case '\n', '\r':
			p.consumeNewline()
		default:
			return
		}
	}
}

func (p *tomlParser) parseArray() (any, *tomlError) {
	line, col := p.line, p.col
	p.advance() // '['
	arr := []any{}
	for {
		p.skipArrayTrivia()
		if p.eof() {
			return nil, &tomlError{line: line, col: col, reason: "unterminated array"}
		}
		if p.peek() == ']' {
			p.advance()
			return arr, nil
		}
		v, terr := p.parseValue()
		if terr != nil {
			return nil, terr
		}
		arr = append(arr, v)
		p.skipArrayTrivia()
		if p.eof() {
			return nil, &tomlError{line: line, col: col, reason: "unterminated array"}
		}
		switch p.peek() {
		case ',':
			p.advance()
		case ']':
			p.advance()
			return arr, nil
		default:
			return nil, p.err("expected ',' or ']' in array")
		}
	}
}

func joinTablePath(keys []string) string {
	return strings.Join(keys, "\x00")
}

// ensureTable creates (or reopens an implicitly created) table at keys and
// marks it as explicitly defined so a duplicate [table] header is rejected.
func ensureTable(root map[string]any, keys []string, defined map[string]bool) string {
	if len(keys) == 0 {
		return "empty table name"
	}
	node := root
	for i, k := range keys {
		prefix := joinTablePath(keys[:i+1])
		existing, ok := node[k]
		if i == len(keys)-1 {
			if defined[prefix] {
				return "duplicate table"
			}
			if ok {
				if _, isTable := existing.(map[string]any); !isTable {
					return "key conflicts with a table of the same name"
				}
			} else {
				node[k] = map[string]any{}
			}
			defined[prefix] = true
			return ""
		}
		if !ok {
			m := map[string]any{}
			node[k] = m
			node = m
			continue
		}
		m, isTable := existing.(map[string]any)
		if !isTable {
			return "key conflicts with a table of the same name"
		}
		node = m
	}
	return ""
}

// insertValue inserts a leaf at the full path (current table + key path),
// rejecting duplicate keys and conflicts with existing tables.
func insertValue(root map[string]any, path []string, val any) string {
	node := root
	for _, k := range path[:len(path)-1] {
		existing, ok := node[k]
		if !ok {
			m := map[string]any{}
			node[k] = m
			node = m
			continue
		}
		m, isTable := existing.(map[string]any)
		if !isTable {
			return "key conflicts with a table of the same name"
		}
		node = m
	}
	last := path[len(path)-1]
	if _, exists := node[last]; exists {
		return "duplicate key"
	}
	node[last] = val
	return ""
}
