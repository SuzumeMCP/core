package snp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ErrJCS means a value cannot be canonicalized as RFC 8785 JSON (for example
// a non-finite float or an unsupported Go type).
var ErrJCS = errors.New("snp: value cannot be canonicalized as RFC 8785 JSON")

// SHA256Hex returns the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// JCSFromJSON decodes raw JSON and re-encodes it as RFC 8785 JSON
// Canonicalization Scheme (JCS): object members sorted by UTF-16 code units
// with no whitespace, numbers in the ECMAScript Number::toString form and
// strings with the minimal JSON escapes.
func JCSFromJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJCS, err)
	}
	// Reject trailing data after the first JSON value.
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrJCS)
	}
	return JCS(v)
}

// JCS canonicalizes v (decoded JSON values: nil, bool, string, json.Number,
// float64, integer types, []any, map[string]any and typed slices/maps via a
// JSON round trip) into RFC 8785 bytes.
func JCS(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := writeJCS(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// JCSFromValue marshals a Go value with encoding/json and canonicalizes the
// resulting JSON (used for struct-confirmation hashes).
func JCSFromValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJCS, err)
	}
	return JCSFromJSON(raw)
}

func writeJCS(b *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeJCSString(b, t)
	case json.Number:
		return writeJCSNumberText(b, t.String())
	case float64:
		return writeJCSFloat(b, t)
	case float32:
		return writeJCSFloat(b, float64(t))
	case int:
		b.WriteString(strconv.FormatInt(int64(t), 10))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case int32:
		b.WriteString(strconv.FormatInt(int64(t), 10))
	case uint64:
		b.WriteString(strconv.FormatUint(t, 10))
	case []any:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJCS(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, k)
			b.WriteByte(':')
			if err := writeJCS(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case map[string]string:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, k)
			b.WriteByte(':')
			writeJCSString(b, t[k])
		}
		b.WriteByte('}')
	default:
		// Typed structs, slices and maps are normalized through encoding/json.
		raw, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrJCS, err)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var norm any
		if err := dec.Decode(&norm); err != nil {
			return fmt.Errorf("%w: %v", ErrJCS, err)
		}
		return writeJCS(b, norm)
	}
	return nil
}

// lessUTF16 orders strings by UTF-16 code units, the RFC 8785 ordering.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// writeJCSString writes an RFC 8785 string: quote, backslash and control
// characters are escaped with the ES6 JSON.stringify escapes; everything else
// is emitted as raw UTF-8.
func writeJCSString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			switch {
			case r < 0x20:
				b.WriteString(`\u00`)
				const hexDigits = "0123456789abcdef"
				b.WriteByte(hexDigits[(r>>4)&0xF])
				b.WriteByte(hexDigits[r&0xF])
			case r == '\u2028' || r == '\u2029':
				b.WriteString(`\u202`)
				if r == '\u2028' {
					b.WriteByte('8')
				} else {
					b.WriteByte('9')
				}
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func writeJCSNumberText(b *bytes.Buffer, text string) error {
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return fmt.Errorf("%w: invalid number", ErrJCS)
	}
	return writeJCSFloat(b, f)
}

// writeJCSFloat formats f per ECMAScript Number::toString (the RFC 8785
// number serialization): shortest round-trip digits, plain notation for
// magnitudes in [1e-6, 1e21), otherwise exponent notation with e+ / e- and no
// leading zeros in the exponent.
func writeJCSFloat(b *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("%w: non-finite number", ErrJCS)
	}
	if f == 0 {
		b.WriteByte('0')
		return nil
	}
	neg := f < 0
	if neg {
		f = -f
	}
	// Shortest representation as d.dddde±dd.
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	expPos := strings.IndexByte(sci, 'e')
	mant := sci[:expPos]
	exp, _ := strconv.Atoi(sci[expPos+1:])
	digits := strings.Replace(mant, ".", "", 1)
	// Value = 0.<digits> * 10^(exp+1); n = exp+1 is the position of the
	// decimal point relative to the start of digits.
	n := exp + 1
	k := len(digits)
	var out string
	switch {
	case k <= n && n <= 21:
		out = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		out = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		out = "0." + strings.Repeat("0", -n) + digits
	default:
		// Exponent notation: d[.ddd]e±x with x = n-1.
		if k == 1 {
			out = digits + "e"
		} else {
			out = digits[:1] + "." + digits[1:] + "e"
		}
		x := n - 1
		if x >= 0 {
			out += "+" + strconv.Itoa(x)
		} else {
			out += "-" + strconv.Itoa(-x)
		}
	}
	if neg {
		b.WriteByte('-')
	}
	b.WriteString(out)
	return nil
}
