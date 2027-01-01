package files

import (
	"errors"
	"sort"
)

// cp932Decode decodes Windows-31J (CP932 / Shift_JIS) bytes to UTF-8 text.
func cp932Decode(b []byte) (string, error) {
	// Worst case: one rune per input byte (UTF-8 up to 3 bytes for a 2-byte
	// CP932 char, 2 for half-width katakana).
	out := make([]rune, 0, len(b))
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c < 0x80:
			out = append(out, rune(c))
			i++
		case c >= 0xA1 && c <= 0xDF:
			out = append(out, rune(0xFF61+int(c-0xA1)))
			i++
		case (c >= 0x81 && c <= 0x9F) || (c >= 0xE0 && c <= 0xFC):
			if i+1 >= len(b) {
				return "", errors.New("files: truncated CP932 sequence")
			}
			sjis := uint32(c)<<8 | uint32(b[i+1])
			r, ok := cp932LookupDecode(sjis)
			if !ok {
				return "", errors.New("files: invalid CP932 sequence")
			}
			out = append(out, r)
			i += 2
		default:
			return "", errors.New("files: invalid CP932 byte")
		}
	}
	return string(out), nil
}

// cp932Encode encodes UTF-8 text to Windows-31J (CP932 / Shift_JIS).
func cp932Encode(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r < 0x80:
			out = append(out, byte(r&0xFF))
		case r >= 0xFF61 && r <= 0xFF9F:
			out = append(out, byte((0xA1+(r-0xFF61))&0xFF))
		default:
			if r > 0xFFFF {
				return nil, errors.New("files: rune is not representable in CP932")
			}
			sjis, ok := cp932LookupEncode(r)
			if !ok {
				return nil, errors.New("files: rune is not representable in CP932")
			}
			out = append(out, byte((sjis>>8)&0xFF), byte(sjis&0xFF))
		}
	}
	return out, nil
}

func cp932LookupDecode(sjis uint32) (rune, bool) {
	i := sort.Search(len(cp932DecodeTable), func(i int) bool { return cp932DecodeTable[i]>>16 >= sjis })
	if i < len(cp932DecodeTable) && cp932DecodeTable[i]>>16 == sjis {
		return rune(cp932DecodeTable[i] & 0xFFFF), true
	}
	return 0, false
}

func cp932LookupEncode(r rune) (uint32, bool) {
	key := uint32(r)
	i := sort.Search(len(cp932EncodeTable), func(i int) bool { return cp932EncodeTable[i]>>16 >= key })
	if i < len(cp932EncodeTable) && cp932EncodeTable[i]>>16 == key {
		return cp932EncodeTable[i] & 0xFFFF, true
	}
	return 0, false
}
