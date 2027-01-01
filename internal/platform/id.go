package platform

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Prefix is the type tag written in front of a ULID identifier ("owner_...", "tok_...").
type Prefix string

// Every identifier prefix SuzumeMCP issues.
const (
	PrefixOwner          Prefix = "owner_"
	PrefixAI             Prefix = "ai_"
	PrefixNode           Prefix = "node_"
	PrefixJob            Prefix = "job_"
	PrefixFile           Prefix = "file_"
	PrefixShare          Prefix = "shr_"
	PrefixUpload         Prefix = "upl_"
	PrefixPairing        Prefix = "pair_"
	PrefixNodeRequest    Prefix = "nreq_"
	PrefixApproval       Prefix = "apr_"
	PrefixThread         Prefix = "thr_"
	PrefixPost           Prefix = "post_"
	PrefixMail           Prefix = "mail_"
	PrefixAttachment     Prefix = "att_"
	PrefixGrant          Prefix = "gr_"
	PrefixStop           Prefix = "stop_"
	PrefixGuide          Prefix = "gd_"
	PrefixTokenFamily    Prefix = "tf_"
	PrefixToken          Prefix = "tok_"
	PrefixOAuthClient    Prefix = "cli_"
	PrefixAuthRequest    Prefix = "oar_"
	PrefixConsoleSession Prefix = "cs_"
	PrefixChallenge      Prefix = "chl_"
	PrefixStreamEpoch    Prefix = "ep_"
	PrefixWebAuthn       Prefix = "wac_"
	PrefixTOTP           Prefix = "totp_"
	PrefixDeviceKey      Prefix = "dk_"
	PrefixReauthToken    Prefix = "rea_"
	// PR-11: node group ('ng_' + ULID, plan §2.3.4 node_groups.id) and
	// mcp_aliases entries ('al_' + ULID).
	PrefixNodeGroup Prefix = "ng_"
	PrefixAlias     Prefix = "al_"
)

// AllPrefixes lists every registered identifier prefix.
var AllPrefixes = []Prefix{
	PrefixOwner, PrefixAI, PrefixNode, PrefixJob, PrefixFile, PrefixShare,
	PrefixUpload, PrefixPairing, PrefixNodeRequest, PrefixApproval, PrefixThread,
	PrefixPost, PrefixMail, PrefixAttachment, PrefixGrant, PrefixStop, PrefixGuide,
	PrefixTokenFamily, PrefixToken, PrefixOAuthClient, PrefixAuthRequest, PrefixConsoleSession, PrefixChallenge, PrefixStreamEpoch,
	PrefixWebAuthn, PrefixTOTP, PrefixDeviceKey, PrefixReauthToken,
	PrefixNodeGroup, PrefixAlias,
}

var prefixSet = func() map[Prefix]struct{} {
	m := make(map[Prefix]struct{}, len(AllPrefixes))
	for _, p := range AllPrefixes {
		m[p] = struct{}{}
	}
	return m
}()

// IsValid reports whether p is one of the registered prefixes.
func (p Prefix) IsValid() bool {
	_, ok := prefixSet[p]
	return ok
}

const (
	ulidLen           = 26
	crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// Errors returned by identifier and name validation.
var (
	ErrInvalidPrefix = errors.New("platform: invalid id prefix")
	ErrInvalidID     = errors.New("platform: invalid id")
	ErrReservedName  = errors.New("platform: reserved name")
	ErrInvalidName   = errors.New("platform: invalid name")
)

// Generator issues strictly monotonic prefixed ULIDs (48-bit millisecond
// timestamp + 80-bit randomness, Crockford Base32). It is safe for concurrent
// use: successive calls return strictly increasing identifiers even within the
// same millisecond or when the clock steps backwards.
type Generator struct {
	mu      sync.Mutex
	clock   Clock
	entropy io.Reader
	started bool
	lastMs  int64
	lastEnt [10]byte
}

// NewGenerator returns a Generator that reads time from clock and entropy from
// crypto/rand.Reader. A nil clock means RealClock.
func NewGenerator(clock Clock) *Generator { return NewGeneratorWith(clock, rand.Reader) }

// NewGeneratorWith is NewGenerator with an explicit entropy source. A nil
// entropy source means crypto/rand.Reader.
func NewGeneratorWith(clock Clock, entropy io.Reader) *Generator {
	if clock == nil {
		clock = RealClock{}
	}
	if entropy == nil {
		entropy = rand.Reader
	}
	return &Generator{clock: clock, entropy: entropy}
}

// DefaultGenerator backs NewID.
var DefaultGenerator = NewGenerator(RealClock{})

// NewID returns a new identifier using DefaultGenerator.
func NewID(prefix Prefix) (string, error) { return DefaultGenerator.New(prefix) }

// New returns "<prefix><26-character ULID>".
func (g *Generator) New(prefix Prefix) (string, error) {
	if !prefix.IsValid() {
		return "", fmt.Errorf("%w: %q", ErrInvalidPrefix, string(prefix))
	}
	ms, ent, err := g.next()
	if err != nil {
		return "", err
	}
	return string(prefix) + encodeULID(ms, ent), nil
}

func (g *Generator) next() (int64, [10]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.clock.Now().UnixMilli()
	var ent [10]byte
	switch {
	case !g.started || now > g.lastMs:
		if _, err := io.ReadFull(g.entropy, ent[:]); err != nil {
			return 0, ent, fmt.Errorf("platform: read id entropy: %w", err)
		}
		g.lastMs = now
		g.started = true
	default:
		// Same millisecond, or the wall clock stepped backwards: keep the
		// identifier sequence monotonic by incrementing the previous random part.
		ent = g.lastEnt
		if !increment80(&ent) {
			// 80 bits exhausted within one millisecond: borrow the next one.
			ent = [10]byte{}
			g.lastMs++
		}
	}
	g.lastEnt = ent
	return g.lastMs, ent, nil
}

// increment80 adds one to b as a big-endian 80-bit unsigned integer. It reports
// false when b overflowed (wrapped to zero).
func increment80(b *[10]byte) bool {
	for i := len(b) - 1; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			return true
		}
	}
	return false
}

// encodeULID renders ms (48 bits) and ent (80 bits) as a 26-character ULID:
// 10 characters of timestamp (with two leading zero bits) and 16 characters of
// randomness.
func encodeULID(ms int64, ent [10]byte) string {
	var out [ulidLen]byte
	u := uint64(ms)
	out[0] = crockfordAlphabet[(u>>45)&0x07]
	out[1] = crockfordAlphabet[(u>>40)&0x1F]
	out[2] = crockfordAlphabet[(u>>35)&0x1F]
	out[3] = crockfordAlphabet[(u>>30)&0x1F]
	out[4] = crockfordAlphabet[(u>>25)&0x1F]
	out[5] = crockfordAlphabet[(u>>20)&0x1F]
	out[6] = crockfordAlphabet[(u>>15)&0x1F]
	out[7] = crockfordAlphabet[(u>>10)&0x1F]
	out[8] = crockfordAlphabet[(u>>5)&0x1F]
	out[9] = crockfordAlphabet[u&0x1F]

	hi := binary.BigEndian.Uint64(ent[:8])
	lo := uint16(ent[8])<<8 | uint16(ent[9])
	for i := 0; i < 16; i++ {
		shift := 75 - 5*i
		var v uint64
		switch {
		case shift >= 16:
			// Bits 16..79 of the 80-bit value are held by hi.
			v = (hi >> (shift - 16)) & 0x1F
		default:
			// The group spans the low 16 bits of hi and lo.
			v = ((((hi & 0xFFFF) << 16) | uint64(lo)) >> shift) & 0x1F
		}
		out[10+i] = crockfordAlphabet[v]
	}
	return string(out[:])
}

func crockfordValue(c byte) (uint64, bool) {
	switch {
	case c >= '0' && c <= '9':
		return uint64(c - '0'), true
	case c >= 'A' && c <= 'Z' && c != 'I' && c != 'L' && c != 'O' && c != 'U':
		idx := strings.IndexByte(crockfordAlphabet, c)
		if idx < 0 {
			return 0, false
		}
		return uint64(idx), true
	default:
		return 0, false
	}
}

// isValidULID reports whether s is a canonical 26-character ULID whose
// 48-bit timestamp fits in the legal range (first character 0-7).
func isValidULID(s string) bool {
	if len(s) != ulidLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		v, ok := crockfordValue(s[i])
		if !ok {
			return false
		}
		if i == 0 && v > 7 {
			return false
		}
	}
	return true
}

// decodeULID parses a canonical ULID into its millisecond timestamp and 80-bit
// entropy. It returns false for a malformed ULID.
func decodeULID(s string) (int64, [10]byte, bool) {
	var ent [10]byte
	if !isValidULID(s) {
		return 0, ent, false
	}
	var ms uint64
	for i := 0; i < 10; i++ {
		v, _ := crockfordValue(s[i])
		ms = ms<<5 | v
	}
	for i := 0; i < 16; i++ {
		v, _ := crockfordValue(s[10+i])
		for b := 0; b < 5; b++ {
			bit := (v >> (4 - b)) & 1
			pos := i*5 + b
			ent[pos/8] |= byte(bit << (7 - pos%8))
		}
	}
	return int64(ms), ent, true
}

func splitID(id string) (prefix Prefix, rest string, ok bool) {
	i := strings.IndexByte(id, '_')
	if i <= 0 {
		return "", "", false
	}
	return Prefix(id[:i+1]), id[i+1:], true
}

// ParseID returns the prefix of a well-formed identifier
// ("<known prefix><26-character ULID>"), or an error wrapping ErrInvalidID.
func ParseID(id string) (Prefix, error) {
	prefix, rest, ok := splitID(id)
	if !ok || !prefix.IsValid() || !isValidULID(rest) {
		return "", fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return prefix, nil
}

// ValidateID checks that id is a well-formed identifier carrying prefix.
func ValidateID(prefix Prefix, id string) error {
	if !prefix.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidPrefix, string(prefix))
	}
	if !strings.HasPrefix(id, string(prefix)) {
		return fmt.Errorf("%w: %q does not start with %q", ErrInvalidID, id, string(prefix))
	}
	if !isValidULID(id[len(prefix):]) {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return nil
}

// IsValidID reports whether id is a registered prefix followed by a valid ULID.
func IsValidID(id string) bool {
	_, err := ParseID(id)
	return err == nil
}

// MaxNameLength is the longest caller-supplied name ValidateName accepts, in bytes.
const MaxNameLength = 64

// ReservedNames lists words that may never be used as a caller-supplied name,
// handle, alias or path component: SuzumeMCP and its entry profiles reserve
// them as built-in identifiers or routing words. Matching ignores case and
// surrounding whitespace.
var ReservedNames = []string{
	"system", "admin", "console", "owner", "all", "default", "null", "self", "me",
	"root", "internal", "server", "node", "nodes", "api", "board", "mcp", "oauth",
	"local", "localhost", "public", "private", "anonymous", "guest", "nobody",
	"everyone", "service", "suzume", "suzumemcp", "screenshots", "well-known",
	"profile", "profiles", "errors", "health", "version", "doctor", "undefined",
	"true", "false",
}

var reservedNameSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(ReservedNames))
	for _, n := range ReservedNames {
		m[n] = struct{}{}
	}
	return m
}()

// IsReservedName reports whether s is a reserved word (case-insensitive).
func IsReservedName(s string) bool {
	_, ok := reservedNameSet[strings.ToLower(strings.TrimSpace(s))]
	return ok
}

// ValidateName checks a caller-supplied name or handle: non-empty, at most
// MaxNameLength bytes, valid UTF-8 without control characters, no surrounding
// whitespace, and not a reserved word (ErrReservedName).
func ValidateName(name string) error {
	switch {
	case name == "" || strings.TrimSpace(name) != name:
		return fmt.Errorf("%w: empty or surrounded by whitespace", ErrInvalidName)
	case len(name) > MaxNameLength:
		return fmt.Errorf("%w: longer than %d bytes", ErrInvalidName, MaxNameLength)
	case !utf8.ValidString(name):
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidName)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: contains a control character", ErrInvalidName)
		}
	}
	if IsReservedName(name) {
		return fmt.Errorf("%w: %q", ErrReservedName, name)
	}
	return nil
}

// UnixMilli is a small helper so callers can decode the timestamp of an ID
// they already validated with ParseID or ValidateID.
func UnixMilli(id string) (time.Time, bool) {
	prefix, rest, ok := splitID(id)
	if !ok || !prefix.IsValid() {
		return time.Time{}, false
	}
	ms, _, ok := decodeULID(rest)
	if !ok {
		return time.Time{}, false
	}
	return time.UnixMilli(ms).UTC(), true
}
