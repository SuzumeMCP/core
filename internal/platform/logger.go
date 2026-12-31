package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// Redacted replaces every sensitive attribute value in log output.
const Redacted = "[REDACTED]"

// DefaultSensitiveKeys are attribute keys whose values are always replaced by
// Redacted. Keys are compared after normalisation (lower-case, '-' to '_').
// A few families are matched by substring or suffix instead of exact equality:
// anything containing "authorization", "password", "passphrase", "secret",
// "cookie", "credential", "private_key", "api_key" or "apikey", and anything
// ending in "_token", "_tokens", "_pin", "_otp" or "_signature".
var DefaultSensitiveKeys = []string{
	"authorization",
	"proxy_authorization",
	"token",
	"access_token",
	"refresh_token",
	"id_token",
	"secret",
	"client_secret",
	"totp_secret",
	"private_key",
	"private_key_enc",
	"cookie",
	"set_cookie",
	"password",
	"passwd",
	"passphrase",
	"code",
	"auth_code",
	"authorization_code",
	"totp_code",
	"otp_code",
	"recovery_code",
	"verification_code",
	"pin",
	"otp",
	"totp",
	"api_key",
	"apikey",
	"x_api_key",
	"master_key",
	"kek",
	"session",
	"session_id",
	"credential",
	"credentials",
	"signature",
	"wait_cookie",
}

var sensitiveKeyExact = func() map[string]struct{} {
	m := make(map[string]struct{}, len(DefaultSensitiveKeys))
	for _, k := range DefaultSensitiveKeys {
		m[normalizeKey(k)] = struct{}{}
	}
	return m
}()

var (
	sensitiveKeySubstrings = []string{
		"authorization", "password", "passphrase", "secret", "cookie",
		"credential", "private_key", "api_key", "apikey",
	}
	sensitiveKeySuffixes = []string{"_token", "_tokens", "_pin", "_otp", "_signature"}
)

func normalizeKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	return strings.ReplaceAll(k, "-", "_")
}

// IsSensitiveKey reports whether an attribute key names a secret whose value
// must be masked in logs.
func IsSensitiveKey(key string) bool {
	k := normalizeKey(key)
	if k == "" {
		return false
	}
	if _, ok := sensitiveKeyExact[k]; ok {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(k, sub) {
			return true
		}
	}
	for _, suf := range sensitiveKeySuffixes {
		if strings.HasSuffix(k, suf) {
			return true
		}
	}
	return false
}

// NewLogger builds a slog.Logger that writes to w: JSON when format is "json"
// (case-insensitive), human-readable text otherwise. level filters records.
// Sensitive attributes (see DefaultSensitiveKeys) are replaced with Redacted
// before they reach the handler; extraSensitiveKeys adds caller-specific keys
// (matched exactly, case-insensitively, '-' equal to '_').
func NewLogger(w io.Writer, format string, level slog.Level, extraSensitiveKeys ...string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	var base slog.Handler
	if strings.EqualFold(format, "json") {
		base = slog.NewJSONHandler(w, opts)
	} else {
		base = slog.NewTextHandler(w, opts)
	}
	h := &redactHandler{next: base}
	if len(extraSensitiveKeys) > 0 {
		h.extra = make(map[string]struct{}, len(extraSensitiveKeys))
		for _, k := range extraSensitiveKeys {
			h.extra[normalizeKey(k)] = struct{}{}
		}
	}
	return slog.New(h)
}

// redactHandler wraps a slog.Handler and masks sensitive attributes in
// records, WithAttrs and nested groups.
type redactHandler struct {
	next  slog.Handler
	extra map[string]struct{}
}

func (h *redactHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h *redactHandler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(h.redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, nr)
}

func (h *redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	red := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		red = append(red, h.redactAttr(a))
	}
	return &redactHandler{next: h.next.WithAttrs(red), extra: h.extra}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{next: h.next.WithGroup(name), extra: h.extra}
}

func (h *redactHandler) sensitive(key string) bool {
	if IsSensitiveKey(key) {
		return true
	}
	if h.extra != nil {
		_, ok := h.extra[normalizeKey(key)]
		return ok
	}
	return false
}

func (h *redactHandler) redactAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if h.sensitive(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	switch a.Value.Kind() {
	case slog.KindGroup:
		children := a.Value.Group()
		out := make([]slog.Attr, 0, len(children))
		for _, child := range children {
			out = append(out, h.redactAttr(child))
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	case slog.KindAny:
		return slog.Any(a.Key, h.redactAny(a.Value.Any()))
	default:
		return a
	}
}

// redactAny masks sensitive keys inside arbitrary values (maps, slices,
// structs) by passing them through their JSON form. Values that cannot be
// rendered as JSON are replaced by their type name so no secret can leak.
func (h *redactHandler) redactAny(v any) any {
	if v == nil {
		return nil
	}
	if err, ok := v.(error); ok {
		return err.Error()
	}
	switch v.(type) {
	case string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("[unloggable %T]", v)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return fmt.Sprintf("[unloggable %T]", v)
	}
	return h.redactJSON(out)
}

func (h *redactHandler) redactJSON(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if h.sensitive(k) {
				t[k] = Redacted
			} else {
				t[k] = h.redactJSON(child)
			}
		}
		return t
	case []any:
		for i := range t {
			t[i] = h.redactJSON(t[i])
		}
		return t
	default:
		return v
	}
}
