// Package guardrails is the L2 domain for the guardrails, settings,
// experimental_features and mcp_aliases documents (ETag optimistic locking,
// If-Match required) and their validation.
//
// Every document lives in config_docs (name in guardrails / settings /
// features / mcp_aliases). The individual rule rows of the guardrails table
// are the second half of the guardrails surface: the document carries the
// global deny_paths / command_rules lists, the table carries scoped rules
// created through /console/v0/guardrails/rules.
//
// Dependencies: store, platform (L0-L1).
package guardrails

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Document names in config_docs.
const (
	DocGuardrails = "guardrails"
	DocSettings   = "settings"
	DocFeatures   = "features"
	DocMCPAliases = "mcp_aliases"
)

// Limits applied to every document body.
const (
	maxDocBytes     = 256 * 1024
	maxPatternChars = 1024
	maxRulesPerKind = 1024
	maxAliases      = 512
	maxFeatureKeys  = 512
	maxSettingInt   = 1 << 50
	maxNameChars    = 128
)

var featureKeyRe = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
var aliasNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Service is the guardrails/settings/features/aliases domain service.
type Service struct {
	st    *store.Store
	clock platform.Clock
	gen   *platform.Generator
}

// New builds the service. A nil clock uses platform.RealClock; a nil
// generator is built on the clock.
func New(st *store.Store, clock platform.Clock, gen *platform.Generator) *Service {
	if clock == nil {
		clock = platform.RealClock{}
	}
	if gen == nil {
		gen = platform.NewGenerator(clock)
	}
	return &Service{st: st, clock: clock, gen: gen}
}

func (s *Service) now() int64 { return s.clock.Now().Unix() }

func invalid(detail string) *errors.Error { return errors.New("SV_REQ102").WithDetail(detail) }

func precondition(detail string) *errors.Error { return errors.New("SV_REQ402").WithDetail(detail) }

func notFound(detail string) *errors.Error { return errors.New("CO_RES301").WithDetail(detail) }

func internalErr() *errors.Error { return errors.New("SV_SYS902") }

// checkBody bounds and trims a document body.
func checkBody(body []byte) ([]byte, *errors.Error) {
	b := strings.TrimSpace(string(body))
	if b == "" {
		return nil, errors.New("SV_REQ101").WithDetail("request body is required")
	}
	if len(b) > maxDocBytes {
		return nil, errors.New("SV_REQ501").WithDetail("document body is too large")
	}
	if !strings.HasPrefix(b, "{") || !json.Valid([]byte(b)) {
		return nil, errors.New("SV_REQ101").WithDetail("document body must be a JSON object")
	}
	return []byte(b), nil
}

// ---------------------------------------------------------------- guardrails

// GuardrailEntry is one deny_paths / command_rules entry of the document.
type GuardrailEntry struct {
	Pattern string   `json:"pattern"`
	Actions []string `json:"actions,omitempty"`
}

// GuardrailsDoc is the guardrails document body.
type GuardrailsDoc struct {
	DenyPaths    []GuardrailEntry `json:"deny_paths"`
	CommandRules []GuardrailEntry `json:"command_rules"`
}

// Rule view returned by the rules CRUD and the guardrails view.
type Rule struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Scope     string   `json:"scope"`
	TargetID  string   `json:"target_id,omitempty"`
	Pattern   string   `json:"pattern"`
	Actions   []string `json:"actions,omitempty"`
	Priority  int      `json:"priority"`
	Enabled   bool     `json:"enabled"`
	CreatedAt int64    `json:"created_at"`
	UpdatedAt int64    `json:"updated_at"`
}

// GuardrailsView is the GET/PUT /console/v0/guardrails document.
type GuardrailsView struct {
	Name         string           `json:"name"`
	Version      int64            `json:"version"`
	ETag         string           `json:"etag"`
	DenyPaths    []GuardrailEntry `json:"deny_paths"`
	CommandRules []GuardrailEntry `json:"command_rules"`
	Rules        []Rule           `json:"rules"`
	UpdatedAt    int64            `json:"updated_at,omitempty"`
	UpdatedBy    string           `json:"updated_by,omitempty"`
}

// RuleInput is the POST/PUT body of /console/v0/guardrails/rules.
type RuleInput struct {
	Kind     string   `json:"kind"`
	Scope    string   `json:"scope"`
	TargetID string   `json:"target_id,omitempty"`
	Pattern  string   `json:"pattern"`
	Actions  []string `json:"actions,omitempty"`
	Priority int      `json:"priority"`
	Enabled  *bool    `json:"enabled,omitempty"`
}

func validActions(actions []string) *errors.Error {
	if len(actions) > 16 {
		return invalid("actions has too many entries")
	}
	for _, a := range actions {
		if a == "" || len(a) > 64 {
			return invalid("actions entries must be 1..64 characters")
		}
		for i := 0; i < len(a); i++ {
			c := a[i]
			if !((c >= 'a' && c <= 'z') || c == '_' || c == '*' || c == ':') {
				return invalid("actions entries may contain only a-z, underscore, colon and *")
			}
		}
	}
	return nil
}

func validPattern(kind, pat string) *errors.Error {
	if pat == "" || len(pat) > maxPatternChars {
		return invalid("pattern is required and must be at most 1024 characters")
	}
	for i := 0; i < len(pat); i++ {
		if pat[i] < 0x20 || pat[i] == 0x7f {
			return invalid("pattern contains a control character")
		}
	}
	if kind == store.GuardrailKindDenyPath {
		if !strings.HasPrefix(pat, "/") && !strings.HasPrefix(pat, `\`) && !(len(pat) >= 2 && pat[1] == ':') {
			return invalid("deny_path pattern must be an absolute path")
		}
	}
	return nil
}

// parseGuardrailsDoc parses and validates a guardrails document body. Entries
// given as a bare string are accepted as {pattern: "<string>"}.
func parseGuardrailsDoc(body []byte) (*GuardrailsDoc, *errors.Error) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return &GuardrailsDoc{DenyPaths: []GuardrailEntry{}, CommandRules: []GuardrailEntry{}}, nil
	}
	var raw struct {
		DenyPaths    []json.RawMessage `json:"deny_paths"`
		CommandRules []json.RawMessage `json:"command_rules"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, invalid("guardrails document may contain only deny_paths and command_rules")
	}
	doc := &GuardrailsDoc{DenyPaths: []GuardrailEntry{}, CommandRules: []GuardrailEntry{}}
	parseList := func(kind string, in []json.RawMessage) ([]GuardrailEntry, *errors.Error) {
		if len(in) > maxRulesPerKind {
			return nil, invalid("too many guardrail entries")
		}
		out := make([]GuardrailEntry, 0, len(in))
		for _, r := range in {
			var str string
			if err := json.Unmarshal(r, &str); err == nil {
				if verr := validPattern(kind, str); verr != nil {
					return nil, verr
				}
				out = append(out, GuardrailEntry{Pattern: str})
				continue
			}
			var e GuardrailEntry
			d := json.NewDecoder(strings.NewReader(string(r)))
			d.DisallowUnknownFields()
			if err := d.Decode(&e); err != nil {
				return nil, invalid("guardrail entry must be a pattern string or {pattern, actions}")
			}
			if verr := validPattern(kind, e.Pattern); verr != nil {
				return nil, verr
			}
			if verr := validActions(e.Actions); verr != nil {
				return nil, verr
			}
			out = append(out, e)
		}
		return out, nil
	}
	var e *errors.Error
	if doc.DenyPaths, e = parseList(store.GuardrailKindDenyPath, raw.DenyPaths); e != nil {
		return nil, e
	}
	if doc.CommandRules, e = parseList(store.GuardrailKindCommandRule, raw.CommandRules); e != nil {
		return nil, e
	}
	return doc, nil
}

func ruleView(g store.Guardrail) Rule {
	v := Rule{ID: g.ID, Kind: g.Kind, Scope: g.Scope, TargetID: g.TargetID, Pattern: g.Pattern, Priority: g.Priority, Enabled: g.Enabled, CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt}
	if strings.TrimSpace(g.ActionsJSON) != "" {
		_ = json.Unmarshal([]byte(g.ActionsJSON), &v.Actions)
	}
	return v
}

// GetGuardrails returns the guardrails document and the table rules with the
// document ETag.
func (s *Service) GetGuardrails(ctx context.Context) (*GuardrailsView, *errors.Error) {
	doc, err := s.st.ConfigDocGet(ctx, DocGuardrails)
	if err != nil {
		return nil, internalErr()
	}
	parsed, e := parseGuardrailsDoc([]byte(doc.BodyJSON))
	if e != nil {
		// A stored document that no longer parses is reported as empty lists
		// rather than trusted.
		parsed = &GuardrailsDoc{DenyPaths: []GuardrailEntry{}, CommandRules: []GuardrailEntry{}}
	}
	rows, rerr := s.st.GuardrailList(ctx)
	if rerr != nil {
		return nil, internalErr()
	}
	rules := make([]Rule, 0, len(rows))
	for _, g := range rows {
		rules = append(rules, ruleView(g))
	}
	return &GuardrailsView{
		Name: DocGuardrails, Version: doc.Version, ETag: doc.ETag,
		DenyPaths: parsed.DenyPaths, CommandRules: parsed.CommandRules, Rules: rules,
		UpdatedAt: doc.UpdatedAt, UpdatedBy: doc.UpdatedBy,
	}, nil
}

// PutGuardrails replaces the guardrails document under optimistic locking:
// If-Match is required and a mismatch is 412 SV_REQ402.
func (s *Service) PutGuardrails(ctx context.Context, ifMatch string, body []byte, updatedBy string) (*GuardrailsView, *errors.Error) {
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch == "" {
		return nil, precondition("If-Match header with the current ETag is required")
	}
	b, e := checkBody(body)
	if e != nil {
		return nil, e
	}
	doc, perr := parseGuardrailsDoc(b)
	if perr != nil {
		return nil, perr
	}
	norm, merr := json.Marshal(doc)
	if merr != nil {
		return nil, internalErr()
	}
	_, err := s.st.ConfigDocPut(ctx, DocGuardrails, string(norm), ifMatch, updatedBy, s.now())
	if err != nil {
		if store.IsKind(err, store.KindConflict) {
			return nil, precondition("If-Match does not match the current ETag")
		}
		return nil, internalErr()
	}
	return s.GetGuardrails(ctx)
}

func normalizeRuleInput(in RuleInput, existing *store.Guardrail, now int64) (store.Guardrail, *errors.Error) {
	g := store.Guardrail{Kind: in.Kind, Scope: in.Scope, TargetID: strings.TrimSpace(in.TargetID), Pattern: in.Pattern, Priority: in.Priority, Enabled: true, UpdatedAt: now}
	if existing != nil {
		g = *existing
		g.UpdatedAt = now
		if in.Kind != "" {
			g.Kind = in.Kind
		}
		if in.Scope != "" {
			g.Scope = in.Scope
		}
		if in.Pattern != "" {
			g.Pattern = in.Pattern
		}
		if in.TargetID != "" {
			g.TargetID = strings.TrimSpace(in.TargetID)
		}
		g.Priority = in.Priority
	}
	if in.Enabled != nil {
		g.Enabled = *in.Enabled
	}
	if in.Actions != nil {
		b, err := json.Marshal(in.Actions)
		if err != nil {
			return store.Guardrail{}, invalid("actions is invalid")
		}
		g.ActionsJSON = string(b)
	}
	switch g.Kind {
	case store.GuardrailKindDenyPath, store.GuardrailKindCommandRule:
	default:
		return store.Guardrail{}, invalid("kind must be deny_path or command_rule")
	}
	switch g.Scope {
	case store.GuardrailScopeGlobal, store.GuardrailScopePrincipal, store.GuardrailScopeNode:
	default:
		return store.Guardrail{}, invalid("scope must be global, principal or node")
	}
	if g.Scope == store.GuardrailScopeGlobal {
		g.TargetID = ""
	} else if g.TargetID == "" || len(g.TargetID) > maxNameChars {
		return store.Guardrail{}, invalid("target_id is required for a principal or node scoped rule")
	}
	if e := validPattern(g.Kind, g.Pattern); e != nil {
		return store.Guardrail{}, e
	}
	if g.ActionsJSON != "" {
		var acts []string
		if err := json.Unmarshal([]byte(g.ActionsJSON), &acts); err != nil {
			return store.Guardrail{}, invalid("actions must be an array of strings")
		}
		if e := validActions(acts); e != nil {
			return store.Guardrail{}, e
		}
	}
	if g.Priority < 0 || g.Priority > 1000000 {
		return store.Guardrail{}, invalid("priority must be 0..1000000")
	}
	return g, nil
}

// CreateRule adds one guardrails table rule.
func (s *Service) CreateRule(ctx context.Context, in RuleInput) (*Rule, *errors.Error) {
	now := s.now()
	if in.Kind == "" {
		in.Kind = store.GuardrailKindDenyPath
	}
	if in.Scope == "" {
		in.Scope = store.GuardrailScopeGlobal
	}
	g, e := normalizeRuleInput(in, nil, now)
	if e != nil {
		return nil, e
	}
	id, gerr := s.gen.New(platform.PrefixGrant)
	if gerr != nil {
		return nil, internalErr()
	}
	g.ID, g.CreatedAt = id, now
	if err := s.st.GuardrailCreate(ctx, g); err != nil {
		return nil, internalErr()
	}
	v := ruleView(g)
	return &v, nil
}

// UpdateRule replaces one guardrails table rule.
func (s *Service) UpdateRule(ctx context.Context, id string, in RuleInput) (*Rule, *errors.Error) {
	existing, err := s.st.GuardrailGet(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, notFound("guardrail rule does not exist")
		}
		return nil, internalErr()
	}
	g, e := normalizeRuleInput(in, &existing, s.now())
	if e != nil {
		return nil, e
	}
	found, uerr := s.st.GuardrailUpdate(ctx, g)
	if uerr != nil {
		return nil, internalErr()
	}
	if !found {
		return nil, notFound("guardrail rule does not exist")
	}
	v := ruleView(g)
	return &v, nil
}

// DeleteRule removes one guardrails table rule.
func (s *Service) DeleteRule(ctx context.Context, id string) *errors.Error {
	found, err := s.st.GuardrailDelete(ctx, id)
	if err != nil {
		return internalErr()
	}
	if !found {
		return notFound("guardrail rule does not exist")
	}
	return nil
}

// ---------------------------------------------------------------- settings

// Settings is the settings document body. Unknown keys are rejected.
type Settings struct {
	ShareEnabled       bool            `json:"share_enabled"`
	ShareMaxHits       int             `json:"share_max_hits"`
	ShareTTLSec        int             `json:"share_ttl_sec"`
	StorageMaxBytes    int64           `json:"storage_max_bytes"`
	ScreenshotTTLSec   int             `json:"screenshot_ttl_sec"`
	ScreenshotMaxCount int             `json:"screenshot_max_count"`
	ContentMaxBytes    int64           `json:"content_max_bytes"`
	EventsMaxBytes     int64           `json:"events_max_bytes_per_job"`
	MaxEventsPerJob    int             `json:"max_events_per_job"`
	AuditRetentionSec  int64           `json:"audit_retention_sec"`
	EventsRetention    EventsRetention `json:"events_retention"`
	// AllowedMime is the server-wide MIME allow-list (case-insensitive
	// type/subtype patterns with '*' wildcards, e.g. "text/*"). It is
	// enforced on /server writes and /api/v0/uploads completion with
	// SV_FIL104 MIME_NOT_ALLOWED. Empty allows every MIME type.
	AllowedMime []string `json:"allowed_mime,omitempty"`
}

// EventsRetention is the event registry retention window (plan §2.3.9:
// "保持窓（件数・日数の既定は settings.events_retention）"): at most MaxCount
// events and nothing older than MaxAgeSec seconds are retained.
type EventsRetention struct {
	MaxCount  int   `json:"max_count"`
	MaxAgeSec int64 `json:"max_age_sec"`
}

// DefaultEventsRetention is the default events retention window.
func DefaultEventsRetention() EventsRetention {
	return EventsRetention{MaxCount: 10000, MaxAgeSec: 7 * 86400}
}

// DefaultSettings returns the settings a never-written document reports.
func DefaultSettings() Settings {
	return Settings{
		ShareEnabled:       true,
		ShareMaxHits:       3,
		ShareTTLSec:        86400,
		StorageMaxBytes:    1 << 30,
		ScreenshotTTLSec:   86400,
		ScreenshotMaxCount: 200,
		ContentMaxBytes:    1 << 30,
		EventsMaxBytes:     1 << 20,
		MaxEventsPerJob:    10000,
		AuditRetentionSec:  0,
		EventsRetention:    DefaultEventsRetention(),
	}
}

// SettingsView is the GET/PUT /console/v0/settings document.
type SettingsView struct {
	Name      string   `json:"name"`
	Version   int64    `json:"version"`
	ETag      string   `json:"etag"`
	Settings  Settings `json:"settings"`
	UpdatedAt int64    `json:"updated_at,omitempty"`
	UpdatedBy string   `json:"updated_by,omitempty"`
}

func validateSettings(v Settings) *errors.Error {
	checkInt := func(name string, val, lo, hi int64) *errors.Error {
		if val < lo || val > hi {
			return invalid(name + " is out of range")
		}
		return nil
	}
	if e := checkInt("share_max_hits", int64(v.ShareMaxHits), 1, 1000000); e != nil {
		return e
	}
	if e := checkInt("share_ttl_sec", int64(v.ShareTTLSec), 0, int64(maxSettingInt)); e != nil {
		return e
	}
	if e := checkInt("storage_max_bytes", v.StorageMaxBytes, 0, maxSettingInt); e != nil {
		return e
	}
	if e := checkInt("screenshot_ttl_sec", int64(v.ScreenshotTTLSec), 0, int64(maxSettingInt)); e != nil {
		return e
	}
	if e := checkInt("screenshot_max_count", int64(v.ScreenshotMaxCount), 0, 10000000); e != nil {
		return e
	}
	if e := checkInt("content_max_bytes", v.ContentMaxBytes, 0, maxSettingInt); e != nil {
		return e
	}
	if e := checkInt("events_max_bytes_per_job", v.EventsMaxBytes, 0, maxSettingInt); e != nil {
		return e
	}
	if e := checkInt("max_events_per_job", int64(v.MaxEventsPerJob), 1, 10000000); e != nil {
		return e
	}
	if e := checkInt("audit_retention_sec", v.AuditRetentionSec, 0, int64(maxSettingInt)); e != nil {
		return e
	}
	if v.EventsRetention.MaxCount == 0 && v.EventsRetention.MaxAgeSec == 0 {
		// Zero value keeps the defaults (a document written before the field
		// existed decodes to zero values).
		return nil
	}
	if e := checkInt("events_retention.max_count", int64(v.EventsRetention.MaxCount), 1, 10000000); e != nil {
		return e
	}
	if e := checkInt("events_retention.max_age_sec", v.EventsRetention.MaxAgeSec, 1, int64(maxSettingInt)); e != nil {
		return e
	}
	if len(v.AllowedMime) > 128 {
		return invalid("allowed_mime has too many entries")
	}
	for _, p := range v.AllowedMime {
		if !validMimePattern(p) {
			return invalid("allowed_mime entries must be type/subtype patterns such as */*, text/* or image/png")
		}
	}
	return nil
}

// validMimePattern accepts a case-insensitive type/subtype MIME pattern with
// '*' wildcards ("*/*", "text/*", "image/png"). Parameters are not allowed.
func validMimePattern(p string) bool {
	v := strings.TrimSpace(p)
	if v == "" || len(v) > 128 {
		return false
	}
	t, st, ok := strings.Cut(v, "/")
	if !ok || t == "" || st == "" || strings.Contains(st, "/") {
		return false
	}
	for _, part := range []string{t, st} {
		if part == "*" {
			continue
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '+' || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func parseSettings(body string) (Settings, *errors.Error) {
	out := DefaultSettings()
	if strings.TrimSpace(body) == "" {
		return out, nil
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return Settings{}, invalid("settings document has an unknown key or wrong type")
	}
	if e := validateSettings(out); e != nil {
		return Settings{}, e
	}
	return out, nil
}

// GetSettings returns the settings document.
func (s *Service) GetSettings(ctx context.Context) (*SettingsView, *errors.Error) {
	doc, err := s.st.ConfigDocGet(ctx, DocSettings)
	if err != nil {
		return nil, internalErr()
	}
	cur, e := parseSettings(doc.BodyJSON)
	if e != nil {
		cur = DefaultSettings()
	}
	return &SettingsView{Name: DocSettings, Version: doc.Version, ETag: doc.ETag, Settings: cur, UpdatedAt: doc.UpdatedAt, UpdatedBy: doc.UpdatedBy}, nil
}

// PutSettings replaces the settings document under If-Match optimistic locking.
func (s *Service) PutSettings(ctx context.Context, ifMatch string, body []byte, updatedBy string) (*SettingsView, *errors.Error) {
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch == "" {
		return nil, precondition("If-Match header with the current ETag is required")
	}
	b, e := checkBody(body)
	if e != nil {
		return nil, e
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	in := DefaultSettings()
	if err := dec.Decode(&in); err != nil {
		return nil, invalid("settings document has an unknown key or wrong type")
	}
	if e := validateSettings(in); e != nil {
		return nil, e
	}
	norm, merr := json.Marshal(in)
	if merr != nil {
		return nil, internalErr()
	}
	_, err := s.st.ConfigDocPut(ctx, DocSettings, string(norm), ifMatch, updatedBy, s.now())
	if err != nil {
		if store.IsKind(err, store.KindConflict) {
			return nil, precondition("If-Match does not match the current ETag")
		}
		return nil, internalErr()
	}
	return s.GetSettings(ctx)
}

// ---------------------------------------------------------------- features

// FeaturesDoc is the features document body.
type FeaturesDoc struct {
	ExperimentalFeatures map[string]bool `json:"experimental_features"`
	MCP                  MCPFeatures     `json:"mcp"`
}

// MCPFeatures are the mcp.* feature flags (plan §4.1 features map).
type MCPFeatures struct {
	AIToolsEnabled      bool `json:"ai_tools_enabled"`
	StaticBearerEnabled bool `json:"static_bearer_enabled"`
}

// FeaturesView is the GET/PUT /console/v0/features document.
type FeaturesView struct {
	Name      string      `json:"name"`
	Version   int64       `json:"version"`
	ETag      string      `json:"etag"`
	Features  FeaturesDoc `json:"features"`
	UpdatedAt int64       `json:"updated_at,omitempty"`
	UpdatedBy string      `json:"updated_by,omitempty"`
}

func defaultFeatures() FeaturesDoc {
	return FeaturesDoc{ExperimentalFeatures: map[string]bool{}, MCP: MCPFeatures{}}
}

func validateFeatures(f FeaturesDoc) *errors.Error {
	if len(f.ExperimentalFeatures) > maxFeatureKeys {
		return invalid("too many experimental_features entries")
	}
	for k, v := range f.ExperimentalFeatures {
		if len(k) > maxNameChars || !featureKeyRe.MatchString(k) {
			return invalid("experimental_features keys must be dot-separated lowercase names")
		}
		_ = v
	}
	return nil
}

func parseFeatures(body string) (FeaturesDoc, *errors.Error) {
	out := defaultFeatures()
	if strings.TrimSpace(body) == "" {
		return out, nil
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	var raw struct {
		ExperimentalFeatures map[string]bool `json:"experimental_features"`
		MCP                  *MCPFeatures    `json:"mcp"`
	}
	if err := dec.Decode(&raw); err != nil {
		return FeaturesDoc{}, invalid("features document has an unknown key or wrong type")
	}
	if raw.ExperimentalFeatures != nil {
		out.ExperimentalFeatures = raw.ExperimentalFeatures
	}
	if raw.MCP != nil {
		out.MCP = *raw.MCP
	}
	if e := validateFeatures(out); e != nil {
		return FeaturesDoc{}, e
	}
	return out, nil
}

// GetFeatures returns the features document.
func (s *Service) GetFeatures(ctx context.Context) (*FeaturesView, *errors.Error) {
	doc, err := s.st.ConfigDocGet(ctx, DocFeatures)
	if err != nil {
		return nil, internalErr()
	}
	cur, e := parseFeatures(doc.BodyJSON)
	if e != nil {
		cur = defaultFeatures()
	}
	return &FeaturesView{Name: DocFeatures, Version: doc.Version, ETag: doc.ETag, Features: cur, UpdatedAt: doc.UpdatedAt, UpdatedBy: doc.UpdatedBy}, nil
}

// PutFeatures replaces the features document under If-Match optimistic
// locking. changed is true when the stored document actually changed — the
// caller then flags protocol_reload on every node through the next heartbeat.
func (s *Service) PutFeatures(ctx context.Context, ifMatch string, body []byte, updatedBy string) (view *FeaturesView, changed bool, err *errors.Error) {
	ifMatch = strings.TrimSpace(ifMatch)
	if ifMatch == "" {
		return nil, false, precondition("If-Match header with the current ETag is required")
	}
	b, e := checkBody(body)
	if e != nil {
		return nil, false, e
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var raw struct {
		ExperimentalFeatures map[string]bool `json:"experimental_features"`
		MCP                  *MCPFeatures    `json:"mcp"`
	}
	if derr := dec.Decode(&raw); derr != nil {
		return nil, false, invalid("features document has an unknown key or wrong type")
	}
	next := defaultFeatures()
	if raw.ExperimentalFeatures != nil {
		next.ExperimentalFeatures = raw.ExperimentalFeatures
	}
	if raw.MCP != nil {
		next.MCP = *raw.MCP
	}
	if ve := validateFeatures(next); ve != nil {
		return nil, false, ve
	}
	curDoc, gerr := s.st.ConfigDocGet(ctx, DocFeatures)
	if gerr != nil {
		return nil, false, internalErr()
	}
	prevDoc, _ := parseFeatures(curDoc.BodyJSON)
	norm, merr := json.Marshal(next)
	if merr != nil {
		return nil, false, internalErr()
	}
	prevNorm, _ := json.Marshal(prevDoc)
	changed = string(prevNorm) != string(norm)
	if _, perr := s.st.ConfigDocPut(ctx, DocFeatures, string(norm), ifMatch, updatedBy, s.now()); perr != nil {
		if store.IsKind(perr, store.KindConflict) {
			return nil, false, precondition("If-Match does not match the current ETag")
		}
		return nil, false, internalErr()
	}
	v, ve := s.GetFeatures(ctx)
	return v, changed, ve
}

// ---------------------------------------------------------------- mcp aliases

// MCPAlias is one x.* MCP tool alias.
type MCPAlias struct {
	ID          string `json:"id"`
	Alias       string `json:"alias"`
	Operation   string `json:"operation"`
	NodeID      string `json:"node_id,omitempty"`
	Description string `json:"description,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

// MCPAliasesDoc is the mcp_aliases document body.
type MCPAliasesDoc struct {
	Aliases []MCPAlias `json:"aliases"`
}

// MCPAliasesView is the GET /console/v0/mcp-aliases document.
type MCPAliasesView struct {
	Name      string     `json:"name"`
	Version   int64      `json:"version"`
	ETag      string     `json:"etag"`
	Aliases   []MCPAlias `json:"aliases"`
	UpdatedAt int64      `json:"updated_at,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
}

// MCPAliasInput is the POST /console/v0/mcp-aliases body.
type MCPAliasInput struct {
	Alias       string `json:"alias"`
	Operation   string `json:"operation"`
	NodeID      string `json:"node_id,omitempty"`
	Description string `json:"description,omitempty"`
}

func parseAliasesDoc(body string) MCPAliasesDoc {
	out := MCPAliasesDoc{Aliases: []MCPAlias{}}
	if strings.TrimSpace(body) == "" {
		return out
	}
	var d MCPAliasesDoc
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		return MCPAliasesDoc{Aliases: []MCPAlias{}}
	}
	if d.Aliases == nil {
		d.Aliases = []MCPAlias{}
	}
	return d
}

func (s *Service) aliasDoc(ctx context.Context) (store.ConfigDoc, MCPAliasesDoc, *errors.Error) {
	doc, err := s.st.ConfigDocGet(ctx, DocMCPAliases)
	if err != nil {
		return store.ConfigDoc{}, MCPAliasesDoc{}, internalErr()
	}
	return doc, parseAliasesDoc(doc.BodyJSON), nil
}

// GetMCPAliases returns the alias document.
func (s *Service) GetMCPAliases(ctx context.Context) (*MCPAliasesView, *errors.Error) {
	doc, d, e := s.aliasDoc(ctx)
	if e != nil {
		return nil, e
	}
	return &MCPAliasesView{Name: DocMCPAliases, Version: doc.Version, ETag: doc.ETag, Aliases: d.Aliases, UpdatedAt: doc.UpdatedAt, UpdatedBy: doc.UpdatedBy}, nil
}

func validOperationName(op string) bool {
	if op == "" || len(op) > maxNameChars {
		return false
	}
	parts := strings.Split(op, ".")
	if len(parts) < 3 {
		return false
	}
	for i, p := range parts {
		if p == "" {
			return false
		}
		for j := 0; j < len(p); j++ {
			c := p[j]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				return false
			}
		}
		if i == 0 && p != "x" && p != "dev" && p != "std" {
			return false
		}
	}
	return true
}

// CreateMCPAlias adds one alias. Alias names are unique.
func (s *Service) CreateMCPAlias(ctx context.Context, in MCPAliasInput, updatedBy string) (*MCPAlias, *errors.Error) {
	alias := strings.TrimSpace(in.Alias)
	op := strings.TrimSpace(in.Operation)
	if !aliasNameRe.MatchString(alias) {
		return nil, invalid("alias must match ^[a-z][a-z0-9_]{0,63}$")
	}
	if !validOperationName(op) || !strings.HasPrefix(op, "x.") || strings.Count(op, ".") < 3 {
		return nil, invalid("operation must be an x.* extension name (x.<reverse-domain>.<action>)")
	}
	if len(in.NodeID) > maxNameChars {
		return nil, invalid("node_id is too long")
	}
	if len(in.Description) > 1024 {
		return nil, invalid("description is too long")
	}
	now := s.now()
	for attempt := 0; attempt < 3; attempt++ {
		doc, d, e := s.aliasDoc(ctx)
		if e != nil {
			return nil, e
		}
		if len(d.Aliases) >= maxAliases {
			return nil, invalid("too many mcp aliases")
		}
		for _, a := range d.Aliases {
			if a.Alias == alias {
				return nil, errors.New("SV_REQ401").WithDetail("alias already exists")
			}
		}
		id, gerr := s.gen.New(platform.PrefixAlias)
		if gerr != nil {
			return nil, internalErr()
		}
		a := MCPAlias{ID: id, Alias: alias, Operation: op, NodeID: strings.TrimSpace(in.NodeID), Description: in.Description, CreatedAt: now}
		d.Aliases = append(d.Aliases, a)
		norm, merr := json.Marshal(d)
		if merr != nil {
			return nil, internalErr()
		}
		if _, perr := s.st.ConfigDocPut(ctx, DocMCPAliases, string(norm), doc.ETag, updatedBy, now); perr != nil {
			if store.IsKind(perr, store.KindConflict) {
				continue
			}
			return nil, internalErr()
		}
		return &a, nil
	}
	return nil, precondition("alias document changed concurrently; retry")
}

// DeleteMCPAlias removes one alias by id.
func (s *Service) DeleteMCPAlias(ctx context.Context, id, updatedBy string) *errors.Error {
	if id == "" || len(id) > 128 {
		return notFound("alias does not exist")
	}
	for attempt := 0; attempt < 3; attempt++ {
		doc, d, e := s.aliasDoc(ctx)
		if e != nil {
			return e
		}
		idx := -1
		for i, a := range d.Aliases {
			if a.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return notFound("alias does not exist")
		}
		d.Aliases = append(d.Aliases[:idx], d.Aliases[idx+1:]...)
		norm, merr := json.Marshal(d)
		if merr != nil {
			return internalErr()
		}
		if _, perr := s.st.ConfigDocPut(ctx, DocMCPAliases, string(norm), doc.ETag, updatedBy, s.now()); perr != nil {
			if store.IsKind(perr, store.KindConflict) {
				continue
			}
			return internalErr()
		}
		return nil
	}
	return precondition("alias document changed concurrently; retry")
}
