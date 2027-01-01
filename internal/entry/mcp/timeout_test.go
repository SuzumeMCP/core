package mcpentry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
)

func TestResolveToolTimeout(t *testing.T) {
	// No config and no override falls back to the documented 90s default.
	if got := resolveToolTimeout(Options{}, nil); got != 90*time.Second {
		t.Errorf("resolveToolTimeout(Options{}, nil) = %v, want 90s", got)
	}
	if got := resolveToolTimeout(Options{}, config.Default()); got != 90*time.Second {
		t.Errorf("resolveToolTimeout(default config) = %v, want 90s", got)
	}
	// A Config literal with a zero MCP.ToolTimeoutSec also falls back to 90s.
	if got := resolveToolTimeout(Options{}, &config.Config{}); got != 90*time.Second {
		t.Errorf("resolveToolTimeout(zero config) = %v, want 90s", got)
	}
	// Config.MCP.ToolTimeoutSec is honoured.
	cfg := config.Default()
	cfg.MCP.ToolTimeoutSec = 120
	if got := resolveToolTimeout(Options{}, cfg); got != 120*time.Second {
		t.Errorf("resolveToolTimeout(config 120s) = %v, want 120s", got)
	}
	// An injected Options.ToolTimeout wins over the config value.
	if got := resolveToolTimeout(Options{ToolTimeout: 2 * time.Second}, cfg); got != 2*time.Second {
		t.Errorf("resolveToolTimeout(injected 2s, config 120s) = %v, want 2s", got)
	}
	// The default deadline must leave room for the 60s long-poll maximum.
	if DefaultToolTimeout <= time.Duration(config.MaxEventsLongPollSec)*time.Second {
		t.Errorf("DefaultToolTimeout = %v, want > %ds", DefaultToolTimeout, config.MaxEventsLongPollSec)
	}
}

func assertMCPToolTimeout(t *testing.T, rec *httptest.ResponseRecorder, env rpcEnvelope) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want HTTP 200: %s", rec.Code, rec.Body.String())
	}
	if env.Error != nil {
		t.Fatalf("JSON-RPC error = %+v, want result.isError: true with MC_TOL901", env.Error)
	}
	if code := toolErrorCode(t, env); code != "MC_TOL901" {
		t.Fatalf("tool error code = %q, want MC_TOL901", code)
	}
	text := toolText(t, env)
	var obj struct {
		Code       string `json:"code"`
		Name       string `json:"name"`
		HTTPStatus int    `json:"http_status"`
		Retryable  bool   `json:"retryable"`
	}
	if err := json.Unmarshal([]byte(text), &obj); err != nil {
		t.Fatalf("MC_TOL901 content is not the common error JSON: %v (%q)", err, text)
	}
	if obj.Code != "MC_TOL901" || obj.Name != "MCP_TOOL_TIMEOUT" || obj.HTTPStatus != 504 || !obj.Retryable {
		t.Fatalf("MC_TOL901 error JSON = %+v", obj)
	}
}

func TestToolsCallDeadlineReturnsMCPToolTimeout(t *testing.T) {
	// Deterministic slow tools: the hook blocks until the deadline context is
	// cancelled (no sleeps, no timing guesses). Both shapes are covered: the
	// tool returns an error after the deadline, and the tool returns a normal
	// result after the deadline. Either way the entry must answer MC_TOL901.
	cases := []struct {
		name string
		hook func(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error)
	}{
		{
			name: "tool returns error after deadline",
			hook: func(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error) {
				<-ctx.Done()
				return nil, errors.New("SV_SYS902").WithDetail("context canceled while executing tool")
			},
		},
		{
			name: "tool returns result after deadline",
			hook: func(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error) {
				<-ctx.Done()
				return map[string]any{"ok": true}, nil
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hookCalled bool
			var hasDeadline bool
			hook := tc.hook
			e := newMCPEnvWith(t, func(o *Options) {
				o.ToolTimeout = 50 * time.Millisecond
				o.callTool = func(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error) {
					hookCalled = true
					_, hasDeadline = ctx.Deadline()
					return hook(ctx, principalID, tool, args)
				}
			})
			rec, env := e.modernCall("ai_1", "whoami", map[string]any{}, nil)
			if !hookCalled {
				t.Fatal("injected tool executor was not called")
			}
			if !hasDeadline {
				t.Fatal("tool executor context carries no deadline")
			}
			assertMCPToolTimeout(t, rec, env)
		})
	}
}

func TestToolsCallDeadlineLegacySessionReturnsMCPToolTimeout(t *testing.T) {
	e := newMCPEnvWith(t, func(o *Options) {
		o.ToolTimeout = 50 * time.Millisecond
		o.callTool = func(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error) {
			<-ctx.Done()
			return nil, errors.New("SV_SYS902").WithDetail("context canceled while executing tool")
		}
	})
	// Legacy stateful initialize to obtain an Mcp-Session-Id.
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}`
	recInit := e.do(http.MethodPost, "/mcp", []byte(initBody), e.auth("ai_1"))
	if recInit.Code != http.StatusOK {
		t.Fatalf("initialize = %d %s", recInit.Code, recInit.Body.String())
	}
	sid := recInit.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("initialize returned no Mcp-Session-Id")
	}
	h := e.auth("ai_1")
	h["Mcp-Session-Id"] = sid
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "whoami", "arguments": map[string]any{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := e.do(http.MethodPost, "/mcp", body, h)
	env := decodeEnvelope(t, rec.Body.Bytes())
	assertMCPToolTimeout(t, rec, env)
}

func TestToolsCallFastPathWithInjectedTimeout(t *testing.T) {
	// A healthy tool completes normally under a short injected deadline: the
	// real core runs whoami and briefing; neither is cut short.
	e := newMCPEnvWith(t, func(o *Options) { o.ToolTimeout = 5 * time.Second })
	for _, tool := range []string{"whoami", "briefing"} {
		rec, env := e.modernCall("ai_1", tool, map[string]any{}, nil)
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("%s call = %d %s", tool, rec.Code, rec.Body.String())
		}
		var res struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		}
		if err := json.Unmarshal(env.Result, &res); err != nil {
			t.Fatalf("%s result JSON: %v", tool, err)
		}
		if res.IsError {
			t.Fatalf("%s returned isError:true: %s", tool, env.Result)
		}
		if len(res.Content) != 1 || res.Content[0].Type != "text" {
			t.Fatalf("%s content = %+v", tool, res.Content)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
			t.Fatalf("%s content[0].text is not JSON: %v", tool, err)
		}
		if len(out) == 0 {
			t.Fatalf("%s returned an empty result", tool)
		}
	}
}

func TestToolsCallDefaultTimeoutFromConfig(t *testing.T) {
	// A Config literal with MCP.ToolTimeoutSec unset resolves to the 90s
	// default, never a zero/instant deadline.
	cfg := config.Default()
	cfg.MCP.ToolTimeoutSec = 0
	if got := resolveToolTimeout(Options{}, cfg); got != 90*time.Second {
		t.Fatalf("zero config ToolTimeoutSec resolved to %v, want 90s", got)
	}
	if DefaultToolTimeout != 90*time.Second {
		t.Fatalf("DefaultToolTimeout = %v, want 90s", DefaultToolTimeout)
	}
}
