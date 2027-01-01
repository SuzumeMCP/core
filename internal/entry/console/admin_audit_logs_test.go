package consoleentry

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/store"
)

// Console 監査・ログ area (spec §2.4):
//
//	GET  /console/v0/audit                 audit_logs search (filters + cursor paging)
//	GET  /console/v0/audit/action-types    registered audit action types
//	GET  /console/v0/logs                  merged job/node system logs
//	GET  /console/v0/activity              AI activity list
//	GET  /console/v0/activity/{id}         AI activity detail
//	POST /console/v0/activity/{id}/review  review append (audited)
type auditListResponse struct {
	Entries []struct {
		ID         int64          `json:"id"`
		TS         int64          `json:"ts"`
		ActorType  string         `json:"actor_type"`
		ActorID    string         `json:"actor_id"`
		Action     string         `json:"action"`
		TargetType string         `json:"target_type"`
		TargetID   string         `json:"target_id"`
		Outcome    string         `json:"outcome"`
		Detail     map[string]any `json:"detail"`
	} `json:"entries"`
	Count        int   `json:"count"`
	HasMore      bool  `json:"has_more"`
	NextBeforeID int64 `json:"next_before_id"`
}

type activityViewJSON struct {
	ID           int64          `json:"id"`
	TS           int64          `json:"ts"`
	ActorType    string         `json:"actor_type"`
	ActorID      string         `json:"actor_id"`
	Action       string         `json:"action"`
	TargetID     string         `json:"target_id"`
	Outcome      string         `json:"outcome"`
	Detail       map[string]any `json:"detail"`
	Review       *reviewJSON    `json:"review"`
	Reviews      []reviewJSON   `json:"reviews"`
	Activities   []activityViewJSON
	Count        int   `json:"count"`
	HasMore      bool  `json:"has_more"`
	NextBeforeID int64 `json:"next_before_id"`
}

type reviewJSON struct {
	ID        int64  `json:"id"`
	TS        int64  `json:"ts"`
	ActorType string `json:"actor_type"`
	ActorID   string `json:"actor_id"`
	Decision  string `json:"decision"`
	Note      string `json:"note"`
}

type systemLogsResponse struct {
	Logs []struct {
		ID               string         `json:"id"`
		Source           string         `json:"source"`
		NodeID           string         `json:"node_id"`
		JobID            string         `json:"job_id"`
		Seq              int64          `json:"seq"`
		Message          string         `json:"message"`
		MessageTruncated bool           `json:"message_truncated"`
		Meta             map[string]any `json:"meta"`
		CreatedAt        int64          `json:"created_at"`
	} `json:"logs"`
	Count int `json:"count"`
	Limit int `json:"limit"`
}

func mustUnmarshalBody[T any](t *testing.T, body []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("body is not valid JSON: %v: %s", err, body)
	}
	return v
}

func TestConsoleAuditLogsAndActivityAPI(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	ctx := e.ctx
	now := e.clock.Now().Unix()

	// ---- authentication for all six routes --------------------------------
	routes := []struct{ method, path, body string }{
		{http.MethodGet, PathAudit, ""},
		{http.MethodGet, PathAuditActionTypes, ""},
		{http.MethodGet, PathLogs, ""},
		{http.MethodGet, PathActivity, ""},
		{http.MethodGet, "/console/v0/activity/1", ""},
		{http.MethodPost, "/console/v0/activity/1/review", `{"decision":"approved"}`},
	}
	for _, tc := range routes {
		rec := e.do(tc.method, tc.path, tc.body, nil)
		if rec.Code != http.StatusUnauthorized || errorCodeFrom(t, rec.Body.String()) != "CO_AUT205" {
			t.Errorf("%s %s without cookie = %d %s, want 401 CO_AUT205", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	rawToken := "ai-audit-token-0123456789abcdef"
	if err := e.st.InsertToken(ctx, store.Token{
		ID: "tok_01JQZ00000000000000000092", TokenHash: testSHA256Hex(rawToken),
		TokenType: store.TokenTypeAccess, PrincipalID: testAdminID, Audience: "mcp",
		Scope: "mcp", IssuedAt: now, ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatalf("InsertToken: %v", err)
	}
	for _, tc := range routes {
		rec := e.do(tc.method, tc.path, tc.body, header{"Authorization": "Bearer " + rawToken})
		if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT201" {
			t.Errorf("%s %s with Bearer = %d %s, want 403 CO_AUT201", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// The unsafe review route validates CSRF/Origin like every Console POST.
	rec := e.do(http.MethodPost, "/console/v0/activity/1/review", `{"decision":"approved"}`, nil, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT203" {
		t.Fatalf("POST review without CSRF = %d %s, want 403 CO_AUT203", rec.Code, rec.Body.String())
	}

	if err := e.st.CreatePrincipal(ctx, store.Principal{
		ID: "ai_act", Kind: "ai", Name: "ai_act", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal ai_act: %v", err)
	}
	if err := e.st.CreatePrincipal(ctx, store.Principal{
		ID: "ai_other", Kind: "ai", Name: "ai_other", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal ai_other: %v", err)
	}

	// ---- seed six audit rows with distinct timestamps ---------------------
	record := func(actorType, actorID, action, targetType, targetID, outcome string, detail map[string]any) int64 {
		t.Helper()
		id, err := e.auditor.Record(ctx, e.st, audit.Entry{
			ActorType: actorType, ActorID: actorID, Action: action,
			TargetType: targetType, TargetID: targetID, Outcome: outcome, Detail: detail,
		})
		if err != nil {
			t.Fatalf("audit.Record(%s): %v", action, err)
		}
		return id
	}
	idOwner := record(audit.ActorOwner, testAdminID, audit.ActionStopCreated, "stop", "stop_1", audit.OutcomeSuccess,
		map[string]any{"scope": "node", "token": "audit-secret-token-1"})
	e.clock.Advance(10 * time.Second)
	idAI1 := record(audit.ActorAI, "ai_act", audit.ActionMCPToolCalled, "mcp_tool", "file_read", audit.OutcomeSuccess,
		map[string]any{"tool": "file_read", "arguments": map[string]any{"path": "/secret.txt"}, "access_token": "ai-secret-token-2"})
	e.clock.Advance(10 * time.Second)
	idAIFail := record(audit.ActorAI, "ai_act", audit.ActionMCPToolCalled, "mcp_tool", "file_write", audit.OutcomeFailure,
		map[string]any{"tool": "file_write"})
	e.clock.Advance(10 * time.Second)
	idSettings := record(audit.ActorOwner, testAdminID, audit.ActionSettingsUpdated, "config_doc", "settings", audit.OutcomeSuccess,
		map[string]any{"changed": true})
	e.clock.Advance(10 * time.Second)
	idAIOther := record(audit.ActorAI, "ai_other", audit.ActionMCPToolCalled, "mcp_tool", "mail_send", audit.OutcomeSuccess,
		map[string]any{"tool": "mail_send"})
	e.clock.Advance(10 * time.Second)
	idAILast := record(audit.ActorAI, "ai_act", audit.ActionMCPToolCalled, "mcp_tool", "job_get", audit.OutcomeSuccess,
		map[string]any{"tool": "job_get"})
	allIDs := []int64{idOwner, idAI1, idAIFail, idSettings, idAIOther, idAILast}
	tsOf := func(idx int) int64 { return now + int64(idx)*10 }

	// ---- GET /console/v0/audit -------------------------------------------
	rec = e.do(http.MethodGet, PathAudit, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /audit = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /audit Cache-Control = %q, want no-store", cc)
	}
	if strings.Contains(rec.Body.String(), "audit-secret-token-1") || strings.Contains(rec.Body.String(), "ai-secret-token-2") {
		t.Fatalf("GET /audit leaked a secret value: %s", rec.Body.String())
	}
	all := mustUnmarshalBody[auditListResponse](t, rec.Body.Bytes())
	if all.Count != 6 || len(all.Entries) != 6 || all.HasMore || all.NextBeforeID != 0 {
		t.Fatalf("GET /audit = %+v", all)
	}
	if all.Entries[0].ID != idAILast || all.Entries[5].ID != idOwner {
		t.Fatalf("GET /audit order = %v", []int64{all.Entries[0].ID, all.Entries[5].ID})
	}
	if got := all.Entries[4].Detail["access_token"]; got != "[REDACTED]" {
		t.Errorf("audit detail access_token = %v, want [REDACTED]", got)
	}
	if got := all.Entries[5].Detail["token"]; got != "[REDACTED]" {
		t.Errorf("owner audit detail token = %v, want [REDACTED]", got)
	}

	// Filters.
	cases := []struct {
		name  string
		query string
		want  []int64
	}{
		{"actor_type", "?actor_type=ai", []int64{idAILast, idAIOther, idAIFail, idAI1}},
		{"ai+action+outcome+actor", "?actor_type=ai&action=mcp.tool.called&outcome=success&actor_id=ai_act", []int64{idAILast, idAI1}},
		{"target", "?target_type=mcp_tool&target_id=file_write", []int64{idAIFail}},
		{"outcome", "?outcome=failure", []int64{idAIFail}},
		{"time window", "?since=" + strconv.FormatInt(tsOf(3), 10) + "&until=" + strconv.FormatInt(tsOf(4), 10), []int64{idAIOther, idSettings}},
		{"bound parameter", "?actor_id=" + "%27%20OR%201%3D1%20--", []int64{}},
	}
	for _, tc := range cases {
		rec = e.do(http.MethodGet, PathAudit+tc.query, "", ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: GET /audit%s = %d %s", tc.name, tc.query, rec.Code, rec.Body.String())
		}
		got := mustUnmarshalBody[auditListResponse](t, rec.Body.Bytes())
		if got.Count != len(tc.want) || len(got.Entries) != len(tc.want) {
			t.Fatalf("%s: count = %d entries = %d, want %d (%s)", tc.name, got.Count, len(got.Entries), len(tc.want), rec.Body.String())
		}
		for i, want := range tc.want {
			if got.Entries[i].ID != want {
				t.Errorf("%s: entry[%d] id = %d, want %d", tc.name, i, got.Entries[i].ID, want)
			}
		}
	}

	// Invalid inputs are 400 SV_REQ102 with fixed messages.
	for _, q := range []string{
		"?actor_type=root", "?outcome=maybe", "?since=-1", "?until=abc",
		"?since=200&until=100", "?before_id=-5", "?limit=0", "?limit=501", "?limit=abc",
	} {
		rec = e.do(http.MethodGet, PathAudit+q, "", ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ102" {
			t.Errorf("GET /audit%s = %d %s, want 400 SV_REQ102", q, rec.Code, rec.Body.String())
		}
	}

	// Cursor paging: two pages of 2, then the final page without has_more.
	rec = e.do(http.MethodGet, PathAudit+"?limit=2", "", ls.secureHeaders(), ls.cookie)
	p1 := mustUnmarshalBody[auditListResponse](t, rec.Body.Bytes())
	if p1.Count != 2 || !p1.HasMore || p1.Entries[0].ID != allIDs[5] || p1.Entries[1].ID != allIDs[4] || p1.NextBeforeID != allIDs[4] {
		t.Fatalf("page1 = %+v", p1)
	}
	rec = e.do(http.MethodGet, PathAudit+"?limit=2&before_id="+strconv.FormatInt(p1.NextBeforeID, 10), "", ls.secureHeaders(), ls.cookie)
	p2 := mustUnmarshalBody[auditListResponse](t, rec.Body.Bytes())
	if p2.Count != 2 || !p2.HasMore || p2.Entries[0].ID != allIDs[3] || p2.Entries[1].ID != allIDs[2] || p2.NextBeforeID != allIDs[2] {
		t.Fatalf("page2 = %+v", p2)
	}
	rec = e.do(http.MethodGet, PathAudit+"?limit=2&before_id="+strconv.FormatInt(p2.NextBeforeID, 10), "", ls.secureHeaders(), ls.cookie)
	p3 := mustUnmarshalBody[auditListResponse](t, rec.Body.Bytes())
	if p3.Count != 2 || p3.HasMore || p3.Entries[0].ID != allIDs[1] || p3.Entries[1].ID != allIDs[0] || p3.NextBeforeID != 0 {
		t.Fatalf("page3 = %+v", p3)
	}

	// ---- GET /console/v0/audit/action-types ------------------------------
	rec = e.do(http.MethodGet, PathAuditActionTypes, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /audit/action-types = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /audit/action-types Cache-Control = %q, want no-store", cc)
	}
	var actionTypes struct {
		ActionTypes []string `json:"action_types"`
		Count       int      `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &actionTypes); err != nil {
		t.Fatalf("action-types body: %v", err)
	}
	wantActions := audit.RegisteredActions()
	if actionTypes.Count != len(wantActions) || len(actionTypes.ActionTypes) != len(wantActions) || actionTypes.Count == 0 {
		t.Fatalf("action-types count = %d (want %d)", actionTypes.Count, len(wantActions))
	}
	for i, a := range actionTypes.ActionTypes {
		if i > 0 && actionTypes.ActionTypes[i-1] >= a {
			t.Errorf("action-types not strictly sorted at %d: %q then %q", i, actionTypes.ActionTypes[i-1], a)
		}
		if !audit.IsRegisteredAction(a) {
			t.Errorf("action type %q is not registered in internal/audit", a)
		}
	}
	seen := map[string]bool{}
	for _, a := range actionTypes.ActionTypes {
		seen[a] = true
	}
	for _, must := range []string{audit.ActionActivityReviewed, audit.ActionMCPToolCalled, audit.ActionScreenshotDeleted, audit.ActionServerKeyCreated} {
		if !seen[must] {
			t.Errorf("action-types missing %q", must)
		}
	}
	body := rec.Body.String()
	for _, leaked := range []string{"audit-secret-token-1", "ai-secret-token-2", "Bearer "} {
		if strings.Contains(body, leaked) {
			t.Errorf("action-types response leaked %q", leaked)
		}
	}

	// ---- GET /console/v0/activity ----------------------------------------
	rec = e.do(http.MethodGet, PathActivity, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /activity = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /activity Cache-Control = %q, want no-store", cc)
	}
	if strings.Contains(rec.Body.String(), "ai-secret-token-2") {
		t.Fatalf("GET /activity leaked a secret value: %s", rec.Body.String())
	}
	actList := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	if actList.Count != 4 || len(actList.Activities) != 4 || actList.HasMore {
		t.Fatalf("GET /activity = %+v", actList)
	}
	wantAI := []int64{idAILast, idAIOther, idAIFail, idAI1}
	for i, want := range wantAI {
		if actList.Activities[i].ID != want || actList.Activities[i].ActorType != audit.ActorAI {
			t.Errorf("activity[%d] = id %d actor %q, want id %d actor ai", i, actList.Activities[i].ID, actList.Activities[i].ActorType, want)
		}
		if actList.Activities[i].Review != nil {
			t.Errorf("activity[%d] unexpectedly has a review", i)
		}
	}
	// The owner audit row is never part of the AI activity list.
	for _, a := range actList.Activities {
		if a.ID == idOwner || a.ID == idSettings {
			t.Fatalf("owner audit row %d appeared in AI activity list", a.ID)
		}
	}

	// Activity filters and paging.
	rec = e.do(http.MethodGet, PathActivity+"?actor_id=ai_act", "", ls.secureHeaders(), ls.cookie)
	if got := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes()); got.Count != 3 {
		t.Errorf("GET /activity?actor_id=ai_act count = %d, want 3", got.Count)
	}
	rec = e.do(http.MethodGet, PathActivity+"?action=mcp.tool.called&outcome=failure", "", ls.secureHeaders(), ls.cookie)
	if got := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes()); got.Count != 1 || got.Activities[0].ID != idAIFail {
		t.Errorf("GET /activity?action&outcome = %+v", got)
	}
	rec = e.do(http.MethodGet, PathActivity+"?limit=2", "", ls.secureHeaders(), ls.cookie)
	ap1 := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	if ap1.Count != 2 || !ap1.HasMore || ap1.NextBeforeID != idAIOther {
		t.Fatalf("activity page1 = %+v", ap1)
	}
	rec = e.do(http.MethodGet, PathActivity+"?limit=2&before_id="+strconv.FormatInt(ap1.NextBeforeID, 10), "", ls.secureHeaders(), ls.cookie)
	ap2 := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	if ap2.Count != 2 || ap2.HasMore || ap2.Activities[0].ID != idAIFail || ap2.Activities[1].ID != idAI1 {
		t.Fatalf("activity page2 = %+v", ap2)
	}
	for _, q := range []string{"?outcome=maybe", "?limit=501", "?since=500&until=100", "?before_id=abc"} {
		rec = e.do(http.MethodGet, PathActivity+q, "", ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ102" {
			t.Errorf("GET /activity%s = %d %s, want 400 SV_REQ102", q, rec.Code, rec.Body.String())
		}
	}

	// ---- GET /console/v0/activity/{id} -----------------------------------
	actPath := PathActivity + "/" + strconv.FormatInt(idAI1, 10)
	rec = e.do(http.MethodGet, actPath, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", actPath, rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET activity detail Cache-Control = %q, want no-store", cc)
	}
	detail := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	if detail.ID != idAI1 || detail.ActorID != "ai_act" || detail.Action != audit.ActionMCPToolCalled ||
		detail.TargetID != "file_read" || detail.Review != nil || len(detail.Reviews) != 0 {
		t.Fatalf("activity detail = %+v", detail)
	}
	if got := detail.Detail["access_token"]; got != "[REDACTED]" {
		t.Errorf("activity detail access_token = %v, want [REDACTED]", got)
	}
	if strings.Contains(rec.Body.String(), "ai-secret-token-2") {
		t.Fatalf("activity detail leaked a secret value: %s", rec.Body.String())
	}
	for _, p := range []string{
		PathActivity + "/999999",
		PathActivity + "/not-a-number",
		PathActivity + "/0",
		PathActivity + "/" + strconv.FormatInt(idOwner, 10),
		PathActivity + "/" + strconv.FormatInt(idSettings, 10),
	} {
		rec = e.do(http.MethodGet, p, "", ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
			t.Errorf("GET %s = %d %s, want 404 CO_RES301", p, rec.Code, rec.Body.String())
		}
	}

	// ---- POST /console/v0/activity/{id}/review ---------------------------
	reviewPath := actPath + "/review"
	// Invalid bodies: 400 SV_REQ101 (not JSON) / SV_REQ102 (bad fields).
	for _, tc := range []struct {
		name, body, code string
	}{
		{"not json", `{`, "SV_REQ101"},
		{"missing decision", `{"note":"x"}`, "SV_REQ102"},
		{"unknown decision", `{"decision":"maybe"}`, "SV_REQ102"},
		{"note too long", `{"decision":"approved","note":"` + strings.Repeat("a", 501) + `"}`, "SV_REQ102"},
		{"note control char", `{"decision":"approved","note":"bad\u0007note"}`, "SV_REQ102"},
		{"note newline", `{"decision":"approved","note":"line1\nline2"}`, "SV_REQ102"},
	} {
		rec = e.do(http.MethodPost, reviewPath, tc.body, ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != tc.code {
			t.Errorf("%s: POST review = %d %s, want 400 %s", tc.name, rec.Code, rec.Body.String(), tc.code)
		}
	}
	// Empty body → SV_REQ101.
	rec = e.do(http.MethodPost, reviewPath, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ101" {
		t.Errorf("empty POST review = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
	// Missing activity / non-AI audit row → 404 CO_RES301.
	for _, p := range []string{PathActivity + "/999999/review", PathActivity + "/" + strconv.FormatInt(idOwner, 10) + "/review"} {
		rec = e.do(http.MethodPost, p, `{"decision":"approved"}`, ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
			t.Errorf("POST %s = %d %s, want 404 CO_RES301", p, rec.Code, rec.Body.String())
		}
	}
	// No audit review rows were appended by the rejected requests.
	countReviews := func() int {
		t.Helper()
		n := 0
		for _, row := range e.auditLogs() {
			if row.Action == audit.ActionActivityReviewed {
				n++
			}
		}
		return n
	}
	if got := countReviews(); got != 0 {
		t.Fatalf("rejected reviews appended %d audit rows", got)
	}

	// First review → 200, no-store, review attached.
	rec = e.do(http.MethodPost, reviewPath, `{"decision":"approved","note":"looks fine"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST review = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("POST review Cache-Control = %q, want no-store", cc)
	}
	rv1 := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	if rv1.ID != idAI1 || rv1.Review == nil || rv1.Review.Decision != "approved" || rv1.Review.Note != "looks fine" ||
		rv1.Review.ActorType != audit.ActorOwner || rv1.Review.ActorID != testAdminID || len(rv1.Reviews) != 1 {
		t.Fatalf("first review response = %+v", rv1)
	}

	// Re-review is allowed; the newest review becomes current.
	rec = e.do(http.MethodPost, reviewPath, `{"decision":"flagged","note":"re-check"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-review = %d %s", rec.Code, rec.Body.String())
	}
	rv2 := mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	if rv2.Review == nil || rv2.Review.Decision != "flagged" || rv2.Review.Note != "re-check" || len(rv2.Reviews) != 2 {
		t.Fatalf("re-review response = %+v", rv2)
	}
	if rv2.Reviews[0].Decision != "flagged" || rv2.Reviews[1].Decision != "approved" {
		t.Errorf("review history order = %+v", rv2.Reviews)
	}

	// Detail and list both carry the latest review.
	rec = e.do(http.MethodGet, actPath, "", ls.secureHeaders(), ls.cookie)
	detail = mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	if detail.Review == nil || detail.Review.Decision != "flagged" || len(detail.Reviews) != 2 {
		t.Fatalf("activity detail after reviews = %+v", detail)
	}
	rec = e.do(http.MethodGet, PathActivity, "", ls.secureHeaders(), ls.cookie)
	actList = mustUnmarshalBody[activityViewJSON](t, rec.Body.Bytes())
	for _, a := range actList.Activities {
		if a.ID == idAI1 {
			if a.Review == nil || a.Review.Decision != "flagged" {
				t.Errorf("activity list review for %d = %+v, want flagged", idAI1, a.Review)
			}
		} else if a.Review != nil {
			t.Errorf("activity %d unexpectedly reviewed: %+v", a.ID, a.Review)
		}
	}

	// Audit rows: exactly two activity.reviewed entries for this activity.
	rows := e.auditLogs()
	reviewRows := 0
	decisions := map[string]bool{}
	for _, row := range rows {
		if row.Action == audit.ActionActivityReviewed && row.TargetType == "activity" && row.TargetID == strconv.FormatInt(idAI1, 10) {
			reviewRows++
			if row.ActorType != audit.ActorOwner || row.ActorID != testAdminID || row.Outcome != audit.OutcomeSuccess {
				t.Errorf("review audit row = %+v", row)
			}
			if strings.Contains(row.DetailJSON, "flagged") {
				decisions["flagged"] = true
			}
			if strings.Contains(row.DetailJSON, "approved") {
				decisions["approved"] = true
			}
		}
	}
	if reviewRows != 2 || !decisions["approved"] || !decisions["flagged"] {
		t.Fatalf("activity.reviewed audit rows = %d decisions=%v", reviewRows, decisions)
	}
	// The new action type is searchable through GET /audit.
	rec = e.do(http.MethodGet, PathAudit+"?action="+audit.ActionActivityReviewed, "", ls.secureHeaders(), ls.cookie)
	if got := mustUnmarshalBody[auditListResponse](t, rec.Body.Bytes()); got.Count != 2 {
		t.Errorf("GET /audit?action=activity.reviewed count = %d, want 2", got.Count)
	}
}

func TestConsoleSystemLogsAPI(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	ctx := e.ctx
	now := e.clock.Now().Unix()
	nodeID := e.seedNode("node_lg")

	// Two node log events and one activity event (only logs are shown).
	if _, err := e.st.NodeEventsInsert(ctx, nodeID, []store.NodeEvent{
		{EventID: "evt_log_1", Type: "log", PayloadJSON: `{"event_id":"evt_log_1","type":"log","message":"node started ok","level":"info","token":"node-secret-token-value"}`},
	}, now+1); err != nil {
		t.Fatalf("NodeEventsInsert log 1: %v", err)
	}
	if _, err := e.st.NodeEventsInsert(ctx, nodeID, []store.NodeEvent{
		{EventID: "evt_act_1", Type: "activity", PayloadJSON: `{"event_id":"evt_act_1","type":"activity","message":"not a log"}`},
		{EventID: "evt_log_2", Type: "log", PayloadJSON: `{"event_id":"evt_log_2","type":"log","data":"node data line","api_key":"node-secret-key-value"}`},
	}, now+7); err != nil {
		t.Fatalf("NodeEventsInsert log 2: %v", err)
	}

	// Create a job through the normal enqueue path, then attach one output
	// event (excluded from /logs) and three log events.
	if err := e.st.CreatePrincipal(ctx, store.Principal{
		ID: "ai_logs", Kind: "ai", Name: "ai_logs", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal ai_logs: %v", err)
	}
	if _, changed, err := e.st.PutPrincipalGrants(ctx, store.PrincipalGrants{
		PrincipalID: "ai_logs",
		RulesJSON:   `[{"resource":"command.run","pattern":"*","effect":"allow"},{"resource":"node.operation","pattern":"*","effect":"allow"}]`,
		UpdatedAt:   now,
	}, `"1"`); err != nil || !changed {
		t.Fatalf("PutPrincipalGrants ai_logs: changed=%v err=%v", changed, err)
	}
	e.declareOfficialOps(nodeID)
	enq, ee := e.jobs.Enqueue(ctx, jobs.EnqueueInput{
		PrincipalID: "ai_logs", NodeID: nodeID, Operation: "std.shell.exec",
		Args: json.RawMessage(`{"command":"dir","cwd":"C:/work"}`),
	})
	if ee != nil {
		t.Fatalf("Enqueue: %v", ee)
	}
	jobID := enq.Job.ID
	if err := e.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		if _, err := tx.JobEventInsert(ctx, jobID, 1, "output", "stdout", "utf8", nil, []byte("command output"), nil, now+2); err != nil {
			return err
		}
		if _, err := tx.JobEventInsert(ctx, jobID, 2, "log", nil, "utf8", nil, []byte("job log line one"),
			`{"seq":2,"type":"log","message":"job log line one","level":"warn","token":"job-secret-token-value"}`, now+5); err != nil {
			return err
		}
		if _, err := tx.JobEventInsert(ctx, jobID, 3, "log", nil, "utf8", nil, []byte("job log line two"), nil, now+8); err != nil {
			return err
		}
		b64 := base64.StdEncoding.EncodeToString([]byte("job log base64 line"))
		if _, err := tx.JobEventInsert(ctx, jobID, 4, "log", nil, "base64", nil, []byte(b64),
			`{"seq":4,"type":"log","encoding":"base64"}`, now+11); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed job logs: %v", err)
	}

	// ---- GET /console/v0/logs --------------------------------------------
	rec := e.do(http.MethodGet, PathLogs, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /logs = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /logs Cache-Control = %q, want no-store", cc)
	}
	for _, leaked := range []string{"node-secret-token-value", "node-secret-key-value", "job-secret-token-value"} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Fatalf("GET /logs leaked %q: %s", leaked, rec.Body.String())
		}
	}
	if strings.Contains(rec.Body.String(), "not a log") {
		t.Fatalf("activity node event appeared in logs: %s", rec.Body.String())
	}
	all := mustUnmarshalBody[systemLogsResponse](t, rec.Body.Bytes())
	if all.Count != 5 || len(all.Logs) != 5 || all.Limit != 100 {
		t.Fatalf("GET /logs = %+v", all)
	}
	wantIDs := []string{
		"job:" + jobID + ":4", "job:" + jobID + ":3", "node:" + nodeID + ":evt_log_2",
		"job:" + jobID + ":2", "node:" + nodeID + ":evt_log_1",
	}
	for i, want := range wantIDs {
		if all.Logs[i].ID != want {
			t.Errorf("logs[%d] id = %q, want %q (order=%v)", i, all.Logs[i].ID, want, wantIDs)
		}
	}
	if all.Logs[0].Message != "job log base64 line" || all.Logs[0].Source != "job" || all.Logs[0].JobID != jobID || all.Logs[0].Seq != 4 {
		t.Errorf("base64 job log = %+v", all.Logs[0])
	}
	if all.Logs[2].Message != "node data line" || all.Logs[2].Source != "node" || all.Logs[2].NodeID != nodeID {
		t.Errorf("node data log = %+v", all.Logs[2])
	}
	if all.Logs[3].Message != "job log line one" || all.Logs[3].Meta["token"] != "[REDACTED]" || all.Logs[3].Meta["level"] != "warn" {
		t.Errorf("job log meta = %+v", all.Logs[3])
	}
	if all.Logs[4].Message != "node started ok" || all.Logs[4].Meta["token"] != "[REDACTED]" || all.Logs[4].Meta["level"] != "info" {
		t.Errorf("node log meta = %+v", all.Logs[4])
	}
	// Event-id and type bookkeeping fields are not duplicated in node meta.
	if _, ok := all.Logs[4].Meta["event_id"]; ok {
		t.Errorf("node log meta should not repeat event_id: %+v", all.Logs[4].Meta)
	}
	if strings.Contains(rec.Body.String(), "command output") {
		t.Fatalf("non-log job output event appeared in logs: %s", rec.Body.String())
	}

	// Filters.
	filterCases := []struct {
		name, query string
		wantIDs     []string
	}{
		{"source=node", "?source=node", []string{"node:" + nodeID + ":evt_log_2", "node:" + nodeID + ":evt_log_1"}},
		{"source=job", "?source=job", []string{"job:" + jobID + ":4", "job:" + jobID + ":3", "job:" + jobID + ":2"}},
		{"job_id", "?job_id=" + jobID, []string{"job:" + jobID + ":4", "job:" + jobID + ":3", "job:" + jobID + ":2"}},
		{"job_id excludes node", "?job_id=" + jobID + "&source=node", []string{}},
		{"node_id", "?node_id=" + nodeID, wantIDs},
		{"time window", "?since=" + strconv.FormatInt(now+6, 10) + "&until=" + strconv.FormatInt(now+9, 10),
			[]string{"job:" + jobID + ":3", "node:" + nodeID + ":evt_log_2"}},
		{"limit=2", "?limit=2", []string{"job:" + jobID + ":4", "job:" + jobID + ":3"}},
	}
	for _, tc := range filterCases {
		rec = e.do(http.MethodGet, PathLogs+tc.query, "", ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: GET /logs%s = %d %s", tc.name, tc.query, rec.Code, rec.Body.String())
		}
		got := mustUnmarshalBody[systemLogsResponse](t, rec.Body.Bytes())
		if got.Count != len(tc.wantIDs) || len(got.Logs) != len(tc.wantIDs) {
			t.Fatalf("%s: count = %d, want %d (%s)", tc.name, got.Count, len(tc.wantIDs), rec.Body.String())
		}
		for i, want := range tc.wantIDs {
			if got.Logs[i].ID != want {
				t.Errorf("%s: logs[%d] id = %q, want %q", tc.name, i, got.Logs[i].ID, want)
			}
		}
	}

	// Invalid inputs.
	for _, q := range []string{"?source=bogus", "?limit=0", "?limit=-1", "?limit=abc", "?since=abc", "?since=20&until=10"} {
		rec = e.do(http.MethodGet, PathLogs+q, "", ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ102" {
			t.Errorf("GET /logs%s = %d %s, want 400 SV_REQ102", q, rec.Code, rec.Body.String())
		}
	}

	// Limit clamping: values above 500 are clamped, never rejected.
	rec = e.do(http.MethodGet, PathLogs+"?limit=999999", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /logs?limit=999999 = %d %s", rec.Code, rec.Body.String())
	}
	if got := mustUnmarshalBody[systemLogsResponse](t, rec.Body.Bytes()); got.Limit != 500 || got.Count != 5 {
		t.Fatalf("clamped limit response = %+v", got)
	}
	// Add more than 500 log rows and confirm the page is capped at 500.
	bulk := make([]store.NodeEvent, 0, 505)
	for i := 0; i < 505; i++ {
		ev := "evt_bulk_" + strconv.Itoa(i)
		bulk = append(bulk, store.NodeEvent{
			EventID: ev, Type: "log",
			PayloadJSON: `{"event_id":"` + ev + `","type":"log","message":"bulk line"}`,
		})
	}
	if _, err := e.st.NodeEventsInsert(ctx, nodeID, bulk, now+20); err != nil {
		t.Fatalf("NodeEventsInsert bulk: %v", err)
	}
	rec = e.do(http.MethodGet, PathLogs+"?limit=100000", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /logs?limit=100000 = %d %s", rec.Code, rec.Body.String())
	}
	capped := mustUnmarshalBody[systemLogsResponse](t, rec.Body.Bytes())
	if capped.Limit != 500 || capped.Count != 500 || len(capped.Logs) != 500 {
		t.Fatalf("capped page = limit %d count %d len %d, want 500", capped.Limit, capped.Count, len(capped.Logs))
	}
}
