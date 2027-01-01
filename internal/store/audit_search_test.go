package store

import (
	"context"
	"fmt"
	"testing"
)

func TestSearchAuditLogsFiltersAndPaging(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()

	appendRow := func(ts int64, actorType, actorID, action, targetType, targetID, outcome, requestID string) int64 {
		t.Helper()
		id, err := st.AppendAuditLog(ctx, AuditLog{
			TS: ts, ActorType: actorType, ActorID: actorID, Action: action,
			TargetType: targetType, TargetID: targetID, Outcome: outcome, RequestID: requestID,
			DetailJSON: `{"k":"v"}`,
		})
		if err != nil {
			t.Fatalf("AppendAuditLog: %v", err)
		}
		return id
	}
	id1 := appendRow(100, AuditActorOwner, "owner_1", "stop.created", "stop", "s1", AuditOutcomeSuccess, "req_1")
	id2 := appendRow(110, AuditActorAI, "ai_1", "mcp.tool.called", "mcp_tool", "file_read", AuditOutcomeSuccess, "req_2")
	id3 := appendRow(120, AuditActorAI, "ai_1", "mcp.tool.called", "mcp_tool", "file_write", AuditOutcomeFailure, "req_3")
	id4 := appendRow(130, AuditActorAI, "ai_2", "mcp.tool.called", "mcp_tool", "mail_send", AuditOutcomeSuccess, "req_4")
	id5 := appendRow(140, AuditActorSystem, "", "server.key.created", "server_key", "sha256:x", AuditOutcomeSuccess, "req_5")

	ids := func(rows []AuditLogRecord) []int64 {
		out := make([]int64, 0, len(rows))
		for _, r := range rows {
			out = append(out, r.ID)
		}
		return out
	}
	eq := func(got []int64, want ...int64) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	// Newest first paging with the before_id cursor.
	page1, more, err := st.SearchAuditLogs(ctx, AuditSearchQuery{Limit: 2})
	if err != nil || !more || !eq(ids(page1), id5, id4) {
		t.Fatalf("page1 ids=%v more=%v err=%v", ids(page1), more, err)
	}
	page2, more, err := st.SearchAuditLogs(ctx, AuditSearchQuery{Limit: 2, BeforeID: page1[1].ID})
	if err != nil || !more || !eq(ids(page2), id3, id2) {
		t.Fatalf("page2 ids=%v more=%v err=%v", ids(page2), more, err)
	}
	page3, more, err := st.SearchAuditLogs(ctx, AuditSearchQuery{Limit: 2, BeforeID: page2[1].ID})
	if err != nil || more || !eq(ids(page3), id1) {
		t.Fatalf("page3 ids=%v more=%v err=%v", ids(page3), more, err)
	}

	// Filter combinations (all values bound as ? parameters).
	cases := []struct {
		name string
		q    AuditSearchQuery
		want []int64
	}{
		{"actor_type", AuditSearchQuery{ActorType: AuditActorAI}, []int64{id4, id3, id2}},
		{"actor_id+action+outcome", AuditSearchQuery{ActorType: AuditActorAI, ActorID: "ai_1", Action: "mcp.tool.called", Outcome: AuditOutcomeSuccess}, []int64{id2}},
		{"target", AuditSearchQuery{TargetType: "mcp_tool", TargetID: "file_write"}, []int64{id3}},
		{"request_id", AuditSearchQuery{RequestID: "req_4"}, []int64{id4}},
		{"time window", AuditSearchQuery{Since: 110, Until: 130}, []int64{id4, id3, id2}},
		{"before_id only", AuditSearchQuery{BeforeID: id3}, []int64{id2, id1}},
		{"injection is a literal", AuditSearchQuery{ActorID: "' OR 1=1 --"}, []int64{}},
	}
	for _, tc := range cases {
		got, _, err := st.SearchAuditLogs(ctx, tc.q)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !eq(ids(got), tc.want...) {
			t.Errorf("%s: ids=%v want=%v", tc.name, ids(got), tc.want)
		}
	}

	// Limit <= 0 uses the default and a huge limit is capped without error.
	all, more, err := st.SearchAuditLogs(ctx, AuditSearchQuery{Limit: 99999})
	if err != nil || more || len(all) != 5 {
		t.Fatalf("huge limit: len=%d more=%v err=%v", len(all), more, err)
	}
	def, _, err := st.SearchAuditLogs(ctx, AuditSearchQuery{Limit: 0})
	if err != nil || len(def) != 5 {
		t.Fatalf("default limit: len=%d err=%v", len(def), err)
	}

	// GetAuditLog present / missing.
	rec, found, err := st.GetAuditLog(ctx, id3)
	if err != nil || !found || rec.ID != id3 || rec.Action != "mcp.tool.called" || rec.TargetID != "file_write" {
		t.Fatalf("GetAuditLog(%d) = %+v found=%v err=%v", id3, rec, found, err)
	}
	if _, found, err := st.GetAuditLog(ctx, 99999); err != nil || found {
		t.Fatalf("GetAuditLog(missing) found=%v err=%v", found, err)
	}

	// Reviews by target: oldest first, only matching action + target type.
	rev1, err := st.AppendAuditLog(ctx, AuditLog{TS: 200, ActorType: AuditActorOwner, ActorID: "owner_1", Action: "activity.reviewed", TargetType: "activity", TargetID: fmt.Sprint(id2), Outcome: AuditOutcomeSuccess})
	if err != nil {
		t.Fatalf("append review 1: %v", err)
	}
	rev2, err := st.AppendAuditLog(ctx, AuditLog{TS: 201, ActorType: AuditActorOwner, ActorID: "owner_1", Action: "activity.reviewed", TargetType: "activity", TargetID: fmt.Sprint(id3), Outcome: AuditOutcomeSuccess})
	if err != nil {
		t.Fatalf("append review 2: %v", err)
	}
	rev3, err := st.AppendAuditLog(ctx, AuditLog{TS: 202, ActorType: AuditActorOwner, ActorID: "owner_1", Action: "activity.reviewed", TargetType: "activity", TargetID: fmt.Sprint(id2), Outcome: AuditOutcomeSuccess})
	if err != nil {
		t.Fatalf("append review 3: %v", err)
	}
	// An unrelated row with the same target id but another action is ignored.
	if _, err := st.AppendAuditLog(ctx, AuditLog{TS: 203, ActorType: AuditActorOwner, ActorID: "owner_1", Action: "stop.created", TargetType: "activity", TargetID: fmt.Sprint(id2), Outcome: AuditOutcomeSuccess}); err != nil {
		t.Fatalf("append unrelated: %v", err)
	}
	revs, err := st.AuditReviewsByTargets(ctx, "activity.reviewed", "activity", []int64{id2, id3, 999})
	if err != nil {
		t.Fatalf("AuditReviewsByTargets: %v", err)
	}
	if !eq(ids(revs), rev1, rev2, rev3) {
		t.Fatalf("review ids = %v, want [%d %d %d]", ids(revs), rev1, rev2, rev3)
	}
	if none, err := st.AuditReviewsByTargets(ctx, "activity.reviewed", "activity", nil); err != nil || len(none) != 0 {
		t.Fatalf("empty targets = %v err=%v", none, err)
	}
}

func TestListSystemLogsFiltersAndClamp(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	now := int64(1700000000)

	// node_events.node_id references nodes, which references principals.
	if err := st.CreatePrincipal(ctx, Principal{ID: "node_log", Kind: "node", Name: "node_log", Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("CreatePrincipal node: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO nodes (node_id, name, verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, paired_at)
		 VALUES (?, ?, 0, 2, 0, 'active', ?)`, "node_log", "node_log", now); err != nil {
		t.Fatalf("insert node: %v", err)
	}
	if _, err := st.NodeEventsInsert(ctx, "node_log", []NodeEvent{
		{EventID: "ev_a", Type: "activity", PayloadJSON: `{"message":"activity"}`},
		{EventID: "ev_1", Type: "log", PayloadJSON: `{"message":"node log a"}`},
	}, now+3); err != nil {
		t.Fatalf("NodeEventsInsert 1: %v", err)
	}
	if _, err := st.NodeEventsInsert(ctx, "node_log", []NodeEvent{
		{EventID: "ev_2", Type: "log", PayloadJSON: `{"message":"node log b"}`},
	}, now+7); err != nil {
		t.Fatalf("NodeEventsInsert 2: %v", err)
	}

	keys := func(rows []SystemLogRow) []string {
		out := make([]string, 0, len(rows))
		for _, r := range rows {
			// node_events rows carry the event id, not a job id.
			out = append(out, r.Source+":"+r.EventID)
		}
		return out
	}
	all, err := st.ListSystemLogs(ctx, SystemLogQuery{})
	if err != nil {
		t.Fatalf("ListSystemLogs: %v", err)
	}
	wantAll := []string{"node:ev_2", "node:ev_1"}
	if got := keys(all); fmt.Sprint(got) != fmt.Sprint(wantAll) {
		t.Fatalf("default order = %v, want %v", got, wantAll)
	}
	if all[1].Source != "node" || all[1].NodeID != "node_log" || string(all[1].Data) != `{"message":"node log a"}` || all[1].CreatedAt != now+3 {
		t.Errorf("node log row = %+v", all[1])
	}

	// With no job rows stored, source=job and job_id return no rows.
	empty, err := st.ListSystemLogs(ctx, SystemLogQuery{Source: "job"})
	if err != nil || len(empty) != 0 {
		t.Fatalf("source=job rows = %d err=%v, want 0", len(empty), err)
	}
	empty, err = st.ListSystemLogs(ctx, SystemLogQuery{JobID: "job_x"})
	if err != nil || len(empty) != 0 {
		t.Fatalf("job_id rows = %d err=%v, want 0", len(empty), err)
	}

	cases := []struct {
		name string
		q    SystemLogQuery
		want []string
	}{
		{"source node", SystemLogQuery{Source: "node"}, wantAll},
		{"node_id", SystemLogQuery{NodeID: "node_log"}, wantAll},
		{"other node", SystemLogQuery{NodeID: "node_other"}, []string{}},
		{"window", SystemLogQuery{Since: now + 6, Until: now + 8}, []string{"node:ev_2"}},
		{"limit 1", SystemLogQuery{Limit: 1}, []string{"node:ev_2"}},
		{"injection literal", SystemLogQuery{NodeID: "' OR 1=1 --"}, []string{}},
	}
	for _, tc := range cases {
		got, err := st.ListSystemLogs(ctx, tc.q)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if fmt.Sprint(keys(got)) != fmt.Sprint(tc.want) {
			t.Errorf("%s: keys = %v, want %v", tc.name, keys(got), tc.want)
		}
	}

	// Limits above 500 are clamped in the store as well.
	bulk := make([]NodeEvent, 0, 505)
	for i := 0; i < 505; i++ {
		bulk = append(bulk, NodeEvent{EventID: fmt.Sprintf("bulk_%03d", i), Type: "log", PayloadJSON: `{"message":"bulk"}`})
	}
	if _, err := st.NodeEventsInsert(ctx, "node_log", bulk, now+100); err != nil {
		t.Fatalf("NodeEventsInsert bulk: %v", err)
	}
	capped, err := st.ListSystemLogs(ctx, SystemLogQuery{Limit: 99999})
	if err != nil || len(capped) != maxSystemLogLimit {
		t.Fatalf("clamped rows = %d err=%v, want %d", len(capped), err, maxSystemLogLimit)
	}
}
