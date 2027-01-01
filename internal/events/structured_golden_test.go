package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// jsonFieldNames returns the JSON member names of a struct type in field order.
func jsonFieldNames(t reflect.Type) []string {
	out := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		out = append(out, strings.Split(tag, ",")[0])
	}
	return out
}

// TestStructuredEventsGolden pins the event envelope, the catalogued event
// types and the /api/v0/events response shape to docs/structured/events.json
// (PR-E6 docs golden). The structured file is derived from the specification
// docs by docs/structured/build_structured.py, which cannot run inside the
// repository (it needs the external after/ tree); this test keeps the Go
// implementation from drifting away from the committed golden instead.
func TestStructuredEventsGolden(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "structured", "events.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read docs/structured/events.json: %v", err)
	}
	var doc struct {
		Envelope []string `json:"envelope"`
		Types    []struct {
			Type string `json:"type"`
		} `json:"types"`
		API struct {
			EventsEndpoint        string   `json:"events_endpoint"`
			ResponseFields        []string `json:"response_fields"`
			LongPollMaxSecDefault int64    `json:"long_poll_max_sec_default"`
			LongPollConfigMaxSec  int64    `json:"long_poll_config_max_sec"`
			ConsoleSSEEndpoint    string   `json:"console_sse_endpoint"`
		} `json:"api"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse docs/structured/events.json: %v", err)
	}

	// 1. Envelope members {seq, stream_epoch, type, created_at, data} match the
	//    Event struct's JSON tags in order.
	if got := jsonFieldNames(reflect.TypeOf(Event{})); !reflect.DeepEqual(got, doc.Envelope) {
		t.Errorf("events.Event JSON fields = %v, docs envelope = %v", got, doc.Envelope)
	}

	// 2. The catalogued event types are exactly the five implementation
	//    constants, and every one is accepted by ValidType.
	wantTypes := []string{TypeMailReceived, TypeBoardUpdated, TypeApprovalResolved, TypeJobFinished, TypeSchemaChanged}
	gotTypes := make([]string, 0, len(doc.Types))
	for _, entry := range doc.Types {
		gotTypes = append(gotTypes, entry.Type)
		if !ValidType(entry.Type) {
			t.Errorf("events.ValidType(%q) = false, want true (catalogued in events.json)", entry.Type)
		}
	}
	sort.Strings(gotTypes)
	sort.Strings(wantTypes)
	if !reflect.DeepEqual(gotTypes, wantTypes) {
		t.Errorf("events.json types = %v, implementation constants = %v", gotTypes, wantTypes)
	}

	// 3. The /api/v0/events response members match QueryResult's JSON tags.
	if got := jsonFieldNames(reflect.TypeOf(QueryResult{})); !reflect.DeepEqual(got, doc.API.ResponseFields) {
		t.Errorf("events.QueryResult JSON fields = %v, docs api.response_fields = %v", got, doc.API.ResponseFields)
	}

	// 4. The documented long-poll ceiling is the implementation's hard wait cap.
	if doc.API.LongPollConfigMaxSec != MaxWaitSec {
		t.Errorf("events.json api.long_poll_config_max_sec = %d, events.MaxWaitSec = %d", doc.API.LongPollConfigMaxSec, MaxWaitSec)
	}
}
