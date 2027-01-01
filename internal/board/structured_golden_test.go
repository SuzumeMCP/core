package board

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/events"
)

func boardJSONFieldNames(t reflect.Type) []string {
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

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestStructuredSchemaChangedGolden pins the schema.changed event payload and
// the Board schema response shape to docs/structured/events.json and checks
// the example event in docs/structured/schema-changed.example.json against the
// implementation types and the closed enumerations (PR-E6 docs golden).
func TestStructuredSchemaChangedGolden(t *testing.T) {
	structured := filepath.Join("..", "..", "docs", "structured")

	rawEvents, err := os.ReadFile(filepath.Join(structured, "events.json"))
	if err != nil {
		t.Fatalf("read docs/structured/events.json: %v", err)
	}
	var evDoc struct {
		SchemaChanged struct {
			DataFields        []string `json:"data_fields"`
			CompatValues      []string `json:"compat_values"`
			ChangesItemFields []string `json:"changes_item_fields"`
			ChangesKinds      []string `json:"changes_kinds"`
		} `json:"schema_changed"`
		Polling struct {
			SchemaEndpoint       string   `json:"schema_endpoint"`
			SchemaResponseFields []string `json:"schema_response_fields"`
		} `json:"polling"`
	}
	if err := json.Unmarshal(rawEvents, &evDoc); err != nil {
		t.Fatalf("parse docs/structured/events.json: %v", err)
	}

	// 1. data fields of schema.changed match schemaChangedData's JSON tags.
	if got := boardJSONFieldNames(reflect.TypeOf(schemaChangedData{})); !reflect.DeepEqual(got, evDoc.SchemaChanged.DataFields) {
		t.Errorf("schemaChangedData JSON fields = %v, docs schema_changed.data_fields = %v", got, evDoc.SchemaChanged.DataFields)
	}

	// 2. compat values are exactly the implementation constants.
	wantCompat := []string{CompatAdditive, CompatBreaking}
	gotCompat := append([]string(nil), evDoc.SchemaChanged.CompatValues...)
	sort.Strings(wantCompat)
	sort.Strings(gotCompat)
	if !reflect.DeepEqual(gotCompat, wantCompat) {
		t.Errorf("events.json schema_changed.compat_values = %v, implementation = %v", gotCompat, wantCompat)
	}

	// 3. changes[].kind is the closed enumeration.
	wantKinds := sortedKeys(schemaChangeKinds)
	gotKinds := append([]string(nil), evDoc.SchemaChanged.ChangesKinds...)
	sort.Strings(gotKinds)
	if !reflect.DeepEqual(gotKinds, wantKinds) {
		t.Errorf("events.json schema_changed.changes_kinds = %v, implementation = %v", gotKinds, wantKinds)
	}
	for _, k := range gotKinds {
		if !ValidSchemaChangeKind(k) {
			t.Errorf("ValidSchemaChangeKind(%q) = false", k)
		}
	}

	// 4. changes[] item fields: kind, target and the optional example entry.
	itemFields := evDoc.SchemaChanged.ChangesItemFields
	tagFields := boardJSONFieldNames(reflect.TypeOf(SchemaChange{}))
	if len(itemFields) != len(tagFields) {
		t.Fatalf("events.json schema_changed.changes_item_fields = %v, SchemaChange JSON fields = %v", itemFields, tagFields)
	}
	if itemFields[0] != tagFields[0] || itemFields[1] != tagFields[1] || !strings.HasPrefix(itemFields[2], tagFields[2]) {
		t.Errorf("events.json schema_changed.changes_item_fields = %v, SchemaChange JSON fields = %v", itemFields, tagFields)
	}

	// 5. The GET /board/v0/schema response members match SchemaView's JSON tags.
	if got := boardJSONFieldNames(reflect.TypeOf(SchemaView{})); !reflect.DeepEqual(got, evDoc.Polling.SchemaResponseFields) {
		t.Errorf("board.SchemaView JSON fields = %v, docs polling.schema_response_fields = %v", got, evDoc.Polling.SchemaResponseFields)
	}
	if evDoc.Polling.SchemaEndpoint != "GET /board/v0/schema" {
		t.Errorf("events.json polling.schema_endpoint = %q, want GET /board/v0/schema", evDoc.Polling.SchemaEndpoint)
	}

	// 6. schema-changed.example.json is a valid schema.changed event: exact
	//    envelope members, catalogued type, data matching schemaChangedData with
	//    only known fields and closed enum values.
	rawExample, err := os.ReadFile(filepath.Join(structured, "schema-changed.example.json"))
	if err != nil {
		t.Fatalf("read docs/structured/schema-changed.example.json: %v", err)
	}
	var example struct {
		Seq         int64           `json:"seq"`
		StreamEpoch string          `json:"stream_epoch"`
		Type        string          `json:"type"`
		CreatedAt   string          `json:"created_at"`
		Data        json.RawMessage `json:"data"`
	}
	dec := json.NewDecoder(bytes.NewReader(rawExample))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&example); err != nil {
		t.Fatalf("parse schema-changed.example.json: %v", err)
	}
	if example.Seq == 0 || example.StreamEpoch == "" || example.CreatedAt == "" {
		t.Errorf("schema-changed.example.json has an incomplete envelope: %+v", example)
	}
	if example.Type != events.TypeSchemaChanged {
		t.Errorf("schema-changed.example.json type = %q, want %q", example.Type, events.TypeSchemaChanged)
	}

	var payload schemaChangedData
	pdec := json.NewDecoder(bytes.NewReader(example.Data))
	pdec.DisallowUnknownFields()
	if err := pdec.Decode(&payload); err != nil {
		t.Fatalf("parse schema-changed.example.json data: %v", err)
	}
	if payload.Profile != SchemaProfile {
		t.Errorf("example data.profile = %q, want %q", payload.Profile, SchemaProfile)
	}
	if payload.Schema != SchemaName {
		t.Errorf("example data.schema = %q, want %q", payload.Schema, SchemaName)
	}
	if payload.Compat != CompatAdditive && payload.Compat != CompatBreaking {
		t.Errorf("example data.compat = %q, want %q or %q", payload.Compat, CompatAdditive, CompatBreaking)
	}
	if len(payload.Changes) == 0 {
		t.Errorf("example data.changes is empty")
	}
	for i, ch := range payload.Changes {
		if !ValidSchemaChangeKind(ch.Kind) {
			t.Errorf("example data.changes[%d].kind = %q is not in the closed enumeration", i, ch.Kind)
		}
		if ch.Target == "" {
			t.Errorf("example data.changes[%d].target is empty", i)
		}
	}
	// Re-encoding the decoded payload reproduces the example's data object.
	var wantData, gotData any
	if err := json.Unmarshal(example.Data, &wantData); err != nil {
		t.Fatalf("decode example data: %v", err)
	}
	roundTrip, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal decoded payload: %v", err)
	}
	if err := json.Unmarshal(roundTrip, &gotData); err != nil {
		t.Fatalf("decode round-tripped data: %v", err)
	}
	if !reflect.DeepEqual(wantData, gotData) {
		t.Errorf("schemaChangedData round-trip differs from example data\n got: %s\nwant: %s", roundTrip, example.Data)
	}
}
