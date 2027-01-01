package snp

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestOfficialOperationSchemasCompile proves that every official std.*
// operation's input_schema/output_schema compiles with the shared $defs
// (PR-11: schemas are compiled before an operation can be approved).
func TestOfficialOperationSchemasCompile(t *testing.T) {
	ops, err := LoadOfficialOperations()
	if err != nil {
		t.Fatalf("LoadOfficialOperations: %v", err)
	}
	if len(ops) != 22 {
		t.Fatalf("official operations = %d, want 22", len(ops))
	}
	defs := OfficialSchemaDefs()
	if len(defs) == 0 {
		t.Fatalf("OfficialSchemaDefs is empty")
	}
	for name, op := range ops {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(op.Raw, &obj); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, key := range []string{"input_schema", "output_schema"} {
			raw, ok := obj[key]
			if !ok {
				continue
			}
			if _, cerr := CompileSchemaWithDefs(raw, defs); cerr != nil {
				t.Errorf("%s %s does not compile: %v", name, key, cerr)
			}
		}
	}
}

func TestSchemaCompileRejectsMalformed(t *testing.T) {
	bad := []string{
		``,
		`[]`,
		`{"type":"bogus"}`,
		`{"type":[]}`,
		`{"type":"object","required":"name"}`,
		`{"type":"object","properties":{"a":"not-object"}}`,
		`{"type":"string","pattern":"("}`,
		`{"type":"object","additionalProperties":"yes"}`,
		`{"type":"number","minimum":"zero"}`,
		`{"type":"string","minLength":-1}`,
		`{"$ref":"#/definitions/x"}`,
		`{"$ref":"#/$defs/missing"}`,
		`{"type":"object"} trailing`,
	}
	for _, raw := range bad {
		if _, err := CompileSchema([]byte(raw)); err == nil {
			t.Errorf("CompileSchema(%q) succeeded, want error", raw)
		}
	}
}

func TestSchemaValidate(t *testing.T) {
	schema := `{
	  "type": "object",
	  "properties": {
	    "path": {"type": "string", "minLength": 1, "maxLength": 32},
	    "mode": {"enum": ["ro", "rw"]},
	    "count": {"type": "integer", "minimum": 1, "maximum": 10},
	    "name": {"type": "string", "pattern": "^[a-z]+$"},
	    "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 3}
	  },
	  "required": ["path"],
	  "additionalProperties": false
	}`
	s, err := CompileSchema([]byte(schema))
	if err != nil {
		t.Fatalf("CompileSchema: %v", err)
	}
	decode := func(raw string) any {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		return v
	}
	okCases := []string{
		`{"path":"a"}`,
		`{"path":"a","mode":"ro","count":10,"name":"abc","tags":["x","y"]}`,
	}
	for _, c := range okCases {
		if err := s.Validate(decode(c)); err != nil {
			t.Errorf("valid %s rejected: %v", c, err)
		}
	}
	badCases := []string{
		`{}`,
		`{"path":""}`,
		`{"path":123}`,
		`{"path":"a","mode":"append"}`,
		`{"path":"a","count":0}`,
		`{"path":"a","count":1.5}`,
		`{"path":"a","name":"ABC"}`,
		`{"path":"a","tags":["x","y","z","w"]}`,
		`{"path":"a","unknown":true}`,
	}
	for _, c := range badCases {
		if err := s.Validate(decode(c)); err == nil {
			t.Errorf("invalid %s accepted", c)
		}
	}
	// A validation error names the location but never echoes the value.
	err = s.Validate(decode(`{"path":"","name":"SECRETVALUE"}`))
	if err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Errorf("validation error leaks the value: %v", err)
	}
}
