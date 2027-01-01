package snp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// JSON Schema subset used to compile operation input/output schemas before a
// manifest operation is accepted or approved (PR-11: "入力スキーマ検証（承認
// 前に JSON Schema コンパイル）"). No external dependency is added: the
// subset covers the keywords SNP v0.2.0 operations use (type, properties,
// required, additionalProperties, items, enum, const, pattern, minLength,
// maxLength, minimum, maximum, minItems, maxItems, anyOf, oneOf, allOf, $ref
// into $defs).
//
// JSON Schema is the contract between the Node and the Server, so the
// compiler rejects malformed schemas (an unknown type name, a non-array
// required, an uncompilable pattern, ...) instead of accepting them
// silently. Bounds keep a hostile manifest from turning compilation or
// validation into a resource sink: schema depth <= 32, at most 4096 nodes,
// pattern length <= 512 characters (Go regexp is RE2, linear time).
//
// Dependencies: standard library only (L0 contract library).

// ErrSchema marks a schema that is not a valid JSON Schema of the supported
// subset.
var ErrSchema = errors.New("snp: invalid JSON Schema")

const (
	maxSchemaDepth  = 32
	maxSchemaNodes  = 4096
	maxPatternChars = 512
)

// Schema is a compiled JSON Schema node.
type Schema struct {
	types          []string
	properties     map[string]*Schema
	propertyOrder  []string
	required       []string
	additionalBool *bool
	additional     *Schema
	items          *Schema
	enum           []any
	hasConst       bool
	constVal       any
	pattern        *regexp.Regexp
	minLength      *int
	maxLength      *int
	minimum        *float64
	maximum        *float64
	minItems       *int
	maxItems       *int
	anyOf          []*Schema
	oneOf          []*Schema
	allOf          []*Schema
}

type compileState struct {
	nodes int
	defs  map[string]json.RawMessage
	// ext holds shared definitions that are not declared inside the schema
	// itself (the $defs of the official operations.json that std.* operation
	// schemas reference as #/$defs/<name>).
	ext map[string]json.RawMessage
}

// CompileSchema compiles raw JSON (an object) into a Schema. A nil or empty
// input is rejected: an operation declaration must carry an object schema.
func CompileSchema(raw []byte) (*Schema, error) { return CompileSchemaWithDefs(raw, nil) }

// CompileSchemaWithDefs is CompileSchema with shared $defs that #/$defs/<name>
// references may resolve against when the schema does not define them itself.
func CompileSchemaWithDefs(raw []byte, ext map[string]json.RawMessage) (*Schema, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty schema", ErrSchema)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSchema, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrSchema)
	}
	root, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: schema must be a JSON object", ErrSchema)
	}
	st := &compileState{defs: map[string]json.RawMessage{}, ext: ext}
	if d, ok := root["$defs"]; ok {
		dm, ok := d.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: $defs must be an object", ErrSchema)
		}
		for k, dv := range dm {
			b, err := json.Marshal(dv)
			if err != nil {
				return nil, fmt.Errorf("%w: $defs entry %q", ErrSchema, k)
			}
			st.defs[k] = b
		}
	}
	return st.compile(root, 0)
}

func (st *compileState) compile(m map[string]any, depth int) (*Schema, error) {
	if depth > maxSchemaDepth {
		return nil, fmt.Errorf("%w: schema nesting is too deep", ErrSchema)
	}
	st.nodes++
	if st.nodes > maxSchemaNodes {
		return nil, fmt.Errorf("%w: schema is too large", ErrSchema)
	}
	s := &Schema{}
	if ref, ok := m["$ref"]; ok {
		rs, ok := ref.(string)
		if !ok || !strings.HasPrefix(rs, "#/$defs/") {
			return nil, fmt.Errorf("%w: only local #/$defs references are supported", ErrSchema)
		}
		name := strings.TrimPrefix(rs, "#/$defs/")
		raw, ok := st.defs[name]
		if !ok {
			raw, ok = st.ext[name]
		}
		if !ok {
			return nil, fmt.Errorf("%w: unknown $ref %q", ErrSchema, rs)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var dv any
		if err := dec.Decode(&dv); err != nil {
			return nil, fmt.Errorf("%w: bad $defs entry", ErrSchema)
		}
		dm, ok := dv.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: $defs entry must be an object", ErrSchema)
		}
		return st.compile(dm, depth+1)
	}
	if t, ok := m["type"]; ok {
		switch tv := t.(type) {
		case string:
			if !validSchemaType(tv) {
				return nil, fmt.Errorf("%w: unknown type %q", ErrSchema, tv)
			}
			s.types = []string{tv}
		case []any:
			if len(tv) == 0 {
				return nil, fmt.Errorf("%w: type array is empty", ErrSchema)
			}
			for _, e := range tv {
				name, ok := e.(string)
				if !ok || !validSchemaType(name) {
					return nil, fmt.Errorf("%w: unknown type in array", ErrSchema)
				}
				s.types = append(s.types, name)
			}
		default:
			return nil, fmt.Errorf("%w: type must be a string or array of strings", ErrSchema)
		}
	}
	if p, ok := m["properties"]; ok {
		pm, ok := p.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: properties must be an object", ErrSchema)
		}
		s.properties = make(map[string]*Schema, len(pm))
		for name, pv := range pm {
			child, ok := pv.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%w: property %q must be a schema object", ErrSchema, name)
			}
			cs, err := st.compile(child, depth+1)
			if err != nil {
				return nil, err
			}
			s.properties[name] = cs
			s.propertyOrder = append(s.propertyOrder, name)
		}
	}
	if r, ok := m["required"]; ok {
		arr, ok := r.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: required must be an array of strings", ErrSchema)
		}
		for _, e := range arr {
			name, ok := e.(string)
			if !ok || name == "" {
				return nil, fmt.Errorf("%w: required must be an array of strings", ErrSchema)
			}
			s.required = append(s.required, name)
		}
	}
	if ap, ok := m["additionalProperties"]; ok {
		switch apv := ap.(type) {
		case bool:
			b := apv
			s.additionalBool = &b
		case map[string]any:
			cs, err := st.compile(apv, depth+1)
			if err != nil {
				return nil, err
			}
			s.additional = cs
		default:
			return nil, fmt.Errorf("%w: additionalProperties must be a boolean or a schema", ErrSchema)
		}
	}
	if it, ok := m["items"]; ok {
		im, ok := it.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: items must be a schema object", ErrSchema)
		}
		cs, err := st.compile(im, depth+1)
		if err != nil {
			return nil, err
		}
		s.items = cs
	}
	if en, ok := m["enum"]; ok {
		arr, ok := en.([]any)
		if !ok || len(arr) == 0 {
			return nil, fmt.Errorf("%w: enum must be a non-empty array", ErrSchema)
		}
		s.enum = arr
	}
	if cv, ok := m["const"]; ok {
		s.hasConst = true
		s.constVal = cv
	}
	if pt, ok := m["pattern"]; ok {
		ps, ok := pt.(string)
		if !ok || len(ps) > maxPatternChars {
			return nil, fmt.Errorf("%w: pattern must be a string of at most 512 characters", ErrSchema)
		}
		re, err := regexp.Compile(ps)
		if err != nil {
			return nil, fmt.Errorf("%w: pattern does not compile", ErrSchema)
		}
		s.pattern = re
	}
	nonNegInt := func(keyword string) (*int, error) {
		raw, ok := m[keyword]
		if !ok {
			return nil, nil
		}
		n, ok := jsonInt(raw)
		if !ok || n < 0 || n > 1<<30 {
			return nil, fmt.Errorf("%w: %s must be a non-negative integer", ErrSchema, keyword)
		}
		v := int(n)
		return &v, nil
	}
	var err error
	if s.minLength, err = nonNegInt("minLength"); err != nil {
		return nil, err
	}
	if s.maxLength, err = nonNegInt("maxLength"); err != nil {
		return nil, err
	}
	if s.minItems, err = nonNegInt("minItems"); err != nil {
		return nil, err
	}
	if s.maxItems, err = nonNegInt("maxItems"); err != nil {
		return nil, err
	}
	numBound := func(keyword string) (*float64, error) {
		raw, ok := m[keyword]
		if !ok {
			return nil, nil
		}
		f, ok := jsonNumber(raw)
		if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: %s must be a finite number", ErrSchema, keyword)
		}
		return &f, nil
	}
	if s.minimum, err = numBound("minimum"); err != nil {
		return nil, err
	}
	if s.maximum, err = numBound("maximum"); err != nil {
		return nil, err
	}
	for _, comb := range []struct {
		key string
		dst *[]*Schema
	}{{"anyOf", &s.anyOf}, {"oneOf", &s.oneOf}, {"allOf", &s.allOf}} {
		raw, ok := m[comb.key]
		if !ok {
			continue
		}
		arr, ok := raw.([]any)
		if !ok || len(arr) == 0 {
			return nil, fmt.Errorf("%w: %s must be a non-empty array", ErrSchema, comb.key)
		}
		for _, e := range arr {
			em, ok := e.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%w: %s entries must be schema objects", ErrSchema, comb.key)
			}
			cs, cerr := st.compile(em, depth+1)
			if cerr != nil {
				return nil, cerr
			}
			*comb.dst = append(*comb.dst, cs)
		}
	}
	return s, nil
}

func validSchemaType(t string) bool {
	switch t {
	case "object", "array", "string", "number", "integer", "boolean", "null":
		return true
	}
	return false
}

// jsonNumber converts a decoded JSON number (json.Number, float64 or an
// integer type) to float64.
func jsonNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(n.String(), 64)
		if err != nil {
			return 0, false
		}
		return f, true
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

// jsonInt reports whether v is a JSON number with an exact integer value.
func jsonInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := n.String()
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f != math.Trunc(f) || math.Abs(f) > 1<<53 {
			return 0, false
		}
		return int64(f), true
	case float64:
		if n != math.Trunc(n) || math.Abs(n) > 1<<53 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}

// Validate checks v against the compiled schema. It returns nil when v
// conforms and an error describing the first violation otherwise. The error
// never includes the offending value itself (only the location), so caller
// data does not leak into logs or responses.
func (s *Schema) Validate(v any) error {
	if s == nil {
		return nil
	}
	return s.validate(v, "$")
}

func (s *Schema) validate(v any, loc string) error {
	if s == nil {
		return nil
	}
	if len(s.types) > 0 {
		ok := false
		for _, t := range s.types {
			if typeMatches(t, v) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("%s: expected type %s", loc, strings.Join(s.types, "|"))
		}
	}
	if s.hasConst && !jsonEqual(s.constVal, v) {
		return fmt.Errorf("%s: does not equal const", loc)
	}
	if len(s.enum) > 0 {
		found := false
		for _, e := range s.enum {
			if jsonEqual(e, v) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: not one of the allowed values", loc)
		}
	}
	switch tv := v.(type) {
	case string:
		n := utf8.RuneCountInString(tv)
		if s.minLength != nil && n < *s.minLength {
			return fmt.Errorf("%s: shorter than minLength", loc)
		}
		if s.maxLength != nil && n > *s.maxLength {
			return fmt.Errorf("%s: longer than maxLength", loc)
		}
		if s.pattern != nil && !s.pattern.MatchString(tv) {
			return fmt.Errorf("%s: does not match pattern", loc)
		}
	case map[string]any:
		for _, req := range s.required {
			if _, ok := tv[req]; !ok {
				return fmt.Errorf("%s: missing required property %q", loc, req)
			}
		}
		for name, child := range s.properties {
			if pv, ok := tv[name]; ok {
				if err := child.validate(pv, loc+"."+name); err != nil {
					return err
				}
			}
		}
		if s.additionalBool != nil && !*s.additionalBool {
			for name := range tv {
				if _, ok := s.properties[name]; !ok {
					return fmt.Errorf("%s: unknown property %q", loc, name)
				}
			}
		}
		if s.additional != nil {
			for name, pv := range tv {
				if _, ok := s.properties[name]; ok {
					continue
				}
				if err := s.additional.validate(pv, loc+"."+name); err != nil {
					return err
				}
			}
		}
	case []any:
		if s.minItems != nil && len(tv) < *s.minItems {
			return fmt.Errorf("%s: fewer than minItems", loc)
		}
		if s.maxItems != nil && len(tv) > *s.maxItems {
			return fmt.Errorf("%s: more than maxItems", loc)
		}
		if s.items != nil {
			for i, e := range tv {
				if err := s.items.validate(e, loc+"["+strconv.Itoa(i)+"]"); err != nil {
					return err
				}
			}
		}
	case json.Number, float64, int, int64, uint64:
		if f, ok := jsonNumber(tv); ok {
			if s.minimum != nil && f < *s.minimum {
				return fmt.Errorf("%s: below minimum", loc)
			}
			if s.maximum != nil && f > *s.maximum {
				return fmt.Errorf("%s: above maximum", loc)
			}
		}
	}
	for _, sub := range s.allOf {
		if err := sub.validate(v, loc); err != nil {
			return err
		}
	}
	if len(s.anyOf) > 0 {
		matched := false
		for _, sub := range s.anyOf {
			if sub.validate(v, loc) == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: matches none of anyOf", loc)
		}
	}
	if len(s.oneOf) > 0 {
		count := 0
		for _, sub := range s.oneOf {
			if sub.validate(v, loc) == nil {
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("%s: must match exactly one of oneOf", loc)
		}
	}
	return nil
}

func typeMatches(t string, v any) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "number":
		_, ok := jsonNumber(v)
		return ok
	case "integer":
		_, ok := jsonInt(v)
		return ok
	}
	return false
}

func jsonEqual(a, b any) bool {
	if fa, ok := jsonNumber(a); ok {
		if fb, ok := jsonNumber(b); ok {
			return fa == fb
		}
		return false
	}
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}
