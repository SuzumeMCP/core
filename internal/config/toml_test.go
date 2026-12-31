package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseTOMLValues(t *testing.T) {
	src := strings.Join([]string{
		"# leading comment",
		`basic = "line\n\ttab \"quoted\" \\ \u3059 = # not a comment"`,
		`literal = 'C:\path\no\escape'`,
		`pos = +7`,
		`neg = -5`,
		`under = 1_000_000`,
		`yes = true`,
		`no = false`,
		`arr = [`,
		`  "a,b",  # comma inside string`,
		`  "c#d",  # hash inside string`,
		`  'e]f',  # bracket inside string`,
		`]`,
		`empty = []`,
		`"quoted key" = "qv"`,
		`dotted.key.part = 9`,
		`maxrune = "\U0010FFFF"`,
		`astral = "\U0001F600"`,
	}, "\r\n")

	root, terr := parseTOML([]byte(src))
	if terr != nil {
		t.Fatalf("parseTOML: %v", terr)
	}
	if got, want := root["basic"], "line\n\ttab \"quoted\" \\ す = # not a comment"; got != want {
		t.Errorf("basic = %q, want %q", got, want)
	}
	if got := root["literal"]; got != `C:\path\no\escape` {
		t.Errorf("literal = %q", got)
	}
	if root["pos"] != int64(7) || root["neg"] != int64(-5) || root["under"] != int64(1000000) {
		t.Errorf("integers = %v %v %v", root["pos"], root["neg"], root["under"])
	}
	if root["yes"] != true || root["no"] != false {
		t.Errorf("booleans = %v %v", root["yes"], root["no"])
	}
	if got, want := root["arr"], []any{"a,b", "c#d", "e]f"}; !reflect.DeepEqual(got, want) {
		t.Errorf("arr = %#v, want %#v", got, want)
	}
	if got := root["empty"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("empty = %#v, want []any{}", got)
	}
	if root["quoted key"] != "qv" {
		t.Errorf("quoted key = %v", root["quoted key"])
	}
	if got, want := root["maxrune"], "\U0010FFFF"; got != want {
		t.Errorf("maxrune = %q, want %q", got, want)
	}
	if got, want := root["astral"], "\U0001F600"; got != want {
		t.Errorf("astral = %q, want %q", got, want)
	}
	dotted, ok := root["dotted"].(map[string]any)
	if !ok {
		t.Fatalf("dotted is not a table: %#v", root["dotted"])
	}
	keyPart, ok := dotted["key"].(map[string]any)
	if !ok || keyPart["part"] != int64(9) {
		t.Errorf("dotted.key.part = %#v", root["dotted"])
	}
}

func TestParseTOMLBOMAndTables(t *testing.T) {
	src := "\xEF\xBB\xBF[experimental]\nenabled = true\n\n[experimental.features]\nfoo = true\n"
	root, terr := parseTOML([]byte(src))
	if terr != nil {
		t.Fatalf("parseTOML with BOM: %v", terr)
	}
	exp := root["experimental"].(map[string]any)
	if exp["enabled"] != true {
		t.Errorf("experimental.enabled = %v", exp["enabled"])
	}
	feats := exp["features"].(map[string]any)
	if feats["foo"] != true {
		t.Errorf("experimental.features.foo = %v", feats["foo"])
	}
}

func TestParseTOMLErrors(t *testing.T) {
	const secret = "SUPERSECRETVALUE"
	cases := []struct {
		name       string
		src        string
		wantReason string
	}{
		{"unterminated basic string", `key = "unterminated ` + secret, "unterminated string"},
		{"unterminated literal string", `key = 'unterminated ` + secret, "unterminated string"},
		{"newline in string", "key = \"a\nb\"", "unterminated string"},
		{"invalid escape", `key = "` + secret + `\q"`, "invalid escape sequence"},
		{"short unicode escape", `key = "\u12"`, "invalid escape sequence"},
		{"unicode escape above max rune", `key = "\U00110000"`, "invalid escape sequence"},
		{"unicode escape uint32 max", `key = "\UFFFFFFFF"`, "invalid escape sequence"},
		{"unicode surrogate escape", `key = "\uD800"`, "invalid escape sequence"},
		{"unicode surrogate escape upper bound", `key = "\uDFFF"`, "invalid escape sequence"},
		{"float rejected", `key = 1.5`, "unsupported value syntax"},
		{"exponent rejected", `key = 1e3`, "unsupported value syntax"},
		{"date rejected", `key = 2026-01-01`, "unsupported value syntax"},
		{"time rejected", `key = 12:30`, "unsupported value syntax"},
		{"inline table rejected", `key = {a = 1}`, "inline tables are not supported"},
		{"unterminated array", `key = [1, 2`, "unterminated array"},
		{"missing array comma", `key = [1 2]`, "expected ',' or ']' in array"},
		{"unclosed table header", "[oauth", "expected ']' after table name"},
		{"array of tables rejected", "[[oauth]]", "array of tables is not supported"},
		{"duplicate key", "key = 1\nkey = 2", "duplicate key"},
		{"duplicate table", "[oauth]\nx = 1\n[oauth]\ny = 2", "duplicate table"},
		{"table key conflict", "key = 1\n[key]\ny = 2", "key conflicts with a table"},
		{"missing equals", `key "v"`, "expected '=' after key"},
		{"invalid boolean token", "key = tru", "invalid value syntax"},
		{"trailing garbage after boolean", "key = truex", "invalid value syntax"},
		{"invalid bare value", "key = @nope", "invalid value syntax"},
		{"integer overflow", "key = 999999999999999999999999999999", "integer out of range"},
		{"double underscore number", "key = 1__0", "invalid number"},
		{"empty key segment", "= 1", "invalid key"},
		{"trailing garbage after value", `key = "v" extra`, "unexpected characters after value"},
		{"trailing garbage table", "[oauth] extra", "unexpected characters after value"},
		{"missing value", "key =", "missing value"},
		{"empty table name", "[]", "invalid key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, terr := parseTOML([]byte(tc.src))
			if terr == nil {
				t.Fatalf("parseTOML(%q) succeeded, want error", tc.src)
			}
			if !strings.Contains(terr.Error(), tc.wantReason) {
				t.Errorf("error = %q, want reason %q", terr.Error(), tc.wantReason)
			}
			if terr.line < 1 || terr.col < 1 {
				t.Errorf("error position = %d:%d, want >= 1:1", terr.line, terr.col)
			}
			if strings.Contains(terr.Error(), secret) {
				t.Errorf("parse error leaked source value: %q", terr.Error())
			}
		})
	}
}

func TestParseTOMLErrorLineNumbers(t *testing.T) {
	src := "a = 1\nb = 2\nc = \"broken\n"
	_, terr := parseTOML([]byte(src))
	if terr == nil {
		t.Fatalf("expected parse error")
	}
	if terr.line != 3 {
		t.Errorf("line = %d, want 3", terr.line)
	}
	src2 := "a = 1\nb = @\n"
	_, terr = parseTOML([]byte(src2))
	if terr == nil || terr.line != 2 {
		t.Fatalf("line = %v, want 2 (err=%v)", terr, terr)
	}
}
