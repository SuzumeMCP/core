package arch

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stripGoComments removes // and /* */ comments while leaving string, raw
// string and rune literals intact, so a source check sees only executable
// code and literals.
func stripGoComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	const (
		normal = iota
		lineComment
		blockComment
		doubleQuoted
		rawQuoted
		runeLit
	)
	state := normal
	for i := 0; i < len(src); i++ {
		c := src[i]
		var next byte
		if i+1 < len(src) {
			next = src[i+1]
		}
		switch state {
		case normal:
			switch {
			case c == '/' && next == '/':
				state = lineComment
				i++
			case c == '/' && next == '*':
				state = blockComment
				i++
			case c == '"':
				state = doubleQuoted
				b.WriteByte(c)
			case c == '`':
				state = rawQuoted
				b.WriteByte(c)
			case c == '\'':
				state = runeLit
				b.WriteByte(c)
			default:
				b.WriteByte(c)
			}
		case lineComment:
			if c == '\n' {
				state = normal
				b.WriteByte('\n')
			}
		case blockComment:
			if c == '*' && next == '/' {
				state = normal
				i++
			} else if c == '\n' {
				b.WriteByte('\n')
			}
		case doubleQuoted:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
			} else if c == '"' || c == '\n' {
				state = normal
			}
		case rawQuoted:
			b.WriteByte(c)
			if c == '`' {
				state = normal
			}
		case runeLit:
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
			} else if c == '\'' || c == '\n' {
				state = normal
			}
		}
	}
	return b.String()
}

// TestLegacySNPServerKeysAbolished guards H-01 requirement 6: the abolished
// snp_server_keys table / SNPServerKey store API must not be used by any
// non-test Go code anymore, and no migration other than the historical 0005
// (which created it) and 0012 (which drops it) may mention the table.
func TestLegacySNPServerKeysAbolished(t *testing.T) {
	root := repoRoot(t)

	var offenders []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		// The arch tests themselves carry these identifiers as fixtures.
		if strings.HasPrefix(rel, "internal/arch/") {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		code := stripGoComments(string(data))
		if strings.Contains(code, "SNPServerKey") {
			offenders = append(offenders, rel+": references SNPServerKey")
		}
		if strings.Contains(code, "snp_server_keys") {
			offenders = append(offenders, rel+": references snp_server_keys in code")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if len(offenders) > 0 {
		t.Errorf("abolished snp_server_keys is still used in non-test code:\n  %s", strings.Join(offenders, "\n  "))
	}

	migDir := filepath.Join(root, "internal", "store", "migrations")
	entries, err := os.ReadDir(migDir)
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	mentions := []string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(migDir, e.Name()))
		if rerr != nil {
			t.Fatalf("read %s: %v", e.Name(), rerr)
		}
		sql := string(data)
		if !strings.Contains(sql, "snp_server_keys") {
			continue
		}
		mentions = append(mentions, e.Name())
		switch e.Name() {
		case "0005_snp_nodes.sql":
			if !strings.Contains(sql, "CREATE TABLE snp_server_keys") {
				t.Errorf("historical 0005_snp_nodes.sql no longer creates the legacy table")
			}
		case "0012_snp_server_p256_key.sql":
			if !strings.Contains(sql, "DROP TABLE snp_server_keys") {
				t.Errorf("0012 must drop snp_server_keys")
			}
			if strings.Contains(sql, "CREATE TABLE snp_server_keys") {
				t.Errorf("0012 must not recreate snp_server_keys")
			}
		default:
			t.Errorf("migration %s mentions snp_server_keys; only historical 0005 and dropping 0012 may", e.Name())
		}
	}
	want := map[string]bool{"0005_snp_nodes.sql": true, "0012_snp_server_p256_key.sql": true}
	for _, m := range mentions {
		delete(want, m)
	}
	for missing := range want {
		t.Errorf("expected migration %s to mention snp_server_keys (historical create / drop)", missing)
	}
}
