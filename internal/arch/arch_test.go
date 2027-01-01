// Package arch holds tests that keep the repository's architecture honest:
// scripts/check-arch.sh must pass on this repository and must fail on every
// kind of intentional violation (§1.3 dependency rules).
package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const fixtureModule = "github.com/SuzumeMCP/server"

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

// runCheck runs scripts/check-arch.sh against dir and returns its combined output.
func runCheck(t *testing.T, dir string) (string, error) {
	t.Helper()
	script := filepath.Join(repoRoot(t), "scripts", "check-arch.sh")
	cmd := exec.Command("bash", script, dir)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestCheckArchPassesOnRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts/check-arch.sh needs bash; CI runs this test on Linux")
	}
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "scripts", "check-arch.sh")); err != nil {
		t.Fatalf("check-arch.sh not found: %v", err)
	}
	out, err := runCheck(t, root)
	if err != nil {
		t.Fatalf("check-arch.sh must pass on this repository: %v\n%s", err, out)
	}
	if !strings.Contains(out, "check-arch: PASS") {
		t.Fatalf("unexpected check-arch output:\n%s", out)
	}
}

// goFile builds a minimal Go source file with the given package clause and imports.
func goFile(pkg string, imports ...string) string {
	var b strings.Builder
	b.WriteString("package " + pkg + "\n\n")
	if len(imports) > 0 {
		b.WriteString("import (\n")
		for _, imp := range imports {
			b.WriteString("\t_ \"" + imp + "\"\n")
		}
		b.WriteString(")\n")
	}
	return b.String()
}

func modPath(rel string) string { return fixtureModule + "/" + rel }

// writeFixture creates a temporary module with the given files (path -> content)
// plus a go.mod declaring the repository module path.
func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if _, ok := files["go.mod"]; !ok {
		files["go.mod"] = "module " + fixtureModule + "\n\ngo 1.27\n"
	}
	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// cleanFixture is a small but complete module that satisfies every layer rule,
// including the allow-listed same-layer L2 imports and SQL inside internal/store.
func cleanFixture() map[string]string {
	return map[string]string{
		"internal/platform/p.go":        goFile("platform"),
		"internal/config/c.go":          goFile("config", modPath("internal/platform"), modPath("internal/errors")),
		"internal/errors/e.go":          goFile("errors", modPath("internal/platform")),
		"internal/crypto/c.go":          goFile("crypto", modPath("internal/platform")),
		"internal/snp/s.go":             goFile("snp", modPath("internal/platform"), modPath("internal/errors"), modPath("internal/crypto")),
		"internal/ratelimit/r.go":       goFile("ratelimit", modPath("internal/platform")),
		"internal/store/s.go":           goFile("store", "database/sql", modPath("internal/platform"), modPath("internal/errors"), modPath("internal/crypto")),
		"internal/authz/a.go":           goFile("authz", modPath("internal/store"), modPath("internal/snp"), modPath("internal/platform")),
		"internal/principals/p.go":      goFile("principals", modPath("internal/store"), modPath("internal/crypto")),
		"internal/oauth/o.go":           goFile("oauth", modPath("internal/store"), modPath("internal/crypto"), modPath("internal/config"), modPath("internal/ratelimit")),
		"internal/consoleauth/c.go":     goFile("consoleauth", modPath("internal/store"), modPath("internal/crypto"), modPath("internal/ratelimit")),
		"internal/guardrails/g.go":      goFile("guardrails", modPath("internal/store"), modPath("internal/config")),
		"internal/nodes/n.go":           goFile("nodes", modPath("internal/store"), modPath("internal/snp"), modPath("internal/crypto"), modPath("internal/authz")),
		"internal/events/e.go":          goFile("events", modPath("internal/store")),
		"internal/jobs/j.go":            goFile("jobs", modPath("internal/store"), modPath("internal/authz"), modPath("internal/snp"), modPath("internal/events")),
		"internal/files/f.go":           goFile("files", modPath("internal/store"), modPath("internal/crypto"), modPath("internal/authz"), modPath("internal/config")),
		"internal/board/b.go":           goFile("board", modPath("internal/store"), modPath("internal/events")),
		"internal/audit/a.go":           goFile("audit", modPath("internal/store")),
		"internal/guides/g.go":          goFile("guides", modPath("internal/store")),
		"internal/core/c.go":            goFile("core", modPath("internal/store"), modPath("internal/authz"), modPath("internal/jobs"), modPath("internal/platform")),
		"internal/httpapi/h.go":         goFile("httpapi", "net/http", modPath("internal/errors"), modPath("internal/platform"), modPath("internal/config")),
		"internal/consoleipc/c.go":      goFile("consoleipc", modPath("internal/core"), modPath("internal/consoleauth"), modPath("internal/oauth")),
		"internal/entry/discovery/d.go": goFile("discovery", modPath("internal/core"), modPath("internal/httpapi")),
		"internal/entry/oauth/o.go":     goFile("oauthentry", modPath("internal/oauth"), modPath("internal/httpapi"), modPath("internal/errors")),
		"internal/entry/console/c.go":   goFile("consoleentry", modPath("internal/core"), modPath("internal/consoleauth"), modPath("internal/httpapi")),
		"internal/entry/api/a.go":       goFile("apientry", modPath("internal/core"), modPath("internal/httpapi")),
		"internal/entry/board/b.go":     goFile("boardentry", modPath("internal/board"), modPath("internal/httpapi")),
		"internal/entry/nodev0/n.go":    goFile("nodev0", modPath("internal/snp"), modPath("internal/nodes"), modPath("internal/jobs"), modPath("internal/httpapi")),
		"internal/entry/share/s.go":     goFile("share", modPath("internal/files"), modPath("internal/httpapi")),
		"internal/entry/dav/d.go":       goFile("dav", modPath("internal/files"), modPath("internal/authz"), modPath("internal/httpapi")),
		"internal/entry/mcp/m.go":       goFile("mcpentry", modPath("internal/core"), modPath("internal/httpapi")),
		"cmd/suzumemcp/main.go":         goFile("main", modPath("internal/entry/mcp"), modPath("internal/core"), modPath("internal/store")),
	}
}

func TestCheckArchFixtures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts/check-arch.sh needs bash; CI runs this test on Linux")
	}

	with := func(base map[string]string, extra map[string]string) map[string]string {
		out := make(map[string]string, len(base)+len(extra))
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}

	cases := []struct {
		name     string
		files    map[string]string
		wantPass bool
		wantText string // substring expected in the output
	}{
		{
			name:     "clean module passes",
			files:    cleanFixture(),
			wantPass: true,
			wantText: "check-arch: PASS",
		},
		{
			name: "L0 importing L1 fails",
			files: with(cleanFixture(), map[string]string{
				"internal/platform/p.go": goFile("platform", modPath("internal/store")),
				// store is kept free of internal imports so the fixture stays acyclic
				"internal/store/s.go": goFile("store", "database/sql"),
			}),
			wantText: "layer violation",
		},
		{
			name: "L1 importing L2 fails",
			files: with(cleanFixture(), map[string]string{
				"internal/store/s.go": goFile("store", modPath("internal/authz")),
				"internal/authz/a.go": goFile("authz", modPath("internal/snp"), modPath("internal/platform")),
			}),
			wantText: "layer violation",
		},
		{
			name: "L2 importing L3 fails",
			files: with(cleanFixture(), map[string]string{
				// core keeps its other imports out of the way so the fixture
				// stays acyclic and go list can report the import graph.
				"internal/core/c.go":  goFile("core", modPath("internal/platform")),
				"internal/authz/a.go": goFile("authz", modPath("internal/store"), modPath("internal/core")),
			}),
			wantText: "layer violation",
		},
		{
			name: "entry importing another domain fails",
			files: with(cleanFixture(), map[string]string{
				"internal/entry/mcp/m.go": goFile("mcpentry", modPath("internal/core"), modPath("internal/httpapi"), modPath("internal/authz")),
			}),
			wantText: "allow-list",
		},
		{
			name: "entry importing internal/store fails",
			files: with(cleanFixture(), map[string]string{
				"internal/entry/console/c.go": goFile("consoleentry", modPath("internal/core"), modPath("internal/httpapi"), modPath("internal/store")),
			}),
			wantText: "allow-list",
		},
		{
			name: "httpapi importing core fails",
			files: with(cleanFixture(), map[string]string{
				"internal/httpapi/h.go": goFile("httpapi", "net/http", modPath("internal/core")),
			}),
			wantText: "allow-list",
		},
		{
			name: "consoleipc importing store fails",
			files: with(cleanFixture(), map[string]string{
				"internal/consoleipc/c.go": goFile("consoleipc", modPath("internal/core"), modPath("internal/store")),
			}),
			wantText: "allow-list",
		},
		{
			name: "database/sql outside store fails (config)",
			files: with(cleanFixture(), map[string]string{
				"internal/config/c.go": goFile("config", "database/sql", modPath("internal/platform"), modPath("internal/errors")),
			}),
			wantText: "database/sql",
		},
		{
			name: "database/sql outside store fails (entry)",
			files: with(cleanFixture(), map[string]string{
				"internal/entry/api/a.go": goFile("apientry", "database/sql", modPath("internal/core"), modPath("internal/httpapi")),
			}),
			wantText: "outside internal/store",
		},
		{
			name: "SQLite driver outside store fails",
			files: with(cleanFixture(), map[string]string{
				"internal/jobs/j.go":            goFile("jobs", modPath("internal/store"), "github.com/SuzumeMCP/server/internal/fake/sqlitewrap"),
				"internal/fake/sqlitewrap/w.go": goFile("sqlitewrap"),
			}),
			wantText: "outside internal/store",
		},
		{
			name: "net/http in core fails",
			files: with(cleanFixture(), map[string]string{
				"internal/core/c.go": goFile("core", "net/http", modPath("internal/store")),
			}),
			wantText: "must stay transport independent",
		},
		{
			name: "errors importing non-platform fails",
			files: with(cleanFixture(), map[string]string{
				"internal/errors/e.go": goFile("errors", modPath("internal/platform"), modPath("internal/crypto")),
			}),
			wantText: "internal/errors may only depend on internal/platform",
		},
		{
			name: "unlisted same-layer L2 import fails",
			files: with(cleanFixture(), map[string]string{
				"internal/audit/a.go": goFile("audit", modPath("internal/store"), modPath("internal/oauth")),
			}),
			wantText: "same-layer L2 import is not in the allow-list",
		},
		{
			name: "unclassified internal package fails",
			files: with(cleanFixture(), map[string]string{
				"internal/widget/w.go": goFile("widget"),
			}),
			wantText: "not classified",
		},
		{
			name: "SQL in comment or prose string outside store passes",
			files: with(cleanFixture(), map[string]string{
				"internal/jobs/j.go": "package jobs\n\n// SELECT id FROM jobs in a comment\n\nconst msg = \"select a value from the list\"\n",
			}),
			wantPass: true,
			wantText: "check-arch: PASS",
		},
		{
			name: "SQL string literal inside internal/store passes",
			files: with(cleanFixture(), map[string]string{
				"internal/store/s.go": goFile("store", "database/sql", modPath("internal/platform"), modPath("internal/errors"), modPath("internal/crypto")) + "\nconst q = `SELECT id FROM jobs`\n",
			}),
			wantPass: true,
			wantText: "check-arch: PASS",
		},
		{
			name: "SQL string literal outside store fails",
			files: with(cleanFixture(), map[string]string{
				"internal/jobs/j.go": "package jobs\n\nconst q = `SELECT id FROM jobs WHERE state = ?`\n",
			}),
			wantText: "SQL string literal",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeFixture(t, tc.files)
			out, err := runCheck(t, dir)
			if tc.wantPass {
				if err != nil {
					t.Fatalf("expected PASS, got error %v:\n%s", err, out)
				}
			} else if err == nil {
				t.Fatalf("expected FAIL, but check-arch.sh passed:\n%s", out)
			}
			if !strings.Contains(out, tc.wantText) {
				t.Fatalf("output does not contain %q:\n%s", tc.wantText, out)
			}
			if !tc.wantPass && !strings.Contains(out, "check-arch: FAIL") {
				t.Fatalf("failing run lacks the FAIL summary:\n%s", out)
			}
		})
	}
}
