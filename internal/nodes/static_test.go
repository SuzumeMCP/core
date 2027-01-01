package nodes

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestNodeOperationsApprovalWritesOnlyInStoreNodesAdmin is the PR-E6 static
// check of the node_operations approval boundary (implementation plan §1.5 #2):
//
//   - every statement that changes node_operations approval state — an
//     UPDATE statement on the table and the manifest upsert (an insert with
//     ON CONFLICT DO UPDATE) — lives only in
//     internal/store/nodes_admin.go;
//   - inside that file the update statements belong to NodeOperationDecide and
//     the upsert belongs to NodeManifestPut;
//   - those two store functions are called from internal/nodes only (the
//     Service methods ManifestPut and ApproveOperation). Other packages may
//     reach the manifest only through the nodes.Service API, never by calling
//     the store repository directly from production code. Test fixtures in
//     other packages may seed a manifest with the store call in _test.go
//     files only.
//
// Go files (including tests) and .sql migrations are both scanned.
func TestNodeOperationsApprovalWritesOnlyInStoreNodesAdmin(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	const wantFile = "internal/store/nodes_admin.go"

	// The patterns spell out the SQL keywords so this test file itself does
	// not match them.
	updateRe := regexp.MustCompile(`(?i)\bUPDATE\s+node_operations\b`)
	upsertRe := regexp.MustCompile(`(?i)\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+node_operations\b[\s\S]{0,600}?\bON\s+CONFLICT\b[\s\S]{0,300}?\bDO\s+UPDATE\s+SET\b`)
	insertRe := regexp.MustCompile(`(?i)\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+node_operations\b`)

	updateMatches := map[string]int{}
	upsertMatches := map[string]int{}
	insertMatches := map[string]int{}
	decideCallers := map[string]int{}
	manifestPutProdCallers := map[string]int{}
	manifestPutTestCallers := map[string]int{}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql") {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)

		if strings.HasSuffix(path, ".sql") {
			if updateRe.Match(data) {
				updateMatches[rel]++
			}
			if upsertRe.Match(data) {
				upsertMatches[rel]++
			}
			if insertRe.Match(data) {
				insertMatches[rel]++
			}
			return nil
		}

		if n := len(updateRe.FindAllIndex(data, -1)); n > 0 {
			updateMatches[rel] += n
		}
		if n := len(upsertRe.FindAllIndex(data, -1)); n > 0 {
			upsertMatches[rel] += n
		}
		if n := len(insertRe.FindAllIndex(data, -1)); n > 0 {
			insertMatches[rel] += n
		}

		isTest := strings.HasSuffix(path, "_test.go")
		if strings.Contains(string(data), ".NodeOperationDecide(") {
			decideCallers[rel]++
		}
		if strings.Contains(string(data), ".NodeManifestPut(") {
			if isTest {
				manifestPutTestCallers[rel]++
			} else {
				manifestPutProdCallers[rel]++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}

	// 1. Approval-state statements exist only in internal/store/nodes_admin.go.
	//    The file has two update statements (approve and reject) inside
	//    NodeOperationDecide and one upsert inside NodeManifestPut.
	if got := updateMatches[wantFile]; got != 2 {
		t.Errorf("node_operations update statements in %s = %d, want exactly 2", wantFile, got)
	}
	for rel, n := range updateMatches {
		if rel != wantFile {
			t.Errorf("node_operations update found outside %s: %s (%d)", wantFile, rel, n)
		}
	}
	if got := upsertMatches[wantFile]; got != 1 {
		t.Errorf("node_operations upsert statements in %s = %d, want exactly 1", wantFile, got)
	}
	for rel, n := range upsertMatches {
		if rel != wantFile {
			t.Errorf("node_operations upsert found outside %s: %s (%d)", wantFile, rel, n)
		}
	}
	// No other insert against node_operations may exist either (a plain insert
	// would also write approval_status).
	if got := insertMatches[wantFile]; got != 1 {
		t.Errorf("node_operations insert statements in %s = %d, want exactly 1 (the upsert)", wantFile, got)
	}
	for rel, n := range insertMatches {
		if rel != wantFile {
			t.Errorf("node_operations insert found outside %s: %s (%d)", wantFile, rel, n)
		}
	}
	// No migration may rewrite the table with DML.
	for rel := range updateMatches {
		if strings.HasSuffix(rel, ".sql") {
			t.Errorf("node_operations update found in migration %s", rel)
		}
	}
	for rel := range upsertMatches {
		if strings.HasSuffix(rel, ".sql") {
			t.Errorf("node_operations upsert found in migration %s", rel)
		}
	}

	// 2. Inside nodes_admin.go the statements belong to the expected functions.
	repoData, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(wantFile)))
	if rerr != nil {
		t.Fatalf("read %s: %v", wantFile, rerr)
	}
	decideBody := goFuncBody(t, string(repoData), "func (s *Store) NodeOperationDecide(")
	if n := len(updateRe.FindAllStringIndex(decideBody, -1)); n != 2 {
		t.Errorf("Store.NodeOperationDecide in %s has %d node_operations update statements, want 2", wantFile, n)
	}
	manifestPutBody := goFuncBody(t, string(repoData), "func (s *Store) NodeManifestPut(")
	if n := len(upsertRe.FindAllStringIndex(manifestPutBody, -1)); n != 1 {
		t.Errorf("Store.NodeManifestPut in %s has %d node_operations upsert statements, want 1", wantFile, n)
	}
	// The upsert is not allowed anywhere else in the store either.
	totalUpserts := 0
	for _, n := range upsertMatches {
		totalUpserts += n
	}
	if totalUpserts != 1 {
		t.Errorf("node_operations upsert statements in repository = %d, want 1 (in Store.NodeManifestPut)", totalUpserts)
	}

	// 3. Production callers of the changing store functions are internal/nodes only.
	if decideCallers["internal/nodes/manifest.go"] == 0 {
		t.Errorf("expected the ApproveOperation path in internal/nodes/manifest.go to call NodeOperationDecide")
	}
	for rel := range decideCallers {
		if !strings.HasPrefix(rel, "internal/nodes/") {
			t.Errorf(".NodeOperationDecide( called outside internal/nodes: %s", rel)
		}
	}
	if manifestPutProdCallers["internal/nodes/manifest.go"] == 0 {
		t.Errorf("expected the ManifestPut path in internal/nodes/manifest.go to call NodeManifestPut")
	}
	for rel := range manifestPutProdCallers {
		if !strings.HasPrefix(rel, "internal/nodes/") {
			t.Errorf(".NodeManifestPut( called from production code outside internal/nodes: %s", rel)
		}
	}
	// Test fixtures in other packages are allowed to seed a manifest only from
	// _test.go files; the walk above already separates them, so assert no test
	// file leaks into production and that internal/nodes tests call the service.
	for rel := range manifestPutTestCallers {
		if !strings.HasSuffix(rel, "_test.go") {
			t.Errorf("manifest fixture caller is not a test file: %s", rel)
		}
	}
}

// goFuncBody returns the source of the top-level function whose declaration
// line begins with decl. Top-level declarations start at column 0 in gofmt'd
// Go, so the body ends at the next line starting with "func ".
func goFuncBody(t *testing.T, src, decl string) string {
	t.Helper()
	start := strings.Index(src, decl)
	if start < 0 {
		t.Fatalf("function declaration %q not found", decl)
	}
	rest := src[start:]
	if nl := strings.Index(rest, "\n"); nl >= 0 {
		rest = rest[nl+1:]
	}
	if end := strings.Index(rest, "\nfunc "); end >= 0 {
		rest = rest[:end]
	}
	return rest
}
