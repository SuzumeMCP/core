package jobs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestInsertIntoJobsOnlyInJobsPackage is the PR-12 static check: the
// job-queue insert statement exists only in internal/jobs (the single
// Enqueue path). Any Go file outside internal/jobs containing the statement
// fails the test.
func TestInsertIntoJobsOnlyInJobsPackage(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	// The pattern is split so this test file itself is not the only match;
	// internal/jobs is excluded from the walk targets.
	re := regexp.MustCompile(`(?i)INSERT\s+(?:OR\s+\w+\s+)?INTO\s+jobs\b`)
	inJobs := 0
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if !re.Match(data) {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/jobs/") {
			inJobs++
			return nil
		}
		t.Errorf("INSERT INTO jobs found outside internal/jobs: %s", rel)
		return nil
	}); err != nil {
		t.Fatalf("walk repository: %v", err)
	}
	if inJobs == 0 {
		t.Fatalf("expected the single job insert statement inside internal/jobs")
	}
}
