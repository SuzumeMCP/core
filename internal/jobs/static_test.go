package jobs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestInsertIntoJobsOnlyInStoreJobRepository is the PR-E2 static check of the
// job-queue persistence boundary:
//
//   - the job-table insert statement exists only in internal/store/jobs_repo.go,
//     inside the sqlInsertJob constant executed by DomainTx.JobInsert;
//   - DomainTx.JobInsert is called only from internal/jobs (the single
//     txInsertJob path in Enqueue);
//   - the jobs-domain helper txInsertJob is referenced only inside
//     internal/jobs.
//
// Go files (including tests) and .sql migrations are both scanned.
func TestInsertIntoJobsOnlyInStoreJobRepository(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	// Split the keyword so this test file itself does not match.
	insertRe := regexp.MustCompile(`(?i)\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+jobs\b`)
	const wantFile = "internal/store/jobs_repo.go"

	insertMatches := map[string]int{}
	jobInsertCallers := map[string]int{}
	txInsertJobRefs := map[string]int{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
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
			if insertRe.Match(data) {
				insertMatches[rel]++
			}
			return nil
		}
		if insertRe.Match(data) {
			insertMatches[rel]++
		}
		if strings.Contains(string(data), ".JobInsert(") {
			jobInsertCallers[rel]++
		}
		if strings.Contains(string(data), "txInsertJob(") {
			txInsertJobRefs[rel]++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}

	// 1. The job-table insert exists in exactly one file: the store repository.
	if insertMatches[wantFile] != 1 {
		t.Errorf("job-table insert statements in %s = %d, want exactly 1", wantFile, insertMatches[wantFile])
	}
	for rel, n := range insertMatches {
		if rel != wantFile {
			t.Errorf("job-table insert found outside %s: %s (%d)", wantFile, rel, n)
		}
	}

	// 2. The store persistence function wraps sqlInsertJob.
	repoData, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(wantFile)))
	if rerr != nil {
		t.Fatalf("read %s: %v", wantFile, rerr)
	}
	repoSrc := string(repoData)
	fnRe := regexp.MustCompile(`(?s)func\s+\(t \*DomainTx\)\s+JobInsert\(.*?\n\}`)
	fn := fnRe.FindString(repoSrc)
	if fn == "" {
		t.Fatalf("%s has no func (t *DomainTx) JobInsert", wantFile)
	}
	if !strings.Contains(fn, "sqlInsertJob") {
		t.Errorf("DomainTx.JobInsert in %s does not execute sqlInsertJob", wantFile)
	}

	// 3. JobInsert is called only from internal/jobs.
	if jobInsertCallers["internal/jobs/store.go"] == 0 {
		t.Errorf("expected the txInsertJob helper in internal/jobs/store.go to call JobInsert")
	}
	for rel := range jobInsertCallers {
		if !strings.HasPrefix(rel, "internal/jobs/") {
			t.Errorf(".JobInsert( called outside internal/jobs: %s", rel)
		}
	}

	// 4. txInsertJob stays confined to internal/jobs.
	if txInsertJobRefs["internal/jobs/enqueue.go"] == 0 {
		t.Errorf("expected Enqueue in internal/jobs/enqueue.go to call txInsertJob")
	}
	for rel := range txInsertJobRefs {
		if !strings.HasPrefix(rel, "internal/jobs/") {
			t.Errorf("txInsertJob referenced outside internal/jobs: %s", rel)
		}
	}
}
