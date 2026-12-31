package main

import (
	"bytes"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestVersionOutputFormat(t *testing.T) {
	oldVersion, oldCommit := version, commit
	t.Cleanup(func() { version, commit = oldVersion, oldCommit })
	version, commit = "1.2.3", "abc1234"

	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(version) exit = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("version wrote to stderr: %q", stderr.String())
	}
	got := strings.TrimRight(stdout.String(), "\n")
	want := "name=SuzumeMCP version=1.2.3 commit=abc1234 go=" + runtime.Version()
	if got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
	if strings.Count(got, "\n") != 0 {
		t.Fatalf("version output must be a single line: %q", got)
	}
	re := regexp.MustCompile(`^name=SuzumeMCP version=\S+ commit=\S+ go=go[0-9]+\.[0-9]+(\.[0-9]+)?\S*$`)
	if !re.MatchString(got) {
		t.Fatalf("version output %q does not match the required format", got)
	}
	fields := strings.Fields(got)
	if len(fields) != 4 {
		t.Fatalf("version output has %d fields, want 4: %q", len(fields), got)
	}
	for i, prefix := range []string{"name=SuzumeMCP", "version=", "commit=", "go="} {
		if !strings.HasPrefix(fields[i], prefix) {
			t.Errorf("field %d = %q, want prefix %q", i, fields[i], prefix)
		}
	}
}

func TestVersionDefaults(t *testing.T) {
	oldVersion, oldCommit := version, commit
	t.Cleanup(func() { version, commit = oldVersion, oldCommit })
	version, commit = "dev", "none"

	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(version) exit = %d", code)
	}
	got := strings.TrimSpace(stdout.String())
	if !strings.HasPrefix(got, "name=SuzumeMCP version=dev commit=none go=") {
		t.Fatalf("default version output = %q", got)
	}
	if !strings.HasSuffix(got, "go="+runtime.Version()) {
		t.Fatalf("version output does not end with go=%s: %q", runtime.Version(), got)
	}
}

func TestSkeletonSubcommandsFailClearly(t *testing.T) {
	for _, cmd := range []string{"serve", "migrate", "init", "doctor"} {
		t.Run(cmd, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{cmd}, &stdout, &stderr)
			if code == 0 {
				t.Fatalf("%s exit = 0, want non-zero for the PR-01 skeleton", cmd)
			}
			if stdout.Len() != 0 {
				t.Errorf("%s wrote to stdout: %q", cmd, stdout.String())
			}
			msg := stderr.String()
			if !strings.Contains(msg, cmd) || !strings.Contains(msg, "not implemented yet") {
				t.Errorf("%s stderr = %q, want a clear not-implemented message", cmd, msg)
			}
		})
	}
}

func TestHelpAndUnknownCommands(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{arg}, &stdout, &stderr); code != 0 {
			t.Errorf("run(%s) exit = %d, want 0", arg, code)
		}
		msg := stdout.String()
		for _, cmd := range []string{"serve", "migrate", "init", "version", "doctor"} {
			if !strings.Contains(msg, cmd) {
				t.Errorf("help output for %s does not mention %q", arg, cmd)
			}
		}
	}

	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Errorf("run(no args) exit = %d, want 2", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "Usage:") {
		t.Errorf("run(no args) should print usage to stderr: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"frobnicate"}, &stdout, &stderr); code != 2 {
		t.Errorf("run(unknown) exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), `unknown command "frobnicate"`) {
		t.Errorf("run(unknown) stderr = %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"version", "--extra"}, &stdout, &stderr); code != 0 {
		t.Errorf("run(version with extra args) exit = %d, want 0", code)
	}
}
