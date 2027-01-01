package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestCLIValidConfigReachesServePreflight: a valid config goes through config
// validation, migrations, the master key and key verification, then serve
// listens on the console socket (PR-09) until the context is canceled.
func TestCLIValidConfigReachesServePreflight(t *testing.T) {
	// PR-E1: keep the serve tests off the default 127.0.0.1:8080 port.
	t.Setenv("SUZUMEMCP_SERVER_LISTEN", "127.0.0.1:0")
	path := writeTempConfig(t, `
public_url = "https://Example.COM/"
[experimental]
enabled = true
[experimental.features]
foo = true
`)
	dataDir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "master.key")
	sockPath := filepath.Join(shortTempDir(t), "console.sock")

	code, _, stderr := runCLI("init", "--config", path, "--data-dir", dataDir, "--master-key-path", keyPath, "--experimental-enabled")
	if code != 0 {
		t.Fatalf("init exit = %d, stderr=%q", code, stderr)
	}

	r := startServe(t, []string{"serve", "--config", path, "--data-dir", dataDir, "--master-key-path", keyPath, "--socket", sockPath})
	if code, listening := r.wait(); !listening {
		t.Fatalf("serve exited %d before listening: %s", code, r.stderr.String())
	}
	code, stdout, stderr := r.stop()
	if code != 0 {
		t.Fatalf("serve exit = %d after cancel, want 0 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stdout, "serve preflight ok") {
		t.Errorf("serve stdout = %q, want preflight summary", stdout)
	}
	if !strings.Contains(stdout, "console socket listening: "+sockPath) {
		t.Errorf("serve stdout = %q, want console socket listening line", stdout)
	}
	if strings.Contains(stderr, "CO_CFG101") {
		t.Errorf("serve reported a config error for a valid config: %q", stderr)
	}
	if strings.Contains(stdout, "not implemented yet") || strings.Contains(stderr, "not implemented yet") {
		t.Errorf("serve still prints the skeleton message: stdout=%q stderr=%q", stdout, stderr)
	}

	// Flags may also come before the subcommand.
	r = startServe(t, []string{"--config", path, "--data-dir", dataDir, "--master-key-path", keyPath, "--socket", sockPath, "serve"})
	if code, listening := r.wait(); !listening {
		t.Fatalf("--config before serve exited %d before listening: %s", code, r.stderr.String())
	}
	code, stdout, stderr = r.stop()
	if code != 0 || !strings.Contains(stdout, "serve preflight ok") || !strings.Contains(stdout, "console socket listening") {
		t.Errorf("--config before serve: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestCLIInvalidConfigIsCOCFG101AndNeverLeaksValues(t *testing.T) {
	path := writeTempConfig(t, `
[oauth]
dcr_mode = "DUMMYSECRET_CLI"
`)
	code, stdout, stderr := runCLI("serve", "--config", path)
	if code != 1 {
		t.Fatalf("serve exit = %d, want 1 for invalid config", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	for _, want := range []string{"CO_CFG101", "INVALID_CONFIG", "oauth.dcr_mode"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	}
	if strings.Contains(stderr, "DUMMYSECRET_CLI") {
		t.Errorf("stderr leaked the invalid config value: %q", stderr)
	}
}

func TestCLIFlagOverridesConfigFile(t *testing.T) {
	// The file alone is invalid (http is not allowed for public_url)...
	path := writeTempConfig(t, `public_url = "http://insecure.example"`)

	code, _, stderr := runCLI("migrate", "--config", path, "--data-dir", t.TempDir())
	if code != 1 || !strings.Contains(stderr, "CO_CFG101") {
		t.Fatalf("without flag: exit=%d stderr=%q, want CO_CFG101", code, stderr)
	}

	// ...but --public-url (flag, highest precedence) replaces it before validation.
	code, _, stderr = runCLI("migrate", "--config", path, "--data-dir", t.TempDir(), "--public-url", "https://ok.example/")
	if code != 0 {
		t.Errorf("with --public-url: exit=%d stderr=%q, want success", code, stderr)
	}

	// The same works with --public-url=value form.
	code, _, stderr = runCLI("migrate", "--config", path, "--data-dir", t.TempDir(), "--public-url=https://ok.example")
	if code != 0 {
		t.Errorf("with --public-url=value: exit=%d stderr=%q", code, stderr)
	}
}

func TestCLIEnvOverridesConfigFile(t *testing.T) {
	path := writeTempConfig(t, `public_url = "http://insecure.example"`)
	t.Setenv("SUZUMEMCP_PUBLIC_URL", "https://env.example/")

	code, _, stderr := runCLI("migrate", "--config", path, "--data-dir", t.TempDir())
	if code != 0 {
		t.Errorf("env override: exit=%d stderr=%q, want success", code, stderr)
	}

	// Flag still beats env: an invalid flag value fails even though env is valid.
	code, _, stderr = runCLI("migrate", "--config", path, "--data-dir", t.TempDir(), "--public-url", "ftp://flag.example")
	if code != 1 || !strings.Contains(stderr, "CO_CFG101") {
		t.Errorf("flag over env: exit=%d stderr=%q, want CO_CFG101", code, stderr)
	}
}

func TestCLIConfigPathErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-config.toml")
	code, _, stderr := runCLI("serve", "--config", missing)
	if code != 1 {
		t.Fatalf("missing config exit = %d, want 1", code)
	}
	for _, want := range []string{"CO_CFG101", "does not exist"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	}
}

func TestCLIExperimentalFlagAndFlagErrors(t *testing.T) {
	path := writeTempConfig(t, "")

	// Bare --experimental-enabled turns the master switch on and the command
	// proceeds (migrate succeeds on a fresh data dir).
	code, _, stderr := runCLI("migrate", "--config", path, "--data-dir", t.TempDir(), "--experimental-enabled")
	if code != 0 {
		t.Errorf("--experimental-enabled: exit=%d stderr=%q", code, stderr)
	}

	// Invalid boolean value reaches config validation as CO_CFG101.
	code, _, stderr = runCLI("migrate", "--config", path, "--data-dir", t.TempDir(), "--experimental-enabled=maybe")
	if code != 1 || !strings.Contains(stderr, "CO_CFG101") {
		t.Errorf("--experimental-enabled=maybe: exit=%d stderr=%q, want CO_CFG101", code, stderr)
	}
	if strings.Contains(stderr, "maybe") {
		t.Errorf("stderr leaked the invalid flag value: %q", stderr)
	}

	// Unknown flags on a config-loading subcommand are rejected.
	code, _, stderr = runCLI("serve", "--config", path, "--bogus")
	if code != 2 || !strings.Contains(stderr, "unknown flag") {
		t.Errorf("unknown flag: exit=%d stderr=%q", code, stderr)
	}

	// Missing value for --config is a usage error.
	code, _, stderr = runCLI("serve", "--config")
	if code != 2 || !strings.Contains(stderr, "requires a value") {
		t.Errorf("missing --config value: exit=%d stderr=%q", code, stderr)
	}
}

func TestCLIDataDirFlagReachesLoader(t *testing.T) {
	path := writeTempConfig(t, "data_dir = \"relative/bad\"")
	code, _, stderr := runCLI("doctor", "--config", path)
	if code != 1 || !strings.Contains(stderr, "CO_CFG101") {
		t.Errorf("relative data_dir from file: exit=%d stderr=%q, want CO_CFG101", code, stderr)
	}
	code, _, stderr = runCLI("doctor", "--config", path, "--data-dir", "/var/lib/suzume")
	if code != 1 || !strings.Contains(stderr, "doctor: data_dir") || strings.Contains(stderr, "not implemented yet") {
		t.Errorf("--data-dir override: exit=%d stderr=%q, want doctor data_dir finding", code, stderr)
	}
}
