package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func udsClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

// TestDoctorSocketInspection covers the PR-09 doctor check of the console
// socket: socket mode 0600, socket directory mode 0750, owner = service EUID.
func TestDoctorSocketInspection(t *testing.T) {
	env := newCLIEnv(t)
	if code, _, stderr := env.init(t); code != 0 {
		t.Fatalf("init failed: %d %q", code, stderr)
	}

	// Without a running serve the socket is absent: reported, not an error.
	code, stdout, stderr := runCLI(env.args("doctor")...)
	if code != 0 {
		t.Fatalf("doctor without socket = %d, want 0 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	for _, want := range []string{"ok: data_dir:", "ok: master_key: mode 0600", "ok: database:", "console_socket: not present"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor stdout = %q, want %q", stdout, want)
		}
	}

	// Start serve on the configured socket and check doctor accepts it.
	r := startServe(t, env.args("serve"))
	if code, listening := r.wait(); !listening {
		t.Fatalf("serve exited %d before listening: %s", code, r.stderr.String())
	}
	code, stdout, stderr = runCLI(env.args("doctor")...)
	if code != 0 {
		_, _, _ = r.stop()
		t.Fatalf("doctor with listening socket = %d (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	for _, want := range []string{"ok: console_socket: mode 0600, owner uid", "dir mode 0750"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor stdout = %q, want %q", stdout, want)
		}
	}

	// A socket with the wrong mode is a finding (exit 1).
	if err := os.Chmod(env.socketPath, 0o644); err != nil {
		t.Fatalf("chmod socket: %v", err)
	}
	code, _, stderr = runCLI(env.args("doctor")...)
	if code != 1 || !strings.Contains(stderr, "console_socket") || !strings.Contains(stderr, "0644") || !strings.Contains(stderr, "0600") {
		t.Errorf("doctor with 0644 socket = %d stderr=%q, want exit 1 naming 0644 vs 0600", code, stderr)
	}
	if err := os.Chmod(env.socketPath, 0o600); err != nil {
		t.Fatalf("restore socket mode: %v", err)
	}

	// A socket directory with the wrong mode is a finding too.
	sockDir := filepath.Dir(env.socketPath)
	if err := os.Chmod(sockDir, 0o755); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	code, _, stderr = runCLI(env.args("doctor")...)
	if code != 1 || !strings.Contains(stderr, "0755") || !strings.Contains(stderr, "0750") {
		t.Errorf("doctor with 0755 dir = %d stderr=%q, want exit 1 naming 0755 vs 0750", code, stderr)
	}
	if err := os.Chmod(sockDir, 0o750); err != nil {
		t.Fatalf("restore dir mode: %v", err)
	}

	// Back to healthy, then stop the server gracefully.
	code, _, stderr = runCLI(env.args("doctor")...)
	if code != 0 {
		t.Errorf("doctor after restoring modes = %d stderr=%q, want 0", code, stderr)
	}
	if code, _, stderr := r.stop(); code != 0 {
		t.Errorf("serve stop = %d stderr=%q, want 0", code, stderr)
	}

	// A symlink at the socket path is reported as a symbolic link.
	linkDir := shortTempDir(t)
	victim := filepath.Join(linkDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(linkDir, "console.sock")
	if err := os.Symlink(victim, linkPath); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI("doctor", "--data-dir", env.dataDir, "--master-key-path", env.keyPath, "--socket", linkPath)
	if code != 1 || !strings.Contains(stderr, "symbolic link") {
		t.Errorf("doctor with symlink socket = %d stderr=%q, want exit 1 mentioning symbolic link", code, stderr)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "keep" {
		t.Errorf("doctor followed the symlink: %q %v", data, err)
	}
}

func TestDoctorReportsMissingPrerequisites(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "missing-data")
	keyPath := filepath.Join(t.TempDir(), "missing.key")
	sock := filepath.Join(shortTempDir(t), "console.sock")
	code, _, stderr := runCLI("doctor", "--data-dir", dataDir, "--master-key-path", keyPath, "--socket", sock)
	if code != 1 {
		t.Fatalf("doctor on missing prerequisites = %d, want 1 (stderr=%q)", code, stderr)
	}
	for _, want := range []string{"doctor: data_dir", "doctor: master_key", "doctor: database"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("doctor stderr = %q, want %q", stderr, want)
		}
	}
}

// TestServeWiresConsoleSocketFromConfig proves cmd/suzumemcp serve listens on
// console.socket_path from config, answers a management request over the Unix
// socket through core, and removes the socket on shutdown.
func TestServeWiresConsoleSocketFromConfig(t *testing.T) {
	env := newCLIEnv(t)
	if code, _, stderr := env.init(t); code != 0 {
		t.Fatalf("init failed: %d %q", code, stderr)
	}
	cfgPath := writeTempConfig(t, fmt.Sprintf("[console]\nsocket_path = %q\n", env.socketPath))

	// No --socket flag: the socket path comes from [console] socket_path.
	r := startServe(t, []string{"serve", "--config", cfgPath, "--data-dir", env.dataDir, "--master-key-path", env.keyPath})
	if code, listening := r.wait(); !listening {
		t.Fatalf("serve exited %d before listening: %s", code, r.stderr.String())
	}
	if r.socketPath != env.socketPath {
		t.Errorf("serve socket path = %q, want config value %q", r.socketPath, env.socketPath)
	}
	info, err := os.Lstat(env.socketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Errorf("listening socket = %v, %v; want unix socket mode 0600", info, err)
	}

	client := udsClient(env.socketPath)
	defer client.CloseIdleConnections()

	// GET pending DCR clients reaches core through the socket.
	res, err := client.Get("http://console.sock/v0/oauth/dcr/pending")
	if err != nil {
		_, _, _ = r.stop()
		t.Fatalf("GET pending over console.sock: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		_, _, _ = r.stop()
		t.Errorf("GET pending over console.sock = %d %s, want 200 []", res.StatusCode, body)
	}

	// POST admin recover reaches the same core use case (unknown principal ->
	// 404 CO_RES301 in the shared error shape).
	req, err := http.NewRequest(http.MethodPost, "http://console.sock/v0/admin/recover", strings.NewReader(`{"principal_id":"owner_missing"}`))
	if err != nil {
		_, _, _ = r.stop()
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err = client.Do(req)
	if err != nil {
		_, _, _ = r.stop()
		t.Fatalf("POST admin recover over console.sock: %v", err)
	}
	body, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "CO_RES301") {
		_, _, _ = r.stop()
		t.Errorf("POST admin recover over console.sock = %d %s, want 404 CO_RES301", res.StatusCode, body)
	}

	code, stdout, stderr := r.stop()
	if code != 0 {
		t.Errorf("serve exit after cancel = %d stderr=%q, want 0", code, stderr)
	}
	if !strings.Contains(stdout, "console socket listening: "+env.socketPath) {
		t.Errorf("serve stdout = %q, want console socket listening line", stdout)
	}
	if _, err := os.Lstat(env.socketPath); !os.IsNotExist(err) {
		t.Errorf("socket file left after serve stopped: %v", err)
	}
}
