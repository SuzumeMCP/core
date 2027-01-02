package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/store"
)

// shortTempDir returns a temporary directory with a short path so a Unix socket
// path under it stays within the 107 byte sockaddr_un limit (t.TempDir embeds
// the test name, which makes the path too long).
func shortTempDir(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat("/tmp"); err == nil {
		if dir, err := os.MkdirTemp("/tmp", "smcpcli-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return dir
		}
	}
	return t.TempDir()
}

// cliEnv is a fresh, isolated data directory plus master key path.
type cliEnv struct {
	dataDir    string
	keyPath    string
	socketPath string
}

func newCLIEnv(t *testing.T) *cliEnv {
	t.Helper()
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	// PR-E1: serve binds the TCP HTTP listener as well as the console socket.
	// Every test run takes the ephemeral port so concurrent or back-to-back
	// serve tests never fight over the default 127.0.0.1:8080.
	t.Setenv("SUZUMEMCP_SERVER_LISTEN", "127.0.0.1:0")
	sockDir := shortTempDir(t)
	// A created socket directory is 0750 like /run/suzumemcp (MkdirTemp uses 0700).
	if err := os.Chmod(sockDir, 0o750); err != nil {
		t.Fatalf("chmod socket dir: %v", err)
	}
	return &cliEnv{
		dataDir:    filepath.Join(t.TempDir(), "data"),
		keyPath:    filepath.Join(t.TempDir(), "etc", "master.key"),
		socketPath: filepath.Join(sockDir, "console.sock"),
	}
}

func (e *cliEnv) args(cmd string, extra ...string) []string {
	args := []string{cmd, "--data-dir", e.dataDir, "--master-key-path", e.keyPath, "--socket", e.socketPath}
	return append(args, extra...)
}

func (e *cliEnv) init(t *testing.T) (int, string, string) {
	t.Helper()
	return runCLI(e.args("init")...)
}

// serveRun is one serve command running (or finished) with a cancellable context.
type serveRun struct {
	t          *testing.T
	cancel     context.CancelFunc
	done       chan int
	readyCh    chan string
	stdout     bytes.Buffer
	stderr     bytes.Buffer
	socketPath string
	listening  bool
	finished   bool
	code       int
}

func startServe(t *testing.T, args []string) *serveRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &serveRun{t: t, cancel: cancel, done: make(chan int, 1), readyCh: make(chan string, 1)}
	go func() {
		r.done <- runCommand(ctx, args, &r.stdout, &r.stderr, func(ready serveReady) { r.readyCh <- ready.ConsoleSocket })
	}()
	t.Cleanup(func() {
		if r.finished {
			return
		}
		cancel()
		select {
		case r.code = <-r.done:
			r.finished = true
		case <-time.After(15 * time.Second):
		}
	})
	return r
}

// wait blocks until serve is listening (listening=true) or exited (code set).
func (r *serveRun) wait() (int, bool) {
	r.t.Helper()
	select {
	case p := <-r.readyCh:
		r.socketPath = p
		r.listening = true
		return 0, true
	case code := <-r.done:
		r.finished = true
		r.code = code
		return code, false
	case <-time.After(15 * time.Second):
		r.t.Fatal("serve neither became ready nor exited")
		return 0, false
	}
}

// stop cancels serve and returns its exit code and buffered output.
func (r *serveRun) stop() (int, string, string) {
	r.t.Helper()
	if !r.finished {
		r.cancel()
		select {
		case r.code = <-r.done:
			r.finished = true
		case <-time.After(15 * time.Second):
			r.t.Fatal("serve did not stop after cancel")
		}
	}
	return r.code, r.stdout.String(), r.stderr.String()
}

// serve runs serve, cancels it once it is listening, and returns the exit code
// and output. A preflight failure returns before listening.
func (e *cliEnv) serve(t *testing.T, extra ...string) (int, string, string) {
	t.Helper()
	r := startServe(t, e.args("serve", extra...))
	if code, listening := r.wait(); !listening {
		return code, r.stdout.String(), r.stderr.String()
	}
	return r.stop()
}

func openStoreForTest(t *testing.T, dataDir string) *store.Store {
	t.Helper()
	st, err := store.Open(dataDir, store.Options{})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func loadKEKForTest(t *testing.T, keyPath string) *crypto.KEK {
	t.Helper()
	kek, err := crypto.LoadKEK(crypto.KEKOptions{Path: keyPath, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	return kek
}

func TestCLIMigrateFreshAndUpToDate(t *testing.T) {
	env := newCLIEnv(t)
	code, stdout, stderr := runCLI(env.args("migrate")...)
	if code != 0 {
		t.Fatalf("migrate exit = %d, stderr=%q", code, stderr)
	}
	for _, want := range []string{"applied 0001_init", "applied 0002_oauth", "applied 0003_console_auth", "applied 0004_console_oauth_admin", "applied 0005_snp_nodes", "applied 0006_authz_manifest", "applied 0007_jobs", "applied 0008_files", "applied 0009_board_events", "applied 0010_dav_app_passwords", "applied 0011_mcp_idempotency", "applied 0012_snp_server_p256_key", "applied 0013_e0_spec_align", "applied 0014_reauth_key_binding", "applied 0015_node_keys_jkt", "migrated: version 0 -> 15 (15 applied)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("migrate stdout = %q, want %q", stdout, want)
		}
	}
	if strings.Contains(stdout, "backup:") {
		t.Errorf("fresh migrate should not write a backup: %q", stdout)
	}
	if _, err := os.Stat(filepath.Join(env.dataDir, store.DBFileName)); err != nil {
		t.Errorf("database file missing: %v", err)
	}
	// migrate never creates the master key.
	if _, err := os.Stat(env.keyPath); !os.IsNotExist(err) {
		t.Errorf("migrate must not create the master key file (stat err=%v)", err)
	}

	code, stdout, stderr = runCLI(env.args("migrate")...)
	if code != 0 {
		t.Fatalf("second migrate exit = %d, stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "schema up to date (version 15)") {
		t.Errorf("second migrate stdout = %q, want up-to-date message", stdout)
	}
}

// TestCLIInitCreatesKeysOnceAndRerunRefuses covers acceptance 3: one init
// creates snp_server_ed25519, snp_server_p256, e2ee_p256 and the four
// server_secrets exactly once; a second init exits non-zero and leaves every
// existing row unchanged.
func TestCLIInitCreatesKeysOnceAndRerunRefuses(t *testing.T) {
	env := newCLIEnv(t)
	code, stdout, stderr := env.init(t)
	if code != 0 {
		t.Fatalf("init exit = %d, stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"master key created",
		"created server key: snp_server_ed25519 Ed25519 sha256:",
		"created server key: snp_server_p256 ECDSA_P256 sha256:",
		"created server key: e2ee_p256 ECDSA_P256 sha256:",
		"created server secrets: oauth_code_hmac, oauth_wait_hmac, ip_hash_salt, dpop_nonce_hmac",
		"audit: recorded 3 server.key.created event(s)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("init stdout = %q, want %q", stdout, want)
		}
	}
	if strings.Contains(stdout, "PRIVATE KEY") {
		t.Errorf("init stdout contains secret material: %q", stdout)
	}

	// Master key file: exactly 32 bytes, mode 0600 on Unix.
	keyBytes, err := os.ReadFile(env.keyPath)
	if err != nil {
		t.Fatalf("read master key: %v", err)
	}
	if len(keyBytes) != crypto.KEKSize {
		t.Errorf("master key length = %d, want %d", len(keyBytes), crypto.KEKSize)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(env.keyPath)
		if err != nil {
			t.Fatalf("stat master key: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("master key mode = %o, want 0600", perm)
		}
	}

	// Inspect the database through the store API.
	ctx := context.Background()
	st := openStoreForTest(t, env.dataDir)
	rows, err := st.ListServerKeys(ctx)
	if err != nil {
		t.Fatalf("ListServerKeys: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("server_keys rows = %d, want 3", len(rows))
	}
	keyIDs := map[string]string{}
	for _, r := range rows {
		keyIDs[r.Purpose] = r.KeyID
		if r.Status != store.KeyStatusActive {
			t.Errorf("key %s status = %q, want active", r.Purpose, r.Status)
		}
		if !strings.HasPrefix(r.KeyID, "sha256:") || len(r.KeyID) != len("sha256:")+64 {
			t.Errorf("key id %q is not sha256:<64 hex>", r.KeyID)
		}
		if len(r.PrivateKeyEnc) == 0 {
			t.Errorf("key %s has no wrapped private key", r.Purpose)
		}
	}
	if keyIDs[crypto.PurposeSNPServerEd25519] == "" || keyIDs[crypto.PurposeSNPServerP256] == "" || keyIDs[crypto.PurposeE2EEP256] == "" {
		t.Fatalf("missing key purposes: %v", keyIDs)
	}

	kek := loadKEKForTest(t, env.keyPath)
	keys, err := st.LoadAndVerifyKeys(ctx, kek)
	if err != nil {
		t.Fatalf("LoadAndVerifyKeys: %v", err)
	}
	if keys.SNPServerEd25519.KeyID != keyIDs[crypto.PurposeSNPServerEd25519] || keys.SNPServerP256.KeyID != keyIDs[crypto.PurposeSNPServerP256] || keys.E2EEP256.KeyID != keyIDs[crypto.PurposeE2EEP256] {
		t.Errorf("verified key ids differ from rows")
	}
	secrets, err := st.LoadAndVerifySecrets(ctx, kek)
	if err != nil {
		t.Fatalf("LoadAndVerifySecrets: %v", err)
	}
	if len(secrets.Values) != 4 {
		t.Errorf("verified %d secrets, want 4", len(secrets.Values))
	}
	for _, v := range secrets.Values {
		if len(v) != crypto.ServerSecretSize {
			t.Errorf("secret length = %d, want %d", len(v), crypto.ServerSecretSize)
		}
	}

	auditRows, err := st.ListAuditLogs(ctx, 10)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(auditRows) != 3 {
		t.Fatalf("audit rows = %d, want 3 server.key.created events", len(auditRows))
	}
	auditedPurposes := map[string]bool{}
	for _, a := range auditRows {
		for _, purpose := range []string{crypto.PurposeSNPServerEd25519, crypto.PurposeSNPServerP256, crypto.PurposeE2EEP256} {
			if strings.Contains(a.DetailJSON, `"purpose":"`+purpose+`"`) {
				auditedPurposes[purpose] = true
			}
		}
	}
	for _, purpose := range []string{crypto.PurposeSNPServerEd25519, crypto.PurposeSNPServerP256, crypto.PurposeE2EEP256} {
		if !auditedPurposes[purpose] {
			t.Errorf("no server.key.created audit event for purpose %s", purpose)
		}
	}
	for _, a := range auditRows {
		if a.Action != "server.key.created" || a.ActorType != "cli" || a.TargetType != "server_key" || a.Outcome != "success" {
			t.Errorf("audit row = %+v", a)
		}
		if _, ok := keyIDsByID(keyIDs)[a.TargetID]; !ok {
			t.Errorf("audit target %q is not a created key id", a.TargetID)
		}
		if strings.Contains(a.DetailJSON, "private") || strings.Contains(a.DetailJSON, "secret") {
			t.Errorf("audit detail_json mentions secret material: %q", a.DetailJSON)
		}
		if !strings.Contains(a.DetailJSON, "purpose") {
			t.Errorf("audit detail_json missing purpose: %q", a.DetailJSON)
		}
	}

	// Snapshot everything, then run init again: it must fail and change nothing.
	type snap struct {
		keys     []store.KeyRecord
		auditLen int
		keyBytes []byte
	}
	take := func() snap {
		t.Helper()
		r, err := st.ListServerKeys(ctx)
		if err != nil {
			t.Fatalf("ListServerKeys: %v", err)
		}
		ar, err := st.ListAuditLogs(ctx, 100)
		if err != nil {
			t.Fatalf("ListAuditLogs: %v", err)
		}
		kb, err := os.ReadFile(env.keyPath)
		if err != nil {
			t.Fatalf("read master key: %v", err)
		}
		return snap{keys: r, auditLen: len(ar), keyBytes: kb}
	}
	before := take()
	code, stdout, stderr = env.init(t)
	if code == 0 {
		t.Fatalf("second init exit = 0, want non-zero")
	}
	if !strings.Contains(stderr, "init") || !strings.Contains(stderr, "already exist") {
		t.Errorf("second init stderr = %q, want already-exists message", stderr)
	}
	if stdout != "" {
		t.Errorf("second init stdout = %q, want empty", stdout)
	}
	after := take()
	if len(before.keys) != len(after.keys) {
		t.Fatalf("key row count changed on second init: %d -> %d", len(before.keys), len(after.keys))
	}
	for i := range before.keys {
		a, b := before.keys[i], after.keys[i]
		if a.KeyID != b.KeyID || a.Purpose != b.Purpose || a.CreatedAt != b.CreatedAt ||
			!bytes.Equal(a.PublicKey, b.PublicKey) || !bytes.Equal(a.PrivateKeyEnc, b.PrivateKeyEnc) {
			t.Errorf("server_keys row %d changed on second init", i)
		}
	}
	if before.auditLen != after.auditLen {
		t.Errorf("audit rows grew on second init: %d -> %d", before.auditLen, after.auditLen)
	}
	if !bytes.Equal(before.keyBytes, after.keyBytes) {
		t.Errorf("master key file changed on second init")
	}
}

func keyIDsByID(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for purpose, id := range m {
		out[id] = purpose
	}
	return out
}

// TestCLIServeTamperedPrivateKeyExitsNonZero covers acceptance 4: flipping one
// byte in private_key_enc makes serve exit non-zero without regenerating or
// repairing the key.
func TestCLIServeTamperedPrivateKeyExitsNonZero(t *testing.T) {
	for _, purpose := range []string{crypto.PurposeSNPServerEd25519, crypto.PurposeSNPServerP256, crypto.PurposeE2EEP256} {
		t.Run(purpose, func(t *testing.T) {
			env := newCLIEnv(t)
			if code, _, stderr := env.init(t); code != 0 {
				t.Fatalf("init failed: %d %q", code, stderr)
			}
			ctx := context.Background()
			st := openStoreForTest(t, env.dataDir)
			rows, err := st.ListServerKeys(ctx)
			if err != nil {
				t.Fatalf("ListServerKeys: %v", err)
			}
			var target store.KeyRecord
			for _, r := range rows {
				if r.Purpose == purpose {
					target = r
				}
			}
			if target.KeyID == "" {
				t.Fatalf("no key row for purpose %s", purpose)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("close store: %v", err)
			}

			// Flip one byte of the stored ciphertext directly in the database file.
			dbPath := filepath.Join(env.dataDir, store.DBFileName)
			dbBytes, err := os.ReadFile(dbPath)
			if err != nil {
				t.Fatalf("read db file: %v", err)
			}
			idx := bytes.Index(dbBytes, target.PrivateKeyEnc)
			if idx < 0 {
				t.Fatalf("wrapped private key not found in the database file")
			}
			flipAt := idx + len(target.PrivateKeyEnc)/2
			dbBytes[flipAt] ^= 0x01
			if err := os.WriteFile(dbPath, dbBytes, 0o600); err != nil {
				t.Fatalf("write tampered db: %v", err)
			}

			code, stdout, stderr := env.serve(t)
			if code == 0 {
				t.Fatalf("serve exit = 0 on a tampered private_key_enc")
			}
			if !strings.Contains(stderr, "serve") || !strings.Contains(stderr, "cannot be decrypted") {
				t.Errorf("serve stderr = %q, want decryption failure", stderr)
			}
			if !strings.Contains(stderr, "key_integrity") {
				t.Errorf("serve stderr = %q, want typed key_integrity error", stderr)
			}
			if strings.Contains(stderr, "not implemented yet") {
				t.Errorf("serve reached the skeleton message despite tampering: %q", stderr)
			}
			if strings.Contains(stdout, "serve preflight ok") {
				t.Errorf("serve printed a successful preflight: %q", stdout)
			}

			// Nothing was regenerated: same rows, same (tampered) ciphertext,
			// same key ids, no new audit rows.
			st2 := openStoreForTest(t, env.dataDir)
			rowsAfter, err := st2.ListServerKeys(ctx)
			if err != nil {
				t.Fatalf("ListServerKeys after tamper: %v", err)
			}
			if len(rowsAfter) != len(rows) {
				t.Fatalf("key rows changed after tampered serve: %d -> %d", len(rows), len(rowsAfter))
			}
			for _, r := range rowsAfter {
				if r.Purpose == purpose {
					if r.KeyID != target.KeyID {
						t.Errorf("key id changed after tampered serve: %q -> %q", target.KeyID, r.KeyID)
					}
					if bytes.Equal(r.PrivateKeyEnc, target.PrivateKeyEnc) {
						t.Errorf("tampered ciphertext was overwritten by serve")
					}
				}
			}
			kek := loadKEKForTest(t, env.keyPath)
			if _, err := st2.LoadAndVerifyKeys(ctx, kek); !store.IsKind(err, store.KindKeyIntegrity) {
				t.Errorf("LoadAndVerifyKeys after tampered serve = %v, want KindKeyIntegrity", err)
			}
			auditRows, err := st2.ListAuditLogs(ctx, 100)
			if err != nil {
				t.Fatalf("ListAuditLogs: %v", err)
			}
			if len(auditRows) != 3 {
				t.Errorf("audit rows = %d after tampered serve, want 3 (no regeneration)", len(auditRows))
			}

			// Serve fails the same way again (never silently repairs).
			code, _, stderr = env.serve(t)
			if code == 0 || !strings.Contains(stderr, "cannot be decrypted") {
				t.Errorf("second tampered serve: exit=%d stderr=%q", code, stderr)
			}
		})
	}
}

// TestCLIServeRequiresInitAndValidMasterKey: serve never generates a master
// key or server keys; every missing/broken prerequisite exits non-zero.
func TestCLIServeRequiresInitAndValidMasterKey(t *testing.T) {
	t.Run("no master key and no init", func(t *testing.T) {
		env := newCLIEnv(t)
		code, stdout, stderr := env.serve(t)
		if code == 0 {
			t.Fatalf("serve exit 0 without master key")
		}
		if !strings.Contains(stderr, "master key") || !strings.Contains(stderr, "not found") {
			t.Errorf("serve stderr = %q, want master key not found", stderr)
		}
		if strings.Contains(stdout, "serve preflight ok") {
			t.Errorf("serve preflight unexpectedly succeeded")
		}
		if _, err := os.Stat(env.keyPath); !os.IsNotExist(err) {
			t.Errorf("serve created the master key file (stat err=%v)", err)
		}
		st := openStoreForTest(t, env.dataDir)
		rows, err := st.ListServerKeys(context.Background())
		if err != nil || len(rows) != 0 {
			t.Errorf("serve created server keys: rows=%d err=%v", len(rows), err)
		}
	})

	t.Run("master key present but init never ran", func(t *testing.T) {
		env := newCLIEnv(t)
		// Create a valid master key file without running init.
		if _, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: env.keyPath, LookupEnv: func(string) (string, bool) { return "", false }}); err != nil {
			t.Fatalf("create KEK: %v", err)
		}
		code, _, stderr := env.serve(t)
		if code == 0 {
			t.Fatalf("serve exit 0 without init")
		}
		if !strings.Contains(stderr, "no active server keys found") || !strings.Contains(stderr, "not_initialized") {
			t.Errorf("serve stderr = %q, want not-initialized error", stderr)
		}
		st := openStoreForTest(t, env.dataDir)
		rows, err := st.ListServerKeys(context.Background())
		if err != nil || len(rows) != 0 {
			t.Errorf("serve regenerated keys on uninitialized db: rows=%d err=%v", len(rows), err)
		}
	})

	t.Run("master key file deleted after init", func(t *testing.T) {
		env := newCLIEnv(t)
		if code, _, stderr := env.init(t); code != 0 {
			t.Fatalf("init failed: %d %q", code, stderr)
		}
		if err := os.Remove(env.keyPath); err != nil {
			t.Fatalf("remove master key: %v", err)
		}
		code, _, stderr := env.serve(t)
		if code == 0 || !strings.Contains(stderr, "master key") {
			t.Errorf("serve without master key: exit=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(env.keyPath); !os.IsNotExist(err) {
			t.Errorf("serve recreated the deleted master key file")
		}
	})

	t.Run("wrong master key", func(t *testing.T) {
		env := newCLIEnv(t)
		if code, _, stderr := env.init(t); code != 0 {
			t.Fatalf("init failed: %d %q", code, stderr)
		}
		// Replace the master key with a different valid 32-byte key.
		if err := os.Remove(env.keyPath); err != nil {
			t.Fatalf("remove master key: %v", err)
		}
		if _, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: env.keyPath, LookupEnv: func(string) (string, bool) { return "", false }}); err != nil {
			t.Fatalf("create different KEK: %v", err)
		}
		code, _, stderr := env.serve(t)
		if code == 0 {
			t.Fatalf("serve exit 0 with the wrong master key")
		}
		if !strings.Contains(stderr, "cannot be decrypted") || !strings.Contains(stderr, "key_integrity") {
			t.Errorf("serve stderr = %q, want decryption failure", stderr)
		}
	})

	t.Run("master key permissions too broad", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix permission bits are not enforced on Windows")
		}
		env := newCLIEnv(t)
		if code, _, stderr := env.init(t); code != 0 {
			t.Fatalf("init failed: %d %q", code, stderr)
		}
		if err := os.Chmod(env.keyPath, 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		code, _, stderr := env.serve(t)
		if code == 0 || !strings.Contains(stderr, "permissions") {
			t.Errorf("serve with 0644 master key: exit=%d stderr=%q", code, stderr)
		}
		if err := os.Chmod(env.keyPath, 0o600); err != nil {
			t.Fatalf("chmod back: %v", err)
		}
	})

	t.Run("init refuses existing master key with broad permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix permission bits are not enforced on Windows")
		}
		env := newCLIEnv(t)
		if err := os.MkdirAll(filepath.Dir(env.keyPath), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(env.keyPath, bytes.Repeat([]byte{0x42}, crypto.KEKSize), 0o644); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		code, _, stderr := env.init(t)
		if code == 0 || !strings.Contains(stderr, "permissions") {
			t.Errorf("init with 0644 existing key: exit=%d stderr=%q", code, stderr)
		}
		// The existing file was not replaced or chmod-ed.
		data, _ := os.ReadFile(env.keyPath)
		if !bytes.Equal(data, bytes.Repeat([]byte{0x42}, crypto.KEKSize)) {
			t.Errorf("init modified the existing master key file")
		}
		st := openStoreForTest(t, env.dataDir)
		rows, err := st.ListServerKeys(context.Background())
		if err != nil || len(rows) != 0 {
			t.Errorf("init created keys despite master key error: rows=%d err=%v", len(rows), err)
		}
	})
}

// TestCLIServeRestartKeepsKeyIDs covers acceptance 5 at the CLI level: three
// restarts (serve preflight -> exit -> serve again) keep the key ids stable.
func TestCLIServeRestartKeepsKeyIDs(t *testing.T) {
	env := newCLIEnv(t)
	code, stdout, stderr := env.init(t)
	if code != 0 {
		t.Fatalf("init failed: %d %q", code, stderr)
	}
	ctx := context.Background()
	st := openStoreForTest(t, env.dataDir)
	rows, err := st.ListServerKeys(ctx)
	if err != nil || len(rows) != 3 {
		t.Fatalf("initial key rows: %d, %v", len(rows), err)
	}
	want := map[string]string{}
	for _, r := range rows {
		want[r.Purpose] = r.KeyID
	}

	for i := 1; i <= 3; i++ {
		code, stdout, stderr = env.serve(t)
		if code != 0 {
			t.Fatalf("restart %d serve exit = %d, stderr=%q", i, code, stderr)
		}
		if strings.Contains(stderr, "not implemented yet") {
			t.Errorf("restart %d serve stderr = %q, still the skeleton message", i, stderr)
		}
		if !strings.Contains(stdout, "serve preflight ok") {
			t.Fatalf("restart %d serve stdout = %q, want preflight summary", i, stdout)
		}
		if !strings.Contains(stdout, "console socket listening") {
			t.Errorf("restart %d serve stdout = %q, want console socket line", i, stdout)
		}
		if _, err := os.Lstat(env.socketPath); !os.IsNotExist(err) {
			t.Errorf("restart %d socket file left behind: %v", i, err)
		}
		for purpose, id := range want {
			if !strings.Contains(stdout, id) {
				t.Errorf("restart %d preflight summary lacks key id %s for %s: %q", i, id, purpose, stdout)
			}
		}
		after, err := st.ListServerKeys(ctx)
		if err != nil {
			t.Fatalf("restart %d ListServerKeys: %v", i, err)
		}
		if len(after) != 3 {
			t.Fatalf("restart %d key rows = %d, want 3", i, len(after))
		}
		for _, r := range after {
			if r.KeyID != want[r.Purpose] {
				t.Errorf("restart %d key id for %s = %q, want %q", i, r.Purpose, r.KeyID, want[r.Purpose])
			}
			if r.Purpose == crypto.PurposeSNPServerEd25519 || r.Purpose == crypto.PurposeSNPServerP256 || r.Purpose == crypto.PurposeE2EEP256 {
				continue
			}
			t.Errorf("restart %d created unexpected key purpose %q", i, r.Purpose)
		}
	}
	auditRows, err := st.ListAuditLogs(ctx, 100)
	if err != nil || len(auditRows) != 3 {
		t.Errorf("restarts wrote audit rows: count=%d err=%v, want 3", len(auditRows), err)
	}
}

func TestCLIServePreflightSummary(t *testing.T) {
	env := newCLIEnv(t)
	if code, _, stderr := env.init(t); code != 0 {
		t.Fatalf("init failed: %d %q", code, stderr)
	}
	code, stdout, stderr := env.serve(t)
	if code != 0 {
		t.Fatalf("serve exit = %d, want 0 after graceful shutdown, stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "serve preflight ok:") || !strings.Contains(stdout, "server_secrets=4") {
		t.Errorf("serve stdout = %q", stdout)
	}
	if !strings.Contains(stdout, "console socket listening: "+env.socketPath) {
		t.Errorf("serve stdout = %q, want console socket listening line with %s", stdout, env.socketPath)
	}
	if strings.Contains(stdout, "not implemented yet") || strings.Contains(stderr, "not implemented yet") {
		t.Errorf("serve still prints the skeleton message: stdout=%q stderr=%q", stdout, stderr)
	}
	if strings.Contains(stdout, "PRIVATE KEY") || len(stderr) > 500 {
		t.Errorf("serve output looks wrong: stdout=%q stderr=%q", stdout, stderr)
	}
	if _, err := os.Lstat(env.socketPath); !os.IsNotExist(err) {
		t.Errorf("socket file left after serve stopped: %v", err)
	}
}
