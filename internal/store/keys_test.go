package store

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
)

func noEnvLookup(string) (string, bool) { return "", false }

func newTestKEK(t *testing.T) *svcrypto.KEK {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master.key")
	kek, created, err := svcrypto.LoadOrCreateKEK(svcrypto.KEKOptions{Path: path, LookupEnv: noEnvLookup})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	if !created {
		t.Fatalf("newTestKEK: expected a freshly created KEK")
	}
	t.Cleanup(kek.Zero)
	return kek
}

func flipByte(b []byte, i int) []byte {
	out := append([]byte(nil), b...)
	out[i] ^= 0x01
	return out
}

func TestInitKeysAndSecretsCreatesOnce(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	kek := newTestKEK(t)

	// Before init: nothing exists and verification says not initialized.
	if ok, err := st.HasServerKeyMaterial(ctx); err != nil || ok {
		t.Fatalf("HasServerKeyMaterial before init = %v, %v", ok, err)
	}
	if _, err := st.LoadAndVerifyKeys(ctx, kek); !IsKind(err, KindNotInitialized) {
		t.Fatalf("LoadAndVerifyKeys before init error = %v, want KindNotInitialized", err)
	}
	if _, err := st.LoadAndVerifySecrets(ctx, kek); !IsKind(err, KindNotInitialized) {
		t.Fatalf("LoadAndVerifySecrets before init error = %v, want KindNotInitialized", err)
	}

	now := time.Unix(1700000100, 0)
	res, err := st.InitKeysAndSecrets(ctx, kek, now)
	if err != nil {
		t.Fatalf("InitKeysAndSecrets: %v", err)
	}
	if len(res.Keys) != 3 {
		t.Fatalf("created %d keys, want 3", len(res.Keys))
	}
	wantPurposes := map[string]string{
		svcrypto.PurposeSNPServerEd25519: svcrypto.AlgEd25519,
		svcrypto.PurposeSNPServerP256:    svcrypto.AlgECDSAP256,
		svcrypto.PurposeE2EEP256:         svcrypto.AlgECDSAP256,
	}
	for _, k := range res.Keys {
		if wantPurposes[k.Purpose] != k.Alg {
			t.Errorf("key %s has alg %q, want %q", k.Purpose, k.Alg, wantPurposes[k.Purpose])
		}
		if len(k.KeyID) != len("sha256:")+64 || !strings.HasPrefix(k.KeyID, "sha256:") {
			t.Errorf("key id %q is not sha256:<64 hex>", k.KeyID)
		}
		if got := svcrypto.KeyIDFromSPKI(k.PublicKey); got != k.KeyID {
			t.Errorf("key id %q != sha256(SPKI) %q", k.KeyID, got)
		}
		if len(k.PrivateKeyEnc) <= 12+16 {
			t.Errorf("wrapped private key is too short (%d bytes)", len(k.PrivateKeyEnc))
		}
		if k.KEKVersion != DefaultKEKVersion || k.Status != KeyStatusActive || k.CreatedAt != now.Unix() {
			t.Errorf("key row metadata = %+v", k)
		}
	}
	if len(res.Secrets) != len(svcrypto.ServerSecretNames) {
		t.Fatalf("created %d secrets, want %d", len(res.Secrets), len(svcrypto.ServerSecretNames))
	}

	// Rows persisted: three active server_keys and four server_secrets.
	rows, err := st.ListServerKeys(ctx)
	if err != nil {
		t.Fatalf("ListServerKeys: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("server_keys rows = %d, want 3", len(rows))
	}
	var secretRows int
	if err := st.read.QueryRow(`SELECT COUNT(*) FROM server_secrets`).Scan(&secretRows); err != nil || secretRows != 4 {
		t.Fatalf("server_secrets rows = %d err=%v, want 4", secretRows, err)
	}

	// Decryption + verification succeed and yield usable keys.
	keys, err := st.LoadAndVerifyKeys(ctx, kek)
	if err != nil {
		t.Fatalf("LoadAndVerifyKeys: %v", err)
	}
	if len(keys.SNPServerEd25519.Ed25519) != 64 {
		t.Errorf("ed25519 private key length = %d, want 64", len(keys.SNPServerEd25519.Ed25519))
	}
	if keys.E2EEP256.ECDSA == nil || keys.E2EEP256.ECDSA.Curve != elliptic.P256() {
		t.Errorf("e2ee key is not a P-256 ECDSA key")
	}
	if keys.SNPServerP256.ECDSA == nil || keys.SNPServerP256.ECDSA.Curve != elliptic.P256() {
		t.Errorf("snp_server_p256 key is not a P-256 ECDSA key")
	}
	seenIDs := map[string]bool{}
	for _, k := range keys.All {
		if seenIDs[k.KeyID] {
			t.Errorf("two active server keys share key id %q", k.KeyID)
		}
		seenIDs[k.KeyID] = true
	}
	secrets, err := st.LoadAndVerifySecrets(ctx, kek)
	if err != nil {
		t.Fatalf("LoadAndVerifySecrets: %v", err)
	}
	seen := map[string]bool{}
	for _, name := range svcrypto.ServerSecretNames {
		v, ok := secrets.Values[name]
		if !ok {
			t.Errorf("secret %q missing after init", name)
			continue
		}
		if len(v) != svcrypto.ServerSecretSize {
			t.Errorf("secret %q length = %d, want %d", name, len(v), svcrypto.ServerSecretSize)
		}
		if seen[string(v)] {
			t.Errorf("secret %q duplicates another secret", name)
		}
		seen[string(v)] = true
	}

	// Acceptance 3: a second init fails with a conflict and changes nothing.
	type snapshot struct {
		keys    []KeyRecord
		secrets map[string][]byte
	}
	take := func() snapshot {
		t.Helper()
		k, err := st.ListServerKeys(ctx)
		if err != nil {
			t.Fatalf("ListServerKeys: %v", err)
		}
		srows, err := st.write.QueryContext(ctx, `SELECT name, value_enc FROM server_secrets ORDER BY name`)
		if err != nil {
			t.Fatalf("read secrets: %v", err)
		}
		defer srows.Close()
		sec := map[string][]byte{}
		for srows.Next() {
			var name string
			var enc []byte
			if err := srows.Scan(&name, &enc); err != nil {
				t.Fatalf("scan secret: %v", err)
			}
			sec[name] = append([]byte(nil), enc...)
		}
		return snapshot{keys: k, secrets: sec}
	}
	before := take()
	if _, err := st.InitKeysAndSecrets(ctx, kek, now.Add(time.Hour)); !IsKind(err, KindConflict) {
		t.Fatalf("second InitKeysAndSecrets error = %v, want KindConflict", err)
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
	if len(before.secrets) != len(after.secrets) {
		t.Fatalf("secret row count changed on second init")
	}
	for name, enc := range before.secrets {
		if !bytes.Equal(enc, after.secrets[name]) {
			t.Errorf("server_secrets row %q changed on second init", name)
		}
	}
}

func TestInitKeysAndSecretsRollsBackWithCallerTx(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	kek := newTestKEK(t)
	boom := errors.New("abort")
	err := st.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, err := tx.InitKeysAndSecrets(ctx, kek, time.Unix(1700000200, 0)); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("WithImmediateTx error = %v, want boom", err)
	}
	if ok, err := st.HasServerKeyMaterial(ctx); err != nil || ok {
		t.Fatalf("key material survived rollback: ok=%v err=%v", ok, err)
	}
}

func TestInitKeysAndSecretsRequiresKEK(t *testing.T) {
	st := openMigratedStore(t)
	if _, err := st.InitKeysAndSecrets(context.Background(), nil, time.Unix(1700000200, 0)); !IsKind(err, KindInvalid) {
		t.Errorf("nil KEK error = %v, want KindInvalid", err)
	}
}

// TestLoadAndVerifyKeysDetectsTampering covers acceptance 4 at the store
// level: one tampered byte in private_key_enc (or any other integrity
// violation) stops verification with KindKeyIntegrity; nothing is regenerated
// or repaired.
func TestLoadAndVerifyKeysDetectsTampering(t *testing.T) {
	ctx := context.Background()
	kek := newTestKEK(t)

	setup := func(t *testing.T) *Store {
		t.Helper()
		st := openMigratedStore(t)
		if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000300, 0)); err != nil {
			t.Fatalf("InitKeysAndSecrets: %v", err)
		}
		return st
	}
	getKey := func(t *testing.T, st *Store, purpose string) KeyRecord {
		t.Helper()
		rows, err := st.ListServerKeys(ctx)
		if err != nil {
			t.Fatalf("ListServerKeys: %v", err)
		}
		for _, r := range rows {
			if r.Purpose == purpose {
				return r
			}
		}
		t.Fatalf("no key row for purpose %q", purpose)
		return KeyRecord{}
	}

	t.Run("one byte flipped in private_key_enc", func(t *testing.T) {
		for _, purpose := range []string{svcrypto.PurposeSNPServerEd25519, svcrypto.PurposeSNPServerP256, svcrypto.PurposeE2EEP256} {
			st := setup(t)
			rec := getKey(t, st, purpose)
			tampered := flipByte(rec.PrivateKeyEnc, len(rec.PrivateKeyEnc)/2)
			if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET private_key_enc = ? WHERE purpose = ?`, tampered, purpose); err != nil {
				t.Fatalf("tamper %s: %v", purpose, err)
			}
			_, err := st.LoadAndVerifyKeys(ctx, kek)
			if !IsKind(err, KindKeyIntegrity) {
				t.Fatalf("%s tamper error = %v, want KindKeyIntegrity", purpose, err)
			}
			if !strings.Contains(err.Error(), "cannot be decrypted") {
				t.Errorf("%s tamper error text = %q, want decryption failure", purpose, err.Error())
			}
			// Nothing was regenerated: same three rows, same tampered ciphertext.
			rows, lerr := st.ListServerKeys(ctx)
			if lerr != nil || len(rows) != 3 {
				t.Fatalf("after tamper: rows=%d err=%v", len(rows), lerr)
			}
			for _, r := range rows {
				if r.Purpose == purpose {
					if r.KeyID != rec.KeyID {
						t.Errorf("key id changed after tamper: %q -> %q", rec.KeyID, r.KeyID)
					}
					if !bytes.Equal(r.PrivateKeyEnc, tampered) {
						t.Errorf("tampered ciphertext was replaced by verification")
					}
				}
			}
			// A second verification still fails (no silent repair).
			if _, err := st.LoadAndVerifyKeys(ctx, kek); !IsKind(err, KindKeyIntegrity) {
				t.Errorf("second LoadAndVerifyKeys error = %v, want KindKeyIntegrity", err)
			}
		}
	})

	t.Run("wrong KEK", func(t *testing.T) {
		st := setup(t)
		other := newTestKEK(t)
		if _, err := st.LoadAndVerifyKeys(ctx, other); !IsKind(err, KindKeyIntegrity) {
			t.Fatalf("wrong KEK error = %v, want KindKeyIntegrity", err)
		}
	})

	t.Run("missing wrapped private key", func(t *testing.T) {
		st := setup(t)
		if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET private_key_enc = NULL WHERE purpose = ?`, svcrypto.PurposeSNPServerEd25519); err != nil {
			t.Fatalf("null out ciphertext: %v", err)
		}
		if _, err := st.LoadAndVerifyKeys(ctx, kek); !IsKind(err, KindKeyIntegrity) {
			t.Fatalf("missing ciphertext error = %v, want KindKeyIntegrity", err)
		}
	})

	t.Run("public key tampered", func(t *testing.T) {
		st := setup(t)
		rec := getKey(t, st, svcrypto.PurposeE2EEP256)
		pub := flipByte(rec.PublicKey, len(rec.PublicKey)-1)
		if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET public_key = ? WHERE purpose = ?`, pub, svcrypto.PurposeE2EEP256); err != nil {
			t.Fatalf("tamper public key: %v", err)
		}
		if _, err := st.LoadAndVerifyKeys(ctx, kek); !IsKind(err, KindKeyIntegrity) {
			t.Fatalf("public key tamper error = %v, want KindKeyIntegrity", err)
		}
	})

	t.Run("ciphertext swapped between rows", func(t *testing.T) {
		st := setup(t)
		snp := getKey(t, st, svcrypto.PurposeSNPServerEd25519)
		e2ee := getKey(t, st, svcrypto.PurposeE2EEP256)
		if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET private_key_enc = ? WHERE purpose = ?`, e2ee.PrivateKeyEnc, svcrypto.PurposeSNPServerEd25519); err != nil {
			t.Fatalf("swap ciphertext: %v", err)
		}
		if _, err := st.LoadAndVerifyKeys(ctx, kek); !IsKind(err, KindKeyIntegrity) {
			t.Fatalf("swapped ciphertext error = %v, want KindKeyIntegrity", err)
		}
		_ = snp
	})

	t.Run("required purpose missing", func(t *testing.T) {
		st := setup(t)
		if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET status = 'retired' WHERE purpose = ?`, svcrypto.PurposeE2EEP256); err != nil {
			t.Fatalf("retire key: %v", err)
		}
		_, err := st.LoadAndVerifyKeys(ctx, kek)
		if !IsKind(err, KindKeyIntegrity) || !strings.Contains(err.Error(), "e2ee_p256") {
			t.Fatalf("missing purpose error = %v, want KindKeyIntegrity naming e2ee_p256", err)
		}
	})

	t.Run("pin-only active key is verified by fingerprint", func(t *testing.T) {
		st := setup(t)
		pin, err := svcrypto.GenerateKeyForPurpose(svcrypto.PurposeSNPServerEd25519)
		if err != nil {
			t.Fatalf("generate pin key: %v", err)
		}
		defer pin.Zero()
		if _, err := st.write.ExecContext(ctx,
			`INSERT INTO server_keys (key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at) VALUES (?, ?, ?, ?, NULL, 1, 'active', 1)`,
			pin.KeyID, svcrypto.PurposeSNPPinnedContract, pin.Alg, pin.PublicKey); err != nil {
			t.Fatalf("insert pin key: %v", err)
		}
		keys, err := st.LoadAndVerifyKeys(ctx, kek)
		if err != nil {
			t.Fatalf("LoadAndVerifyKeys with pin key: %v", err)
		}
		if len(keys.All) != 4 {
			t.Errorf("active keys = %d, want 4", len(keys.All))
		}
		// Tamper the pin public key: its fingerprint no longer matches key_id.
		bad := flipByte(pin.PublicKey, 0)
		if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET public_key = ? WHERE key_id = ?`, bad, pin.KeyID); err != nil {
			t.Fatalf("tamper pin key: %v", err)
		}
		if _, err := st.LoadAndVerifyKeys(ctx, kek); !IsKind(err, KindKeyIntegrity) {
			t.Fatalf("tampered pin key error = %v, want KindKeyIntegrity", err)
		}
	})
}

func TestLoadAndVerifySecretsDetectsTampering(t *testing.T) {
	ctx := context.Background()
	kek := newTestKEK(t)
	setup := func(t *testing.T) *Store {
		t.Helper()
		st := openMigratedStore(t)
		if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000400, 0)); err != nil {
			t.Fatalf("InitKeysAndSecrets: %v", err)
		}
		return st
	}

	t.Run("one byte flipped", func(t *testing.T) {
		st := setup(t)
		var enc []byte
		if err := st.write.QueryRowContext(ctx, `SELECT value_enc FROM server_secrets WHERE name = 'ip_hash_salt'`).Scan(&enc); err != nil {
			t.Fatalf("read secret: %v", err)
		}
		if _, err := st.write.ExecContext(ctx, `UPDATE server_secrets SET value_enc = ? WHERE name = 'ip_hash_salt'`, flipByte(enc, len(enc)-1)); err != nil {
			t.Fatalf("tamper secret: %v", err)
		}
		_, err := st.LoadAndVerifySecrets(ctx, kek)
		if !IsKind(err, KindKeyIntegrity) || !strings.Contains(err.Error(), "ip_hash_salt") {
			t.Fatalf("tampered secret error = %v, want KindKeyIntegrity naming ip_hash_salt", err)
		}
	})

	t.Run("secret renamed (AAD mismatch)", func(t *testing.T) {
		st := setup(t)
		if _, err := st.write.ExecContext(ctx, `UPDATE server_secrets SET name = 'dpop_nonce_hmac' WHERE name = 'oauth_code_hmac'`); err == nil {
			t.Fatalf("renaming onto an existing secret should violate the primary key")
		}
		// Move oauth_code_hmac's ciphertext into ip_hash_salt's row: AAD mismatch.
		var codeEnc []byte
		if err := st.write.QueryRowContext(ctx, `SELECT value_enc FROM server_secrets WHERE name = 'oauth_code_hmac'`).Scan(&codeEnc); err != nil {
			t.Fatalf("read secret: %v", err)
		}
		if _, err := st.write.ExecContext(ctx, `UPDATE server_secrets SET value_enc = ? WHERE name = 'ip_hash_salt'`, codeEnc); err != nil {
			t.Fatalf("swap secret ciphertext: %v", err)
		}
		if _, err := st.LoadAndVerifySecrets(ctx, kek); !IsKind(err, KindKeyIntegrity) {
			t.Fatalf("swapped secret error = %v, want KindKeyIntegrity", err)
		}
	})

	t.Run("required secret missing", func(t *testing.T) {
		st := setup(t)
		if _, err := st.write.ExecContext(ctx, `DELETE FROM server_secrets WHERE name = 'oauth_wait_hmac'`); err != nil {
			t.Fatalf("delete secret: %v", err)
		}
		_, err := st.LoadAndVerifySecrets(ctx, kek)
		if !IsKind(err, KindKeyIntegrity) || !strings.Contains(err.Error(), "oauth_wait_hmac") {
			t.Fatalf("missing secret error = %v, want KindKeyIntegrity naming oauth_wait_hmac", err)
		}
	})

	t.Run("no secrets at all", func(t *testing.T) {
		st := setup(t)
		if _, err := st.write.ExecContext(ctx, `DELETE FROM server_secrets`); err != nil {
			t.Fatalf("delete secrets: %v", err)
		}
		if _, err := st.LoadAndVerifySecrets(ctx, kek); !IsKind(err, KindNotInitialized) {
			t.Fatalf("empty secret table error = %v, want KindNotInitialized", err)
		}
	})
}

// TestKeyIDsStableAcrossRestarts covers acceptance 5: closing and reopening
// the store three times yields the same key ids (and no new key rows).
func TestKeyIDsStableAcrossRestarts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "master.key")
	kek, _, err := svcrypto.LoadOrCreateKEK(svcrypto.KEKOptions{Path: keyPath, LookupEnv: noEnvLookup})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	defer kek.Zero()

	// First start: migrate + init.
	st, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000500, 0)); err != nil {
		t.Fatalf("InitKeysAndSecrets: %v", err)
	}
	initial, err := st.ListServerKeys(ctx)
	if err != nil {
		t.Fatalf("ListServerKeys: %v", err)
	}
	if len(initial) != 3 {
		t.Fatalf("initial key rows = %d, want 3", len(initial))
	}
	wantIDs := map[string]string{}
	for _, r := range initial {
		wantIDs[r.Purpose] = r.KeyID
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Three restarts: Open -> Migrate -> LoadAndVerifyKeys -> Close.
	for i := 1; i <= 3; i++ {
		st, err := Open(dir, Options{})
		if err != nil {
			t.Fatalf("restart %d Open: %v", i, err)
		}
		if _, err := st.Migrate(ctx); err != nil {
			t.Fatalf("restart %d Migrate: %v", i, err)
		}
		loadedKek, err := svcrypto.LoadKEK(svcrypto.KEKOptions{Path: keyPath, LookupEnv: noEnvLookup})
		if err != nil {
			t.Fatalf("restart %d LoadKEK: %v", i, err)
		}
		keys, err := st.LoadAndVerifyKeys(ctx, loadedKek)
		if err != nil {
			t.Fatalf("restart %d LoadAndVerifyKeys: %v", i, err)
		}
		loadedKek.Zero()
		got := map[string]string{
			svcrypto.PurposeSNPServerEd25519: keys.SNPServerEd25519.KeyID,
			svcrypto.PurposeSNPServerP256:    keys.SNPServerP256.KeyID,
			svcrypto.PurposeE2EEP256:         keys.E2EEP256.KeyID,
		}
		for purpose, want := range wantIDs {
			if got[purpose] != want {
				t.Errorf("restart %d: key id for %s = %q, want %q", i, purpose, got[purpose], want)
			}
		}
		all, err := st.ListServerKeys(ctx)
		if err != nil {
			t.Fatalf("restart %d ListServerKeys: %v", i, err)
		}
		if len(all) != len(initial) {
			t.Errorf("restart %d: key rows = %d, want %d", i, len(all), len(initial))
		}
		for j := range all {
			if all[j].KeyID != initial[j].KeyID || !bytes.Equal(all[j].PrivateKeyEnc, initial[j].PrivateKeyEnc) || all[j].CreatedAt != initial[j].CreatedAt {
				t.Errorf("restart %d: key row %d changed", i, j)
			}
		}
		if err := st.Close(); err != nil {
			t.Fatalf("restart %d Close: %v", i, err)
		}
	}
}
