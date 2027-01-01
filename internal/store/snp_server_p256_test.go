package store

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"strings"
	"testing"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/platform"
)

// TestActiveServerKeyReadOnly covers the store primitive serve uses to load
// the SNP v0.2.0 signing key (H-01): ActiveServerKey decrypts and verifies the
// active snp_server_p256 row and is strictly read-only. A missing or corrupted
// row fails closed and is never regenerated or repaired.
func TestActiveServerKeyReadOnly(t *testing.T) {
	ctx := context.Background()
	kek := newTestKEK(t)

	t.Run("not initialized", func(t *testing.T) {
		st := openMigratedStore(t)
		if _, err := st.ActiveServerKey(ctx, kek, svcrypto.PurposeSNPServerP256); !IsKind(err, KindNotInitialized) {
			t.Fatalf("ActiveServerKey before init = %v, want KindNotInitialized", err)
		}
	})

	t.Run("loads the active snp_server_p256 key", func(t *testing.T) {
		st := openMigratedStore(t)
		if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000600, 0)); err != nil {
			t.Fatalf("InitKeysAndSecrets: %v", err)
		}
		key, err := st.ActiveServerKey(ctx, kek, svcrypto.PurposeSNPServerP256)
		if err != nil {
			t.Fatalf("ActiveServerKey: %v", err)
		}
		if key.Purpose != svcrypto.PurposeSNPServerP256 || key.Alg != svcrypto.AlgECDSAP256 ||
			key.ECDSA == nil || key.ECDSA.Curve != elliptic.P256() {
			t.Fatalf("ActiveServerKey = %+v", key)
		}
		if !strings.HasPrefix(key.KeyID, svcrypto.KeyIDPrefix) || svcrypto.KeyIDFromSPKI(key.PublicKey) != key.KeyID {
			t.Errorf("key id %q is not sha256(SPKI)", key.KeyID)
		}
		all, err := st.LoadAndVerifyKeys(ctx, kek)
		if err != nil {
			t.Fatalf("LoadAndVerifyKeys: %v", err)
		}
		if all.SNPServerP256.KeyID != key.KeyID {
			t.Errorf("ActiveServerKey key id %q != LoadAndVerifyKeys %q", key.KeyID, all.SNPServerP256.KeyID)
		}
	})

	t.Run("missing row is refused and never regenerated", func(t *testing.T) {
		st := openMigratedStore(t)
		if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000600, 0)); err != nil {
			t.Fatalf("InitKeysAndSecrets: %v", err)
		}
		if _, err := st.write.ExecContext(ctx, `DELETE FROM server_keys WHERE purpose = ?`, svcrypto.PurposeSNPServerP256); err != nil {
			t.Fatalf("delete snp_server_p256: %v", err)
		}
		for attempt := 1; attempt <= 2; attempt++ {
			if _, err := st.ActiveServerKey(ctx, kek, svcrypto.PurposeSNPServerP256); !IsKind(err, KindKeyIntegrity) || !strings.Contains(err.Error(), "snp_server_p256") {
				t.Fatalf("attempt %d: ActiveServerKey = %v, want KindKeyIntegrity naming snp_server_p256", attempt, err)
			}
			if _, err := st.LoadAndVerifyKeys(ctx, kek); !IsKind(err, KindKeyIntegrity) || !strings.Contains(err.Error(), "snp_server_p256") {
				t.Fatalf("attempt %d: LoadAndVerifyKeys = %v, want KindKeyIntegrity naming snp_server_p256", attempt, err)
			}
			rows, lerr := st.ListServerKeys(ctx)
			if lerr != nil || len(rows) != 2 {
				t.Fatalf("attempt %d: server_keys rows = %d, %v, want 2 (nothing generated)", attempt, len(rows), lerr)
			}
		}
	})

	t.Run("retired row counts as missing", func(t *testing.T) {
		st := openMigratedStore(t)
		if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000600, 0)); err != nil {
			t.Fatalf("InitKeysAndSecrets: %v", err)
		}
		if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET status = 'retired' WHERE purpose = ?`, svcrypto.PurposeSNPServerP256); err != nil {
			t.Fatalf("retire snp_server_p256: %v", err)
		}
		if _, err := st.ActiveServerKey(ctx, kek, svcrypto.PurposeSNPServerP256); !IsKind(err, KindKeyIntegrity) || !strings.Contains(err.Error(), "snp_server_p256") {
			t.Fatalf("ActiveServerKey with retired snp_server_p256 = %v, want KindKeyIntegrity naming snp_server_p256", err)
		}
		rows, lerr := st.ListServerKeys(ctx)
		if lerr != nil || len(rows) != 3 {
			t.Fatalf("server_keys rows = %d, %v, want 3 (nothing regenerated)", len(rows), lerr)
		}
	})

	t.Run("tampered ciphertext is refused and never repaired", func(t *testing.T) {
		st := openMigratedStore(t)
		if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000600, 0)); err != nil {
			t.Fatalf("InitKeysAndSecrets: %v", err)
		}
		rows, err := st.ListServerKeys(ctx)
		if err != nil {
			t.Fatalf("ListServerKeys: %v", err)
		}
		var target KeyRecord
		for _, r := range rows {
			if r.Purpose == svcrypto.PurposeSNPServerP256 {
				target = r
			}
		}
		if target.KeyID == "" {
			t.Fatal("no snp_server_p256 row after init")
		}
		tampered := flipByte(target.PrivateKeyEnc, len(target.PrivateKeyEnc)/2)
		if _, err := st.write.ExecContext(ctx, `UPDATE server_keys SET private_key_enc = ? WHERE key_id = ?`, tampered, target.KeyID); err != nil {
			t.Fatalf("tamper snp_server_p256: %v", err)
		}
		_, err = st.ActiveServerKey(ctx, kek, svcrypto.PurposeSNPServerP256)
		if !IsKind(err, KindKeyIntegrity) || !strings.Contains(err.Error(), "cannot be decrypted") {
			t.Fatalf("ActiveServerKey after tamper = %v, want KindKeyIntegrity decryption failure", err)
		}
		after, lerr := st.ListServerKeys(ctx)
		if lerr != nil {
			t.Fatalf("ListServerKeys after tamper: %v", lerr)
		}
		for _, r := range after {
			if r.Purpose == svcrypto.PurposeSNPServerP256 {
				if r.KeyID != target.KeyID {
					t.Errorf("key id changed after tamper: %q -> %q", target.KeyID, r.KeyID)
				}
				if !bytes.Equal(r.PrivateKeyEnc, tampered) {
					t.Errorf("tampered ciphertext was replaced")
				}
			}
		}
		if len(after) != 3 {
			t.Errorf("server_keys rows = %d after tamper, want 3", len(after))
		}
	})

	t.Run("wrong KEK is refused", func(t *testing.T) {
		st := openMigratedStore(t)
		if _, err := st.InitKeysAndSecrets(ctx, kek, time.Unix(1700000600, 0)); err != nil {
			t.Fatalf("InitKeysAndSecrets: %v", err)
		}
		other := newTestKEK(t)
		if _, err := st.ActiveServerKey(ctx, other, svcrypto.PurposeSNPServerP256); !IsKind(err, KindKeyIntegrity) {
			t.Fatalf("ActiveServerKey with wrong KEK = %v, want KindKeyIntegrity", err)
		}
	})

	t.Run("unknown purpose is invalid", func(t *testing.T) {
		st := openMigratedStore(t)
		if _, err := st.ActiveServerKey(ctx, kek, "nope"); !IsKind(err, KindInvalid) {
			t.Fatalf("ActiveServerKey unknown purpose = %v, want KindInvalid", err)
		}
		if _, err := st.ActiveServerKey(ctx, nil, svcrypto.PurposeSNPServerP256); !IsKind(err, KindInvalid) {
			t.Fatalf("ActiveServerKey nil KEK = %v, want KindInvalid", err)
		}
	})
}

// TestSNPServerP256Migration0012 covers the forward migration from v11 to
// v12: server_keys is rebuilt with snp_server_p256 in its purpose CHECK while
// every existing row and the partial unique index survive, and the legacy
// snp_server_keys table is dropped (its old rows are intentionally not copied;
// see the migration header).
func TestSNPServerP256Migration0012(t *testing.T) {
	ctx := context.Background()
	list := mustEmbedded(t)
	if len(list) < 12 {
		t.Fatalf("embedded migrations = %d, want at least 12", len(list))
	}
	m := list[11]
	if m.Version != 12 || m.Name != "snp_server_p256_key" {
		t.Fatalf("12th migration = v%d %q, want v12 snp_server_p256_key", m.Version, m.Name)
	}

	st, err := Open(t.TempDir(), Options{Clock: platform.NewFakeClock(time.Unix(1700000700, 0).UTC())})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if res, err := st.MigrateWith(ctx, list[:11]); err != nil || res.CurrentVersion != 11 {
		t.Fatalf("migrate to v11: res=%+v err=%v", res, err)
	}
	// v11 still has the legacy table and rejects purpose snp_server_p256.
	if !tableExists(t, st, "snp_server_keys") {
		t.Fatalf("snp_server_keys missing before 0012")
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_keys (key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at)
		 VALUES ('sha256:legacy','e2ee_p256','ECDSA_P256',X'0102',X'0304',1,'active',10)`); err != nil {
		t.Fatalf("seed server_keys at v11: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_keys (key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at)
		 VALUES ('sha256:snp','snp_server_p256','ECDSA_P256',X'0102',X'0304',1,'active',10)`); err == nil {
		t.Fatalf("v11 server_keys CHECK unexpectedly accepted snp_server_p256")
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO snp_server_keys (key_id, public_key, private_key_enc, status, created_at)
		 VALUES ('legacy-thumbprint', X'01', X'02', 'active', 10)`); err != nil {
		t.Fatalf("seed snp_server_keys at v11: %v", err)
	}

	res, err := st.MigrateWith(ctx, list[:12])
	if err != nil {
		t.Fatalf("upgrade to v12: %v", err)
	}
	if res.PreviousVersion != 11 || res.CurrentVersion != 12 || len(res.Applied) != 1 || res.Applied[0].Name != "snp_server_p256_key" {
		t.Fatalf("upgrade result = %+v", res)
	}
	if res.BackupPath == "" {
		t.Errorf("upgrade of an existing database must write a pre-migration backup")
	}

	// The legacy table is gone (table and its indexes).
	if tableExists(t, st, "snp_server_keys") {
		t.Errorf("snp_server_keys table still exists after 0012")
	}
	var legacyIndexes int
	if err := st.read.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'ux_snp_server_keys_%'`).Scan(&legacyIndexes); err != nil || legacyIndexes != 0 {
		t.Errorf("legacy snp_server_keys indexes remain: count=%d err=%v", legacyIndexes, err)
	}

	// Existing server_keys rows survive the rebuild byte for byte.
	rows, err := st.ListServerKeys(ctx)
	if err != nil {
		t.Fatalf("ListServerKeys: %v", err)
	}
	if len(rows) != 1 || rows[0].KeyID != "sha256:legacy" || rows[0].Purpose != "e2ee_p256" ||
		!bytes.Equal(rows[0].PublicKey, []byte{0x01, 0x02}) || !bytes.Equal(rows[0].PrivateKeyEnc, []byte{0x03, 0x04}) ||
		rows[0].KEKVersion != 1 || rows[0].Status != KeyStatusActive || rows[0].CreatedAt != 10 {
		t.Fatalf("server_keys rows after 0012 = %+v", rows)
	}

	// The rebuilt CHECK accepts snp_server_p256 and still rejects unknown purposes.
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_keys (key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at)
		 VALUES ('sha256:snp','snp_server_p256','ECDSA_P256',X'0102',X'0304',1,'active',10)`); err != nil {
		t.Errorf("server_keys CHECK rejected snp_server_p256 after 0012: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_keys (key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at)
		 VALUES ('sha256:bad','not_a_purpose','ECDSA_P256',X'0102',X'0304',1,'active',10)`); err == nil {
		t.Errorf("server_keys CHECK accepted an unknown purpose after 0012")
	}
	// The rebuilt partial unique index still allows only one active key per purpose.
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_keys (key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at)
		 VALUES ('sha256:dup','snp_server_p256','ECDSA_P256',X'0102',X'0304',1,'active',11)`); err == nil {
		t.Errorf("ux_server_keys_active no longer enforces one active key per purpose after 0012")
	}
}
