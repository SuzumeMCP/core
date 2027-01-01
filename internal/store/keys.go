package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
)

// server_keys.status values (plan §2.3.1).
const (
	KeyStatusActive  = "active"
	KeyStatusNext    = "next"
	KeyStatusRetired = "retired"
	KeyStatusRevoked = "revoked"
)

// DefaultKEKVersion is the kek_version written for material wrapped by the
// current master key (schema default 1).
const DefaultKEKVersion int64 = 1

// KeyRecord is a server_keys row. PrivateKeyEnc is the AES-256-GCM ciphertext
// exactly as stored (never plaintext); it is nil for public-key-only pin rows.
type KeyRecord struct {
	KeyID         string
	Purpose       string
	Alg           string
	PublicKey     []byte // SPKI DER
	PrivateKeyEnc []byte // wrapped PKCS#8, opaque
	KEKVersion    int64
	Status        string
	CreatedAt     int64
}

// InitKeysResult lists what InitKeysAndSecrets created.
type InitKeysResult struct {
	Keys    []KeyRecord
	Secrets []string // secret names; values are never returned
}

// InitKeysAndSecrets generates the three initial server keys
// (snp_server_ed25519, snp_server_p256, e2ee_p256) and the four
// server_secrets exactly once, inside its own BEGIN IMMEDIATE transaction.
//
// If any server_keys or server_secrets row already exists it returns a
// KindConflict error without changing a single row: init never overwrites or
// rotates existing key material.
func (s *Store) InitKeysAndSecrets(ctx context.Context, kek *svcrypto.KEK, now time.Time) (InitKeysResult, error) {
	if now.IsZero() {
		now = s.clock.Now()
	}
	var res InitKeysResult
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		var ierr error
		res, ierr = tx.InitKeysAndSecrets(ctx, kek, now)
		return ierr
	})
	if err != nil {
		return InitKeysResult{}, err
	}
	return res, nil
}

// InitKeysAndSecrets performs the one-time key and secret generation inside
// the caller's transaction (see Store.InitKeysAndSecrets).
func (tx *Tx) InitKeysAndSecrets(ctx context.Context, kek *svcrypto.KEK, now time.Time) (InitKeysResult, error) {
	if err := tx.active(); err != nil {
		return InitKeysResult{}, err
	}
	if kek == nil || kek.Source() == "" {
		return InitKeysResult{}, storeErr(KindInvalid, "KEK is required")
	}
	if now.IsZero() {
		now = tx.clock.Now()
	}
	var keyCount, secretCount int64
	if err := tx.q.QueryRowContext(ctx,
		`SELECT (SELECT COUNT(*) FROM server_keys), (SELECT COUNT(*) FROM server_secrets)`).Scan(&keyCount, &secretCount); err != nil {
		return InitKeysResult{}, convertError("count existing server key material", err)
	}
	if keyCount > 0 || secretCount > 0 {
		return InitKeysResult{}, storeErr(KindConflict, "server keys or secrets already exist; init runs only once and never modifies existing rows")
	}
	ts := now.Unix()

	keys := make([]KeyRecord, 0, len(svcrypto.InitialKeyPurposes))
	for _, purpose := range svcrypto.InitialKeyPurposes {
		gen, err := svcrypto.GenerateKeyForPurpose(purpose)
		if err != nil {
			return InitKeysResult{}, wrapStoreErr(KindInternal, "generate server key", err)
		}
		enc, werr := svcrypto.WrapServerKey(kek, purpose, gen.KeyID, DefaultKEKVersion, gen.PrivateKeyPKCS8)
		gen.Zero()
		if werr != nil {
			return InitKeysResult{}, wrapStoreErr(KindInternal, "wrap server key", werr)
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO server_keys (key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			gen.KeyID, gen.Purpose, gen.Alg, gen.PublicKey, enc, DefaultKEKVersion, KeyStatusActive, ts); err != nil {
			return InitKeysResult{}, convertError("insert server_keys", err)
		}
		keys = append(keys, KeyRecord{
			KeyID:         gen.KeyID,
			Purpose:       gen.Purpose,
			Alg:           gen.Alg,
			PublicKey:     gen.PublicKey,
			PrivateKeyEnc: enc,
			KEKVersion:    DefaultKEKVersion,
			Status:        KeyStatusActive,
			CreatedAt:     ts,
		})
	}

	secrets := make([]string, 0, len(svcrypto.ServerSecretNames))
	for _, name := range svcrypto.ServerSecretNames {
		secret, err := svcrypto.NewServerSecret()
		if err != nil {
			return InitKeysResult{}, wrapStoreErr(KindInternal, "generate server secret", err)
		}
		enc, werr := svcrypto.WrapServerSecret(kek, name, secret)
		clear(secret)
		if werr != nil {
			return InitKeysResult{}, wrapStoreErr(KindInternal, "wrap server secret", werr)
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO server_secrets (name, value_enc, kek_version, created_at) VALUES (?, ?, ?, ?)`,
			name, enc, DefaultKEKVersion, ts); err != nil {
			return InitKeysResult{}, convertError("insert server_secrets", err)
		}
		secrets = append(secrets, name)
	}
	return InitKeysResult{Keys: keys, Secrets: secrets}, nil
}

// HasServerKeyMaterial reports whether any server_keys or server_secrets row
// exists. `suzumemcp init` checks it before touching the master key so a
// second init leaves both the database and the KEK file untouched.
func (s *Store) HasServerKeyMaterial(ctx context.Context) (bool, error) {
	var keyCount, secretCount int64
	if err := s.read.QueryRowContext(ctx,
		`SELECT (SELECT COUNT(*) FROM server_keys), (SELECT COUNT(*) FROM server_secrets)`).Scan(&keyCount, &secretCount); err != nil {
		return false, convertError("count server key material", err)
	}
	return keyCount > 0 || secretCount > 0, nil
}

// ActiveKey is a decrypted, verified active server key.
type ActiveKey struct {
	KeyID      string
	Purpose    string
	Alg        string
	PublicKey  []byte // SPKI DER (verified against the private key and key id)
	Ed25519    ed25519.PrivateKey
	ECDSA      *ecdsa.PrivateKey
	KEKVersion int64
	CreatedAt  int64
}

// ActiveKeys holds every verified active key plus the three required server
// keys (snp_server_ed25519, snp_server_p256, e2ee_p256).
type ActiveKeys struct {
	SNPServerEd25519 ActiveKey
	SNPServerP256    ActiveKey
	E2EEP256         ActiveKey
	All              []ActiveKey
}

// LoadAndVerifyKeys decrypts every active server key with the KEK and verifies
// it: the purpose/alg pair, the PKCS#8 private key against the stored SPKI
// public key, and the key id against sha256(SPKI). It never generates,
// rotates or repairs anything:
//
//   - no active keys at all -> KindNotInitialized (run `suzumemcp init`)
//   - one byte tampered, missing private key, wrong KEK, mismatched public
//     key or a missing required purpose -> KindKeyIntegrity
func (s *Store) LoadAndVerifyKeys(ctx context.Context, kek *svcrypto.KEK) (*ActiveKeys, error) {
	if kek == nil || kek.Source() == "" {
		return nil, storeErr(KindInvalid, "KEK is required")
	}
	rows, err := s.read.QueryContext(ctx,
		`SELECT key_id, purpose, alg, public_key, private_key_enc, kek_version, created_at
		   FROM server_keys
		  WHERE status = ?
		  ORDER BY purpose, key_id`, KeyStatusActive)
	if err != nil {
		return nil, convertError("read server_keys", err)
	}
	defer rows.Close()

	all := make([]ActiveKey, 0, len(svcrypto.InitialKeyPurposes))
	byPurpose := make(map[string]ActiveKey, len(svcrypto.InitialKeyPurposes))
	for rows.Next() {
		var keyID, purpose, alg string
		var publicKey, privateKeyEnc []byte
		var kekVersion, createdAt int64
		if err := rows.Scan(&keyID, &purpose, &alg, &publicKey, &privateKeyEnc, &kekVersion, &createdAt); err != nil {
			return nil, convertError("scan server_keys", err)
		}
		key, err := verifyActiveKey(kek, keyID, purpose, alg, publicKey, privateKeyEnc, kekVersion, createdAt)
		if err != nil {
			return nil, err
		}
		if _, dup := byPurpose[purpose]; dup {
			return nil, storeErr(KindKeyIntegrity, fmt.Sprintf("more than one active server key for purpose %q", purpose))
		}
		byPurpose[purpose] = key
		all = append(all, key)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate server_keys", err)
	}
	if len(all) == 0 {
		return nil, storeErr(KindNotInitialized, "no active server keys found (run suzumemcp init)")
	}
	snpKey, ok := byPurpose[svcrypto.PurposeSNPServerEd25519]
	if !ok {
		return nil, storeErr(KindKeyIntegrity, "required active server key is missing: snp_server_ed25519")
	}
	snpP256Key, ok := byPurpose[svcrypto.PurposeSNPServerP256]
	if !ok {
		return nil, storeErr(KindKeyIntegrity, "required active server key is missing: snp_server_p256")
	}
	e2eeKey, ok := byPurpose[svcrypto.PurposeE2EEP256]
	if !ok {
		return nil, storeErr(KindKeyIntegrity, "required active server key is missing: e2ee_p256")
	}
	return &ActiveKeys{SNPServerEd25519: snpKey, SNPServerP256: snpP256Key, E2EEP256: e2eeKey, All: all}, nil
}

// ActiveServerKey loads, decrypts and verifies the single active server_keys
// row for purpose. It is strictly read-only: it never creates, rotates or
// repairs a key.
//
//   - no active server keys at all -> KindNotInitialized (run `suzumemcp init`)
//   - the requested purpose has no active row -> KindKeyIntegrity
//   - the row cannot be decrypted or fails verification -> KindKeyIntegrity
func (s *Store) ActiveServerKey(ctx context.Context, kek *svcrypto.KEK, purpose string) (ActiveKey, error) {
	if kek == nil || kek.Source() == "" {
		return ActiveKey{}, storeErr(KindInvalid, "KEK is required")
	}
	if !svcrypto.IsKnownPurpose(purpose) {
		return ActiveKey{}, storeErr(KindInvalid, fmt.Sprintf("unknown server key purpose %q", purpose))
	}
	var anyRows int64
	if err := s.read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM server_keys WHERE status = ?`, KeyStatusActive).Scan(&anyRows); err != nil {
		return ActiveKey{}, convertError("count active server_keys", err)
	}
	if anyRows == 0 {
		return ActiveKey{}, storeErr(KindNotInitialized, "no active server keys found (run suzumemcp init)")
	}
	var keyID, rowPurpose, alg string
	var publicKey, privateKeyEnc []byte
	var kekVersion, createdAt int64
	err := s.read.QueryRowContext(ctx,
		`SELECT key_id, purpose, alg, public_key, private_key_enc, kek_version, created_at
		   FROM server_keys
		  WHERE purpose = ? AND status = ?
		  ORDER BY created_at DESC, key_id LIMIT 1`, purpose, KeyStatusActive).
		Scan(&keyID, &rowPurpose, &alg, &publicKey, &privateKeyEnc, &kekVersion, &createdAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return ActiveKey{}, storeErr(KindKeyIntegrity, "required active server key is missing: "+purpose)
		}
		return ActiveKey{}, convertError("select active server_keys", err)
	}
	return verifyActiveKey(kek, keyID, rowPurpose, alg, publicKey, privateKeyEnc, kekVersion, createdAt)
}

// verifyActiveKey decrypts and verifies one active server_keys row.
func verifyActiveKey(kek *svcrypto.KEK, keyID, purpose, alg string, publicKey, privateKeyEnc []byte, kekVersion, createdAt int64) (ActiveKey, error) {
	key := ActiveKey{
		KeyID:      keyID,
		Purpose:    purpose,
		Alg:        alg,
		PublicKey:  append([]byte(nil), publicKey...),
		KEKVersion: kekVersion,
		CreatedAt:  createdAt,
	}
	if !svcrypto.IsKnownPurpose(purpose) {
		return ActiveKey{}, storeErr(KindKeyIntegrity, fmt.Sprintf("active server key %s has an unknown purpose", keyID))
	}
	if !svcrypto.PurposeRequiresPrivateKey(purpose) {
		// Pin-only rows are public keys: verify the fingerprint only.
		if err := svcrypto.VerifyPublicKeyID(keyID, publicKey); err != nil {
			return ActiveKey{}, wrapStoreErr(KindKeyIntegrity, fmt.Sprintf("active server key %s (%s) failed verification", keyID, purpose), err)
		}
		return key, nil
	}
	if len(privateKeyEnc) == 0 {
		return ActiveKey{}, storeErr(KindKeyIntegrity, fmt.Sprintf("active server key %s (%s) has no wrapped private key", keyID, purpose))
	}
	if kekVersion < 1 {
		return ActiveKey{}, storeErr(KindKeyIntegrity, fmt.Sprintf("active server key %s (%s) has an invalid kek_version", keyID, purpose))
	}
	pkcs8, err := svcrypto.UnwrapServerKey(kek, purpose, keyID, kekVersion, privateKeyEnc)
	if err != nil {
		return ActiveKey{}, wrapStoreErr(KindKeyIntegrity, fmt.Sprintf("active server key %s (%s) cannot be decrypted with the configured KEK", keyID, purpose), err)
	}
	parsed, perr := svcrypto.ParseAndVerifyPrivateKey(purpose, alg, keyID, publicKey, pkcs8)
	clear(pkcs8)
	if perr != nil {
		return ActiveKey{}, wrapStoreErr(KindKeyIntegrity, fmt.Sprintf("active server key %s (%s) failed integrity verification", keyID, purpose), perr)
	}
	key.Ed25519 = parsed.Ed25519
	key.ECDSA = parsed.ECDSA
	key.PublicKey = parsed.PublicKey
	return key, nil
}

// ServerSecrets holds the decrypted server secrets keyed by name.
type ServerSecrets struct {
	Values map[string][]byte
}

// LoadAndVerifySecrets decrypts every server_secrets row with the KEK and
// requires the full set of four secret names (oauth_code_hmac,
// oauth_wait_hmac, ip_hash_salt, dpop_nonce_hmac), each exactly 32 bytes.
// Missing or tampered rows fail with KindNotInitialized / KindKeyIntegrity.
func (s *Store) LoadAndVerifySecrets(ctx context.Context, kek *svcrypto.KEK) (*ServerSecrets, error) {
	if kek == nil || kek.Source() == "" {
		return nil, storeErr(KindInvalid, "KEK is required")
	}
	rows, err := s.read.QueryContext(ctx, `SELECT name, value_enc, kek_version FROM server_secrets ORDER BY name`)
	if err != nil {
		return nil, convertError("read server_secrets", err)
	}
	defer rows.Close()

	values := make(map[string][]byte, len(svcrypto.ServerSecretNames))
	for rows.Next() {
		var name string
		var enc []byte
		var kekVersion int64
		if err := rows.Scan(&name, &enc, &kekVersion); err != nil {
			return nil, convertError("scan server_secrets", err)
		}
		if !svcrypto.IsValidServerSecretName(name) {
			return nil, storeErr(KindKeyIntegrity, fmt.Sprintf("server secret %q is not a known secret name", name))
		}
		if kekVersion < 1 {
			return nil, storeErr(KindKeyIntegrity, fmt.Sprintf("server secret %s has an invalid kek_version", name))
		}
		val, uerr := svcrypto.UnwrapServerSecret(kek, name, enc)
		if uerr != nil {
			return nil, wrapStoreErr(KindKeyIntegrity, fmt.Sprintf("server secret %s cannot be decrypted with the configured KEK", name), uerr)
		}
		if len(val) != svcrypto.ServerSecretSize {
			clear(val)
			return nil, storeErr(KindKeyIntegrity, fmt.Sprintf("server secret %s has an unexpected length", name))
		}
		values[name] = val
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate server_secrets", err)
	}
	if len(values) == 0 {
		return nil, storeErr(KindNotInitialized, "no server secrets found (run suzumemcp init)")
	}
	for _, name := range svcrypto.ServerSecretNames {
		if _, ok := values[name]; !ok {
			return nil, storeErr(KindKeyIntegrity, "required server secret is missing: "+name)
		}
	}
	return &ServerSecrets{Values: values}, nil
}

// ListServerKeys returns every server_keys row (any status), ordered by
// purpose then key id. PrivateKeyEnc is the stored ciphertext, never plaintext.
func (s *Store) ListServerKeys(ctx context.Context) ([]KeyRecord, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT key_id, purpose, alg, public_key, private_key_enc, kek_version, status, created_at
		   FROM server_keys
		  ORDER BY purpose, key_id`)
	if err != nil {
		return nil, convertError("read server_keys", err)
	}
	defer rows.Close()
	out := make([]KeyRecord, 0, len(svcrypto.InitialKeyPurposes))
	for rows.Next() {
		var rec KeyRecord
		if err := rows.Scan(&rec.KeyID, &rec.Purpose, &rec.Alg, &rec.PublicKey, &rec.PrivateKeyEnc, &rec.KEKVersion, &rec.Status, &rec.CreatedAt); err != nil {
			return nil, convertError("scan server_keys", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate server_keys", err)
	}
	return out, nil
}
