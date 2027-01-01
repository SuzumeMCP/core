package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func noEnv(string) (string, bool) { return "", false }

func randomKEK(t *testing.T) *KEK {
	t.Helper()
	k := &KEK{source: SourceFile}
	if _, err := io.ReadFull(rand.Reader, k.key[:]); err != nil {
		t.Fatalf("random KEK: %v", err)
	}
	t.Cleanup(k.Zero)
	return k
}

func writeKEKFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write KEK file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod KEK file: %v", err)
		}
	}
}

func TestKEKNeverFormattingKeyBytes(t *testing.T) {
	k := randomKEK(t)
	raw := append([]byte(nil), k.key[:]...)
	hexKey := hex.EncodeToString(raw)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
		out := fmt.Sprintf(verb, k)
		if strings.Contains(strings.ToLower(out), hexKey) || strings.Contains(out, "[") && !strings.Contains(out, "REDACTED") && verb == "%v" {
			t.Errorf("fmt %s leaked key material", verb)
		}
		if strings.Contains(out, string(raw)) {
			t.Errorf("fmt %s printed raw key bytes", verb)
		}
	}
	if k.String() != "crypto.KEK([REDACTED])" || k.GoString() != "crypto.KEK([REDACTED])" {
		t.Errorf("String/GoString = %q / %q", k.String(), k.GoString())
	}
	if (*KEK)(nil).String() != "crypto.KEK([REDACTED])" {
		t.Errorf("nil KEK String() must stay redacted")
	}
	if k.Source() != SourceFile || (*KEK)(nil).Source() != "" {
		t.Errorf("Source() mismatch")
	}
}

func TestLoadKEKFileValidation(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, KEKSize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatalf("rand: %v", err)
	}

	good := filepath.Join(dir, "good.key")
	writeKEKFile(t, good, key, 0o600)
	k, err := LoadKEK(KEKOptions{Path: good, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("LoadKEK good: %v", err)
	}
	if k.Source() != SourceFile {
		t.Errorf("source = %q", k.Source())
	}
	if !bytes.Equal(k.key[:], key) {
		t.Errorf("loaded key differs from file content")
	}

	// Mode 0400 is stricter than 0600 and accepted.
	tight := filepath.Join(dir, "tight.key")
	writeKEKFile(t, tight, key, 0o400)
	if _, err := LoadKEK(KEKOptions{Path: tight, LookupEnv: noEnv}); err != nil {
		t.Errorf("mode 0400 rejected: %v", err)
	}

	cases := []struct {
		name string
		path string
		want error
	}{
		{"missing", filepath.Join(dir, "missing.key"), ErrKEKNotFound},
		{"empty path", "", ErrKEKPath},
		{"relative path", "master.key", ErrKEKPath},
		{"directory", dir, ErrKEKNotRegular},
	}
	for _, tc := range cases {
		if _, err := LoadKEK(KEKOptions{Path: tc.path, LookupEnv: noEnv}); !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}

	// Sizes: 31 and 33 bytes are rejected.
	for _, n := range []int{0, 1, 31, 33, 64} {
		p := filepath.Join(dir, fmt.Sprintf("size%d.key", n))
		writeKEKFile(t, p, make([]byte, n), 0o600)
		if _, err := LoadKEK(KEKOptions{Path: p, LookupEnv: noEnv}); !errors.Is(err, ErrKEKSize) {
			t.Errorf("size %d: error = %v, want ErrKEKSize", n, err)
		}
	}

	// A symbolic link is not a regular file.
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.key")
		if err := os.Symlink(good, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := LoadKEK(KEKOptions{Path: link, LookupEnv: noEnv}); !errors.Is(err, ErrKEKNotRegular) {
			t.Errorf("symlink error = %v, want ErrKEKNotRegular", err)
		}

		// Too-broad permissions are refused on Unix.
		for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o601} {
			p := filepath.Join(dir, fmt.Sprintf("broad%o.key", mode))
			writeKEKFile(t, p, key, mode)
			if _, err := LoadKEK(KEKOptions{Path: p, LookupEnv: noEnv}); !errors.Is(err, ErrKEKPermissions) {
				t.Errorf("mode %o: error = %v, want ErrKEKPermissions", mode, err)
			}
		}
	}

	// Errors never include key bytes.
	_, err = LoadKEK(KEKOptions{Path: good, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	k.Zero()
}

func TestLoadKEKNeverCreatesKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "master.key")
	if _, err := LoadKEK(KEKOptions{Path: path, LookupEnv: noEnv}); !errors.Is(err, ErrKEKNotFound) {
		t.Fatalf("LoadKEK missing error = %v, want ErrKEKNotFound", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("LoadKEK must not create the master key file (stat err = %v)", err)
	}
}

func TestLoadOrCreateKEK(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "master.key")
	k1, created, err := LoadOrCreateKEK(KEKOptions{Path: path, LookupEnv: noEnv})
	if err != nil || !created {
		t.Fatalf("LoadOrCreateKEK: created=%v err=%v", created, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat created key: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("created key mode = %o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read created key: %v", err)
	}
	if len(data) != KEKSize {
		t.Errorf("created key length = %d, want %d", len(data), KEKSize)
	}

	// Second call loads the same key and reports created=false.
	k2, created, err := LoadOrCreateKEK(KEKOptions{Path: path, LookupEnv: noEnv})
	if err != nil || created {
		t.Fatalf("second LoadOrCreateKEK: created=%v err=%v", created, err)
	}
	if !bytes.Equal(k1.key[:], k2.key[:]) {
		t.Errorf("second load returned a different key")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(data, after) {
		t.Errorf("existing master key file was modified")
	}

	// Existing file with wrong permissions is rejected and left untouched.
	bad := filepath.Join(dir, "bad.key")
	writeKEKFile(t, bad, data, 0o644)
	if _, _, err := LoadOrCreateKEK(KEKOptions{Path: bad, LookupEnv: noEnv}); err == nil {
		t.Errorf("LoadOrCreateKEK accepted a 0644 key file")
	}
	afterBad, _ := os.ReadFile(bad)
	if !bytes.Equal(data, afterBad) {
		t.Errorf("rejected master key file was modified")
	}

	// Existing file with wrong size is rejected and left untouched.
	short := filepath.Join(dir, "short.key")
	writeKEKFile(t, short, data[:16], 0o600)
	if _, _, err := LoadOrCreateKEK(KEKOptions{Path: short, LookupEnv: noEnv}); !errors.Is(err, ErrKEKSize) {
		t.Errorf("short key error = %v, want ErrKEKSize", err)
	}
	afterShort, _ := os.ReadFile(short)
	if len(afterShort) != 16 {
		t.Errorf("rejected short master key file was modified")
	}
}

func TestSystemdCredentialLoading(t *testing.T) {
	credDir := t.TempDir()
	key := make([]byte, KEKSize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	credPath := filepath.Join(credDir, MasterKeyCredentialName)
	writeKEKFile(t, credPath, key, 0o400)
	lookup := func(name string) (string, bool) {
		if name == CredentialsDirEnv {
			return credDir, true
		}
		return "", false
	}
	// CREDENTIALS_DIRECTORY wins over Path; a missing file is an error, never created.
	k, err := LoadKEK(KEKOptions{Path: filepath.Join(t.TempDir(), "unused.key"), LookupEnv: lookup})
	if err != nil {
		t.Fatalf("LoadKEK via systemd credential: %v", err)
	}
	if k.Source() != SourceSystemdCredential {
		t.Errorf("source = %q, want %q", k.Source(), SourceSystemdCredential)
	}
	if !bytes.Equal(k.key[:], key) {
		t.Errorf("credential key differs")
	}

	// Empty CREDENTIALS_DIRECTORY falls back to the file path.
	emptyDir := func(string) (string, bool) { return "  ", true }
	filePath := filepath.Join(t.TempDir(), "master.key")
	k2, created, err := LoadOrCreateKEK(KEKOptions{Path: filePath, LookupEnv: emptyDir})
	if err != nil || !created || k2.Source() != SourceFile {
		t.Fatalf("empty credential dir fallback: created=%v err=%v source=%q", created, err, k2.Source())
	}

	// Relative credential directory is refused.
	relLookup := func(string) (string, bool) { return "relative/creds", true }
	if _, err := LoadKEK(KEKOptions{Path: filePath, LookupEnv: relLookup}); !errors.Is(err, ErrKEKPath) {
		t.Errorf("relative credential dir error = %v, want ErrKEKPath", err)
	}

	// LoadOrCreateKEK never creates a credential; missing means error.
	if _, _, err := LoadOrCreateKEK(KEKOptions{LookupEnv: func(string) (string, bool) { return t.TempDir(), true }}); !errors.Is(err, ErrKEKNotFound) {
		t.Errorf("missing systemd credential error = %v, want ErrKEKNotFound", err)
	}
}

func TestSealOpenRoundTripAndTamperDetection(t *testing.T) {
	kek := randomKEK(t)
	other := randomKEK(t)
	plaintext := []byte("pkcs8-private-key-material-fortesting-only")
	aad := "snp_server_ed25519|sha256:abc|1"

	ct1, err := Seal(kek, aad, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(ct1) != wrapOverhead+len(plaintext) {
		t.Errorf("ciphertext length = %d, want %d", len(ct1), wrapOverhead+len(plaintext))
	}
	if bytes.Contains(ct1, plaintext) {
		t.Errorf("ciphertext contains plaintext")
	}
	pt, err := Open(kek, aad, ct1)
	if err != nil || !bytes.Equal(pt, plaintext) {
		t.Fatalf("Open roundtrip: pt=%q err=%v", pt, err)
	}
	// Fresh nonce each time.
	ct2, err := Seal(kek, aad, plaintext)
	if err != nil {
		t.Fatalf("Seal 2: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Errorf("two seals produced identical ciphertext (nonce reuse)")
	}

	// One flipped byte anywhere (nonce, ciphertext or tag) is rejected.
	for i := 0; i < len(ct1); i++ {
		bad := append([]byte(nil), ct1...)
		bad[i] ^= 0x01
		if _, err := Open(kek, aad, bad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flipped byte %d: error = %v, want ErrDecrypt", i, err)
		}
	}
	// Wrong AAD and wrong KEK are rejected.
	if _, err := Open(kek, aad+"x", ct1); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong AAD error = %v, want ErrDecrypt", err)
	}
	if _, err := Open(other, aad, ct1); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong KEK error = %v, want ErrDecrypt", err)
	}
	// Truncated ciphertext.
	for _, n := range []int{0, 1, wrapNonceSize, wrapOverhead - 1} {
		if _, err := Open(kek, aad, ct1[:n]); !errors.Is(err, ErrCiphertext) {
			t.Errorf("truncated to %d: error = %v, want ErrCiphertext", n, err)
		}
	}
	// Empty plaintext and missing/zero KEK.
	if _, err := Seal(kek, aad, nil); !errors.Is(err, ErrEncrypt) {
		t.Errorf("empty plaintext error = %v, want ErrEncrypt", err)
	}
	if _, err := Seal(nil, aad, plaintext); !errors.Is(err, ErrKEKRequired) {
		t.Errorf("nil KEK error = %v, want ErrKEKRequired", err)
	}
	if _, err := Open(&KEK{}, aad, ct1); !errors.Is(err, ErrKEKRequired) {
		t.Errorf("zero KEK error = %v, want ErrKEKRequired", err)
	}
	kek.Zero()
	if _, err := Seal(kek, aad, plaintext); !errors.Is(err, ErrKEKRequired) {
		t.Errorf("zeroed KEK error = %v, want ErrKEKRequired", err)
	}
	// A failing entropy source fails with ErrEncrypt.
	failReader := io.LimitReader(zerosReader{}, 0)
	if _, err := sealWithRand(failReader, other, aad, plaintext); !errors.Is(err, ErrEncrypt) {
		t.Errorf("entropy failure error = %v, want ErrEncrypt", err)
	}
}

type zerosReader struct{}

func (zerosReader) Read(p []byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestWrapAADBinding(t *testing.T) {
	kek := randomKEK(t)
	secret := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, secret); err != nil {
		t.Fatalf("rand: %v", err)
	}

	enc, err := WrapServerKey(kek, PurposeSNPServerEd25519, "sha256:aaaa", 1, secret)
	if err != nil {
		t.Fatalf("WrapServerKey: %v", err)
	}
	if _, err := UnwrapServerKey(kek, PurposeSNPServerEd25519, "sha256:aaaa", 1, enc); err != nil {
		t.Fatalf("UnwrapServerKey: %v", err)
	}
	for _, tc := range []struct {
		name    string
		purpose string
		keyID   string
		ver     int64
	}{
		{"other purpose", PurposeE2EEP256, "sha256:aaaa", 1},
		{"other key id", PurposeSNPServerEd25519, "sha256:bbbb", 1},
		{"other kek version", PurposeSNPServerEd25519, "sha256:aaaa", 2},
	} {
		if _, err := UnwrapServerKey(kek, tc.purpose, tc.keyID, tc.ver, enc); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: error = %v, want ErrDecrypt", tc.name, err)
		}
	}

	secEnc, err := WrapServerSecret(kek, "oauth_code_hmac", secret)
	if err != nil {
		t.Fatalf("WrapServerSecret: %v", err)
	}
	got, err := UnwrapServerSecret(kek, "oauth_code_hmac", secEnc)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("UnwrapServerSecret: err=%v", err)
	}
	if _, err := UnwrapServerSecret(kek, "ip_hash_salt", secEnc); !errors.Is(err, ErrDecrypt) {
		t.Errorf("secret moved to another name: error = %v, want ErrDecrypt", err)
	}
	// server keys and server secrets domains are separated by the AAD prefix.
	if _, err := Open(kek, "snp_server_ed25519|sha256:aaaa|1", secEnc); !errors.Is(err, ErrDecrypt) {
		t.Errorf("secret ciphertext accepted under a server key AAD")
	}

	// AAD component validation.
	for _, tc := range []struct {
		name    string
		purpose string
		keyID   string
		ver     int64
	}{
		{"empty purpose", "", "sha256:aaaa", 1},
		{"empty key id", PurposeSNPServerEd25519, "", 1},
		{"pipe in purpose", "a|b", "sha256:aaaa", 1},
		{"pipe in key id", PurposeSNPServerEd25519, "sha256:a|b", 1},
		{"too long", strings.Repeat("p", maxComponentLen+1), "sha256:aaaa", 1},
		{"zero version", PurposeSNPServerEd25519, "sha256:aaaa", 0},
		{"negative version", PurposeSNPServerEd25519, "sha256:aaaa", -1},
	} {
		if _, err := WrapServerKey(kek, tc.purpose, tc.keyID, tc.ver, secret); !errors.Is(err, ErrAADComponent) {
			t.Errorf("%s: error = %v, want ErrAADComponent", tc.name, err)
		}
	}
	for _, name := range []string{"", "a|b", strings.Repeat("n", maxComponentLen+1), "bad\x00name"} {
		if _, err := WrapServerSecret(kek, name, secret); !errors.Is(err, ErrAADComponent) {
			t.Errorf("secret name %q: error = %v, want ErrAADComponent", name, err)
		}
	}
}

func TestGeneratedKeyVerification(t *testing.T) {
	for _, tc := range []struct {
		purpose string
		alg     string
	}{
		{PurposeSNPServerEd25519, AlgEd25519},
		{PurposeSNPServerP256, AlgECDSAP256},
		{PurposeE2EEP256, AlgECDSAP256},
	} {
		t.Run(tc.purpose, func(t *testing.T) {
			gen, err := GenerateKeyForPurpose(tc.purpose)
			if err != nil {
				t.Fatalf("GenerateKeyForPurpose: %v", err)
			}
			defer gen.Zero()
			if gen.Alg != tc.alg || gen.Purpose != tc.purpose {
				t.Fatalf("generated key = %+v", gen)
			}
			if !strings.HasPrefix(gen.KeyID, KeyIDPrefix) || len(gen.KeyID) != len(KeyIDPrefix)+64 {
				t.Fatalf("key id = %q", gen.KeyID)
			}
			sum := sha256.Sum256(gen.PublicKey)
			if gen.KeyID != KeyIDPrefix+hex.EncodeToString(sum[:]) {
				t.Errorf("key id is not sha256(SPKI)")
			}
			// The SPKI public key parses back to the same bytes.
			parsedPub, err := x509.ParsePKIXPublicKey(gen.PublicKey)
			if err != nil {
				t.Fatalf("stored public key is not SPKI: %v", err)
			}
			// The PKCS#8 private key parses back to the expected type.
			raw, err := x509.ParsePKCS8PrivateKey(gen.PrivateKeyPKCS8)
			if err != nil {
				t.Fatalf("PKCS#8 parse: %v", err)
			}
			switch tc.purpose {
			case PurposeSNPServerEd25519:
				priv, ok := raw.(ed25519.PrivateKey)
				if !ok {
					t.Fatalf("PKCS#8 key is %T, want ed25519.PrivateKey", raw)
				}
				if !bytes.Equal(priv.Public().(ed25519.PublicKey), parsedPub.(ed25519.PublicKey)) {
					t.Errorf("public keys differ")
				}
				sig := ed25519.Sign(priv, []byte("msg"))
				if !ed25519.Verify(priv.Public().(ed25519.PublicKey), []byte("msg"), sig) {
					t.Errorf("ed25519 signature does not verify")
				}
			case PurposeSNPServerP256, PurposeE2EEP256:
				priv, ok := raw.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("PKCS#8 key is %T, want *ecdsa.PrivateKey", raw)
				}
				if !priv.PublicKey.Equal(parsedPub) {
					t.Errorf("public keys differ")
				}
			}

			// ParseAndVerifyPrivateKey succeeds and returns the same key.
			parsed, err := ParseAndVerifyPrivateKey(tc.purpose, tc.alg, gen.KeyID, gen.PublicKey, gen.PrivateKeyPKCS8)
			if err != nil {
				t.Fatalf("ParseAndVerifyPrivateKey: %v", err)
			}
			if !bytes.Equal(parsed.PublicKey, gen.PublicKey) {
				t.Errorf("parsed public key differs")
			}
			if tc.purpose == PurposeSNPServerEd25519 && parsed.Ed25519 == nil {
				t.Errorf("parsed Ed25519 key is nil")
			}
			if (tc.purpose == PurposeSNPServerP256 || tc.purpose == PurposeE2EEP256) && parsed.ECDSA == nil {
				t.Errorf("parsed ECDSA key is nil")
			}

			// Tampered public key -> integrity failure.
			badPub := append([]byte(nil), gen.PublicKey...)
			badPub[len(badPub)-1] ^= 0x01
			if _, err := ParseAndVerifyPrivateKey(tc.purpose, tc.alg, gen.KeyID, badPub, gen.PrivateKeyPKCS8); !errors.Is(err, ErrKeyIntegrity) {
				t.Errorf("tampered public key error = %v, want ErrKeyIntegrity", err)
			}
			// Wrong key id (but public key intact) -> integrity failure.
			if _, err := ParseAndVerifyPrivateKey(tc.purpose, tc.alg, KeyIDPrefix+strings.Repeat("0", 64), gen.PublicKey, gen.PrivateKeyPKCS8); !errors.Is(err, ErrKeyIntegrity) {
				t.Errorf("wrong key id error = %v, want ErrKeyIntegrity", err)
			}
			// Wrong alg for the purpose -> integrity failure.
			wrongAlg := AlgECDSAP256
			if tc.alg == AlgECDSAP256 {
				wrongAlg = AlgEd25519
			}
			if _, err := ParseAndVerifyPrivateKey(tc.purpose, wrongAlg, gen.KeyID, gen.PublicKey, gen.PrivateKeyPKCS8); !errors.Is(err, ErrKeyIntegrity) {
				t.Errorf("wrong alg error = %v, want ErrKeyIntegrity", err)
			}
			// Garbage/truncated PKCS#8 -> parse failure.
			if _, err := ParseAndVerifyPrivateKey(tc.purpose, tc.alg, gen.KeyID, gen.PublicKey, []byte{1, 2, 3}); !errors.Is(err, ErrKeyParse) {
				t.Errorf("garbage PKCS#8 error = %v, want ErrKeyParse", err)
			}
			// Missing PKCS#8 / public key -> integrity failure.
			if _, err := ParseAndVerifyPrivateKey(tc.purpose, tc.alg, gen.KeyID, gen.PublicKey, nil); !errors.Is(err, ErrKeyIntegrity) {
				t.Errorf("nil PKCS#8 error = %v, want ErrKeyIntegrity", err)
			}
			if _, err := ParseAndVerifyPrivateKey(tc.purpose, tc.alg, gen.KeyID, nil, gen.PrivateKeyPKCS8); !errors.Is(err, ErrKeyIntegrity) {
				t.Errorf("nil public key error = %v, want ErrKeyIntegrity", err)
			}
			// VerifyPublicKeyID.
			if err := VerifyPublicKeyID(gen.KeyID, gen.PublicKey); err != nil {
				t.Errorf("VerifyPublicKeyID: %v", err)
			}
			if err := VerifyPublicKeyID(gen.KeyID, badPub); !errors.Is(err, ErrKeyIntegrity) {
				t.Errorf("VerifyPublicKeyID tampered = %v, want ErrKeyIntegrity", err)
			}
			if err := VerifyPublicKeyID(gen.KeyID, nil); !errors.Is(err, ErrKeyIntegrity) {
				t.Errorf("VerifyPublicKeyID nil = %v, want ErrKeyIntegrity", err)
			}

			// Zero wipes the PKCS#8 bytes.
			gen.Zero()
			for i, b := range gen.PrivateKeyPKCS8 {
				if b != 0 {
					t.Fatalf("Zero left byte %d non-zero", i)
				}
			}
		})
	}
}

func TestCrossPurposeAndUnsupportedKeys(t *testing.T) {
	ed, err := GenerateKeyForPurpose(PurposeSNPServerEd25519)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	defer ed.Zero()
	p256, err := GenerateKeyForPurpose(PurposeE2EEP256)
	if err != nil {
		t.Fatalf("generate p256: %v", err)
	}
	defer p256.Zero()

	// An Ed25519 PKCS#8 key under the E2EE purpose must not parse.
	if _, err := ParseAndVerifyPrivateKey(PurposeE2EEP256, AlgECDSAP256, p256.KeyID, p256.PublicKey, ed.PrivateKeyPKCS8); !errors.Is(err, ErrKeyParse) {
		t.Errorf("cross-purpose key error = %v, want ErrKeyParse", err)
	}
	// Pin purposes have no private key generation or verification.
	for _, p := range []string{PurposeSNPPinnedContract, PurposeServerReleasePin} {
		if _, err := GenerateKeyForPurpose(p); !errors.Is(err, ErrUnsupportedPurpose) {
			t.Errorf("GenerateKeyForPurpose(%s) error = %v, want ErrUnsupportedPurpose", p, err)
		}
		if _, err := ParseAndVerifyPrivateKey(p, AlgEd25519, ed.KeyID, ed.PublicKey, ed.PrivateKeyPKCS8); !errors.Is(err, ErrUnsupportedPurpose) {
			t.Errorf("ParseAndVerifyPrivateKey(%s) error = %v, want ErrUnsupportedPurpose", p, err)
		}
		if !IsKnownPurpose(p) || PurposeRequiresPrivateKey(p) {
			t.Errorf("pin purpose metadata wrong for %s", p)
		}
	}
	if _, err := GenerateKeyForPurpose("bogus"); !errors.Is(err, ErrUnsupportedPurpose) {
		t.Errorf("bogus purpose error = %v", err)
	}
	if _, err := ParseAndVerifyPrivateKey("bogus", AlgEd25519, ed.KeyID, ed.PublicKey, ed.PrivateKeyPKCS8); !errors.Is(err, ErrUnsupportedPurpose) {
		t.Errorf("bogus ParseAndVerifyPrivateKey error = %v", err)
	}
}

func TestServerSecretsAndMetadata(t *testing.T) {
	a, err := NewServerSecret()
	if err != nil {
		t.Fatalf("NewServerSecret: %v", err)
	}
	b, err := NewServerSecret()
	if err != nil {
		t.Fatalf("NewServerSecret 2: %v", err)
	}
	if len(a) != ServerSecretSize || len(b) != ServerSecretSize {
		t.Fatalf("secret lengths = %d, %d", len(a), len(b))
	}
	if bytes.Equal(a, b) {
		t.Errorf("two generated secrets are identical")
	}
	wantNames := []string{"oauth_code_hmac", "oauth_wait_hmac", "ip_hash_salt", "dpop_nonce_hmac"}
	if len(ServerSecretNames) != len(wantNames) {
		t.Fatalf("ServerSecretNames = %v", ServerSecretNames)
	}
	for i, name := range wantNames {
		if ServerSecretNames[i] != name || !IsValidServerSecretName(name) {
			t.Errorf("secret name %q missing", name)
		}
	}
	if IsValidServerSecretName("session_secret") {
		t.Errorf("unknown secret name accepted")
	}
	if alg, ok := ExpectedAlg(PurposeSNPServerEd25519); !ok || alg != AlgEd25519 {
		t.Errorf("ExpectedAlg(snp) = %q %v", alg, ok)
	}
	if alg, ok := ExpectedAlg(PurposeE2EEP256); !ok || alg != AlgECDSAP256 {
		t.Errorf("ExpectedAlg(e2ee) = %q %v", alg, ok)
	}
	if alg, ok := ExpectedAlg(PurposeSNPServerP256); !ok || alg != AlgECDSAP256 {
		t.Errorf("ExpectedAlg(snp_server_p256) = %q %v", alg, ok)
	}
	if !IsKnownPurpose(PurposeSNPServerP256) || !PurposeRequiresPrivateKey(PurposeSNPServerP256) {
		t.Errorf("snp_server_p256 must be a known private-key purpose")
	}
	for _, p := range InitialKeyPurposes {
		if !IsKnownPurpose(p) || !PurposeRequiresPrivateKey(p) {
			t.Errorf("initial key purpose %s must be known and carry a private key", p)
		}
		if !PurposeRequiresPrivateKey(p) {
			t.Errorf("initial key purpose %s must require a private key", p)
		}
	}
	if len(InitialKeyPurposes) != 3 || InitialKeyPurposes[0] != PurposeSNPServerEd25519 ||
		InitialKeyPurposes[1] != PurposeSNPServerP256 || InitialKeyPurposes[2] != PurposeE2EEP256 {
		t.Errorf("InitialKeyPurposes = %v", InitialKeyPurposes)
	}
	if _, ok := ExpectedAlg("bogus"); ok {
		t.Errorf("ExpectedAlg(bogus) accepted")
	}
	if !PurposeRequiresPrivateKey(PurposeSNPServerEd25519) || !PurposeRequiresPrivateKey(PurposeE2EEP256) {
		t.Errorf("server purposes must require private keys")
	}
	if IsKnownPurpose("bogus") || IsKnownPurpose("") {
		t.Errorf("unknown purpose reported as known")
	}
}
