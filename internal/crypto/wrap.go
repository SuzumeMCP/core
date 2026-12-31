package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// wrapNonceSize is the AES-GCM nonce length (standard 12 bytes, 96 bits).
	wrapNonceSize = 12
	// wrapTagSize is the AES-GCM authentication tag length.
	wrapTagSize = 16
	// wrapOverhead is the bytes a wrapped value adds to the plaintext:
	// nonce || ciphertext || tag.
	wrapOverhead = wrapNonceSize + wrapTagSize
	// maxComponentLen caps AAD components so a malformed row cannot create a
	// huge AAD string.
	maxComponentLen = 128
)

// Wrapping failures. None of them ever carries key material, plaintext or
// ciphertext bytes.
var (
	// ErrEncrypt means sealing plaintext with the KEK failed (CSPRNG failure).
	ErrEncrypt = errors.New("crypto: encryption failed")
	// ErrDecrypt means the ciphertext did not authenticate: wrong KEK,
	// wrong AAD (moved row, changed purpose/key id/kek version) or a single
	// tampered byte.
	ErrDecrypt = errors.New("crypto: decryption failed")
	// ErrCiphertext means the ciphertext is shorter than nonce + tag.
	ErrCiphertext = errors.New("crypto: ciphertext is malformed")
	// ErrAADComponent means an AAD component (purpose, key id, secret name or
	// KEK version) is empty, too long or contains the field separator.
	ErrAADComponent = errors.New("crypto: invalid AAD component")
)

// serverKeyAAD builds the AAD bound to a server_keys row:
// "purpose|key_id|kek_version" (plan §2.3.1, §2.5).
func serverKeyAAD(purpose, keyID string, kekVersion int64) (string, error) {
	if err := checkAADComponent("purpose", purpose); err != nil {
		return "", err
	}
	if err := checkAADComponent("key_id", keyID); err != nil {
		return "", err
	}
	if kekVersion < 1 {
		return "", fmt.Errorf("%w: kek_version must be >= 1", ErrAADComponent)
	}
	return fmt.Sprintf("%s|%s|%d", purpose, keyID, kekVersion), nil
}

// serverSecretAAD builds the AAD bound to a server_secrets row:
// "server_secrets|name" (plan §2.3.1, §2.5).
func serverSecretAAD(name string) (string, error) {
	if err := checkAADComponent("name", name); err != nil {
		return "", err
	}
	return "server_secrets|" + name, nil
}

func checkAADComponent(field, value string) error {
	if value == "" || len(value) > maxComponentLen {
		return fmt.Errorf("%w: %s is empty or too long", ErrAADComponent, field)
	}
	if strings.ContainsRune(value, '|') || strings.ContainsRune(value, 0) {
		return fmt.Errorf("%w: %s contains a reserved character", ErrAADComponent, field)
	}
	return nil
}

// Seal encrypts plaintext with AES-256-GCM under the KEK and authenticates
// aad. The result is nonce (12 bytes) || ciphertext || tag (16 bytes).
func Seal(kek *KEK, aad string, plaintext []byte) ([]byte, error) {
	return sealWithRand(rand.Reader, kek, aad, plaintext)
}

func sealWithRand(r io.Reader, kek *KEK, aad string, plaintext []byte) ([]byte, error) {
	if kek == nil || kek.isZero() {
		return nil, ErrKEKRequired
	}
	if len(plaintext) == 0 {
		return nil, fmt.Errorf("%w: empty plaintext", ErrEncrypt)
	}
	block, err := aes.NewCipher(kek.key[:])
	if err != nil {
		return nil, ErrEncrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrEncrypt
	}
	nonce := make([]byte, wrapNonceSize)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, fmt.Errorf("%w: nonce: %v", ErrEncrypt, err)
	}
	out := make([]byte, wrapNonceSize, wrapOverhead+len(plaintext))
	copy(out, nonce)
	out = gcm.Seal(out, nonce, plaintext, []byte(aad))
	return out, nil
}

// Open authenticates and decrypts a value produced by Seal with the same KEK
// and aad. Any mismatch fails with ErrDecrypt.
func Open(kek *KEK, aad string, ciphertext []byte) ([]byte, error) {
	if kek == nil || kek.isZero() {
		return nil, ErrKEKRequired
	}
	if len(ciphertext) < wrapOverhead {
		return nil, ErrCiphertext
	}
	block, err := aes.NewCipher(kek.key[:])
	if err != nil {
		return nil, ErrDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecrypt
	}
	nonce := ciphertext[:wrapNonceSize]
	sealed := ciphertext[wrapNonceSize:]
	plaintext, err := gcm.Open(nil, nonce, sealed, []byte(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// WrapServerKey wraps a PKCS#8 private key for storage in server_keys with
// the AAD "purpose|key_id|kek_version".
func WrapServerKey(kek *KEK, purpose, keyID string, kekVersion int64, pkcs8 []byte) ([]byte, error) {
	aad, err := serverKeyAAD(purpose, keyID, kekVersion)
	if err != nil {
		return nil, err
	}
	return Seal(kek, aad, pkcs8)
}

// UnwrapServerKey unwraps server_keys.private_key_enc. The AAD is rebuilt from
// the row's own purpose, key_id and kek_version, so a ciphertext copied into
// another row (or a modified column) does not decrypt.
func UnwrapServerKey(kek *KEK, purpose, keyID string, kekVersion int64, enc []byte) ([]byte, error) {
	aad, err := serverKeyAAD(purpose, keyID, kekVersion)
	if err != nil {
		return nil, err
	}
	return Open(kek, aad, enc)
}

// WrapServerSecret wraps a server secret for storage in server_secrets with
// the AAD "server_secrets|name".
func WrapServerSecret(kek *KEK, name string, secret []byte) ([]byte, error) {
	aad, err := serverSecretAAD(name)
	if err != nil {
		return nil, err
	}
	return Seal(kek, aad, secret)
}

// UnwrapServerSecret unwraps server_secrets.value_enc. The AAD binds the
// ciphertext to the row name.
func UnwrapServerSecret(kek *KEK, name string, enc []byte) ([]byte, error) {
	aad, err := serverSecretAAD(name)
	if err != nil {
		return nil, err
	}
	return Open(kek, aad, enc)
}
