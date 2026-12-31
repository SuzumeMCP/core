package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// KEKSize is the master key (KEK) length in bytes: AES-256 needs a 32-byte key.
	KEKSize = 32

	// CredentialsDirEnv is the environment variable systemd sets to the
	// directory holding service credentials (systemd.exec(5), LoadCredential=).
	CredentialsDirEnv = "CREDENTIALS_DIRECTORY"
	// MasterKeyCredentialName is the systemd credential name expected inside
	// CREDENTIALS_DIRECTORY. The unit should load it with
	// LoadCredentialEncrypted=suzumemcp.master.key:/etc/suzumemcp/master.key
	// (or LoadCredential= for a plain file).
	MasterKeyCredentialName = "suzumemcp.master.key"
)

// KEKSource says where a KEK was loaded from.
type KEKSource string

const (
	// SourceFile is the master key file (master_key_path, mode 0600).
	SourceFile KEKSource = "file"
	// SourceSystemdCredential is $CREDENTIALS_DIRECTORY/suzumemcp.master.key.
	SourceSystemdCredential KEKSource = "systemd-credential"
)

// KEK loading failures. None of them ever carries key bytes.
var (
	// ErrKEKNotFound means the master key file (or credential) does not exist.
	// LoadKEK never creates one; only LoadOrCreateKEK (suzumemcp init) does.
	ErrKEKNotFound = errors.New("crypto: master key (KEK) not found")
	// ErrKEKNotRegular means the master key path is not a regular file
	// (a directory, device or symbolic link is refused).
	ErrKEKNotRegular = errors.New("crypto: master key is not a regular file")
	// ErrKEKPermissions means the master key file grants group or other access.
	ErrKEKPermissions = errors.New("crypto: master key permissions are too broad (mode 0600 required)")
	// ErrKEKSize means the master key is not exactly KEKSize bytes.
	ErrKEKSize = errors.New("crypto: master key must be exactly 32 bytes")
	// ErrKEKPath means the configured master key path is empty or not absolute.
	ErrKEKPath = errors.New("crypto: master key path must be an absolute path")
	// ErrKEKRequired means an operation needing a KEK was called without one.
	ErrKEKRequired = errors.New("crypto: KEK is required")
)

// KEK is the key-encryption key that wraps server private keys and server
// secrets stored in the database. Its bytes never leave this package except
// to the AES-GCM primitive; formatting a KEK always yields a redacted marker.
type KEK struct {
	key    [KEKSize]byte
	source KEKSource
}

// Source reports where the KEK was loaded from.
func (k *KEK) Source() KEKSource {
	if k == nil {
		return ""
	}
	return k.source
}

// Zero overwrites the KEK bytes. It is safe to call on a nil KEK.
func (k *KEK) Zero() {
	if k == nil {
		return
	}
	clear(k.key[:])
}

// String implements fmt.Stringer without exposing key material.
func (k *KEK) String() string { return "crypto.KEK([REDACTED])" }

// GoString implements fmt.GoStringer without exposing key material.
func (k *KEK) GoString() string { return "crypto.KEK([REDACTED])" }

// Format implements fmt.Formatter so every verb (including %+v and %#v)
// prints the redacted marker instead of the key bytes.
func (k *KEK) Format(s fmt.State, verb rune) {
	switch verb {
	case 'v', 's', 'q', 'x', 'X':
		io.WriteString(s, "crypto.KEK([REDACTED])")
	default:
		fmt.Fprintf(s, "%%!%c(crypto.KEK=[REDACTED])", verb)
	}
}

// isZero reports whether the KEK has no key material (nil or all zero bytes).
func (k *KEK) isZero() bool {
	if k == nil {
		return true
	}
	var acc byte
	for i := range k.key {
		acc |= k.key[i]
	}
	return acc == 0
}

// KEKOptions configures KEK loading.
type KEKOptions struct {
	// Path is the master key file path (config master_key_path).
	Path string
	// LookupEnv is the environment lookup used to detect systemd's
	// CREDENTIALS_DIRECTORY. nil means os.LookupEnv.
	LookupEnv func(string) (string, bool)
}

func (o KEKOptions) lookupEnv(name string) (string, bool) {
	if o.LookupEnv != nil {
		return o.LookupEnv(name)
	}
	return os.LookupEnv(name)
}

// credentialDir returns the systemd credentials directory when the process is
// running under systemd with LoadCredential=/LoadCredentialEncrypted=.
func (o KEKOptions) credentialDir() (string, bool) {
	dir, ok := o.lookupEnv(CredentialsDirEnv)
	if !ok {
		return "", false
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", false
	}
	return dir, true
}

// LoadKEK loads the master key without ever creating or modifying one.
//
// When CREDENTIALS_DIRECTORY is set (systemd credential), the key is read from
// $CREDENTIALS_DIRECTORY/suzumemcp.master.key. Otherwise it is read from
// KEKOptions.Path. Either way the source must be a regular file holding
// exactly 32 bytes and, on Unix, must not grant group or other permissions
// (mode 0600 or stricter).
func LoadKEK(opts KEKOptions) (*KEK, error) {
	if dir, ok := opts.credentialDir(); ok {
		path, err := joinCredentialPath(dir, MasterKeyCredentialName)
		if err != nil {
			return nil, err
		}
		return loadKEKFile(path, SourceSystemdCredential)
	}
	return loadKEKFile(opts.Path, SourceFile)
}

// LoadOrCreateKEK loads the master key like LoadKEK, and when the key file
// (not a systemd credential) does not exist yet it creates it with 32 bytes
// from the OS CSPRNG in a new 0600 file. It is the explicit one-time helper
// for `suzumemcp init`; `serve` and `migrate` use LoadKEK and never create a
// master key. The created flag reports whether a new key file was written.
//
// An existing file is never modified: a file with wrong size or too-broad
// permissions is rejected with an error.
func LoadOrCreateKEK(opts KEKOptions) (*KEK, bool, error) {
	if dir, ok := opts.credentialDir(); ok {
		path, err := joinCredentialPath(dir, MasterKeyCredentialName)
		if err != nil {
			return nil, false, err
		}
		k, err := loadKEKFile(path, SourceSystemdCredential)
		return k, false, err
	}
	clean, err := cleanKEKPath(opts.Path)
	if err != nil {
		return nil, false, err
	}
	if _, err := os.Lstat(clean); err == nil {
		k, lerr := loadKEKFile(clean, SourceFile)
		return k, false, lerr
	} else if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("crypto: stat master key %s: %w", clean, err)
	}
	k, err := createKEKFile(clean)
	if err != nil {
		if os.IsExist(err) {
			// Another process created the file first: load it instead of
			// replacing it.
			k2, lerr := loadKEKFile(clean, SourceFile)
			return k2, false, lerr
		}
		return nil, false, err
	}
	return k, true, nil
}

// joinCredentialPath builds the credential file path from the directory systemd
// provides and a fixed credential name.
func joinCredentialPath(dir, name string) (string, error) {
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) || strings.ContainsRune(clean, 0) {
		return "", fmt.Errorf("%w: %s", ErrKEKPath, CredentialsDirEnv)
	}
	return filepath.Join(clean, name), nil
}

// cleanKEKPath validates and normalises a master key path.
func cleanKEKPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
		return "", ErrKEKPath
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("%w: %s", ErrKEKPath, clean)
	}
	return clean, nil
}

// loadKEKFile reads a master key from a regular file. It never creates one.
func loadKEKFile(path string, source KEKSource) (*KEK, error) {
	clean, err := cleanKEKPath(path)
	if err != nil {
		return nil, err
	}
	before, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrKEKNotFound, clean)
		}
		return nil, fmt.Errorf("crypto: stat master key %s: %w", clean, err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrKEKNotRegular, clean)
	}
	if err := checkKEKFileMode(before); err != nil {
		return nil, fmt.Errorf("%w: %s", err, clean)
	}
	f, err := os.Open(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrKEKNotFound, clean)
		}
		return nil, fmt.Errorf("crypto: open master key %s: %w", clean, err)
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("crypto: stat master key %s: %w", clean, err)
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, fmt.Errorf("%w: %s", ErrKEKNotRegular, clean)
	}
	if err := checkKEKFileMode(after); err != nil {
		return nil, fmt.Errorf("%w: %s", err, clean)
	}
	// Read at most one byte more than a valid key so a huge file cannot
	// exhaust memory.
	buf, err := io.ReadAll(io.LimitReader(f, KEKSize+1))
	if err != nil {
		return nil, fmt.Errorf("crypto: read master key %s: %w", clean, err)
	}
	defer clear(buf)
	if len(buf) != KEKSize {
		return nil, fmt.Errorf("%w: %s", ErrKEKSize, clean)
	}
	k := &KEK{source: source}
	copy(k.key[:], buf)
	return k, nil
}

// createKEKFile writes a fresh random KEK to a new 0600 file. It refuses to
// overwrite an existing file (O_EXCL).
func createKEKFile(clean string) (*KEK, error) {
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("crypto: create master key directory %s: %w", dir, err)
	}
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(clean)
		}
	}()
	k := &KEK{source: SourceFile}
	if _, err := io.ReadFull(rand.Reader, k.key[:]); err != nil {
		k.Zero()
		return nil, fmt.Errorf("crypto: generate master key: %w", err)
	}
	buf := make([]byte, KEKSize)
	copy(buf, k.key[:])
	_, werr := f.Write(buf)
	clear(buf)
	if werr != nil {
		k.Zero()
		return nil, fmt.Errorf("crypto: write master key %s: %w", clean, werr)
	}
	if err := chmodKEKFile(f); err != nil {
		k.Zero()
		return nil, fmt.Errorf("crypto: set master key permissions %s: %w", clean, err)
	}
	if err := f.Sync(); err != nil {
		k.Zero()
		return nil, fmt.Errorf("crypto: sync master key %s: %w", clean, err)
	}
	if err := f.Close(); err != nil {
		k.Zero()
		return nil, fmt.Errorf("crypto: close master key %s: %w", clean, err)
	}
	ok = true
	return k, nil
}
