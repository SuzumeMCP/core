//go:build unix

package crypto

import "os"

// checkKEKFileMode enforces mode 0600 (or stricter) on Unix: no group or
// other permission bits may be set.
func checkKEKFileMode(fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return ErrKEKPermissions
	}
	return nil
}

// chmodKEKFile tightens a newly created master key file to 0600 regardless of
// the process umask.
func chmodKEKFile(f *os.File) error {
	return f.Chmod(0o600)
}
