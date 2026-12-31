//go:build !unix

package crypto

import "os"

// checkKEKFileMode is a no-op on platforms without Unix permission bits
// (Windows): only file existence, regular-file type and the 32-byte length are
// enforced there.
func checkKEKFileMode(os.FileInfo) error { return nil }

// chmodKEKFile is a no-op on platforms without Unix permission bits. The file
// was created with mode 0600 through os.OpenFile; Windows only honours the
// read-only attribute.
func chmodKEKFile(*os.File) error { return nil }
