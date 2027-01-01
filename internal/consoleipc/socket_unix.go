//go:build !windows

package consoleipc

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// umaskMu serialises the temporary umask change around socket creation so two
// servers (or tests) cannot interleave it.
var umaskMu sync.Mutex

// currentEUID returns the effective UID of this process as a uint32 after an
// explicit upper-bound check (uid_t is 32-bit). An out-of-range value cannot
// occur for a real uid_t and maps to 0xffffffff, which never grants root.
func currentEUID() uint32 {
	euid := os.Geteuid()
	if euid < 0 || euid > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(euid)
}

// defaultAllowedUIDs is the SO_PEERCRED policy: the service OS user (the
// current process EUID, normally suzumemcp) and root (uid 0).
func defaultAllowedUIDs() []uint32 {
	return []uint32{currentEUID(), 0}
}

// prepareSocketPath validates the socket directory (creating it with mode
// 0750 when missing) and removes a stale socket after confirming that it is a
// socket owned by the current process. Symbolic links and non-socket files are
// never followed or removed.
func prepareSocketPath(path string) error {
	if err := ensureSocketDir(filepath.Dir(path)); err != nil {
		return err
	}
	return removeExistingSocket(path)
}

func ensureSocketDir(dir string) error {
	euid := currentEUID()
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if merr := os.MkdirAll(dir, DirMode); merr != nil {
			return fmt.Errorf("consoleipc: create socket directory: %w", merr)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("consoleipc: stat socket directory: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("consoleipc: stat socket directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("consoleipc: socket directory must not be a symbolic link")
	}
	if !info.IsDir() {
		return errors.New("consoleipc: socket directory path is not a directory")
	}
	uid, ok := fileOwnerUID(info)
	if !ok {
		return errors.New("consoleipc: socket directory owner could not be determined")
	}
	if uid != euid && euid != 0 {
		return fmt.Errorf("consoleipc: socket directory is owned by uid %d, not the service user", uid)
	}
	if info.Mode().Perm() != DirMode {
		if cerr := os.Chmod(dir, DirMode); cerr != nil {
			return fmt.Errorf("consoleipc: set socket directory mode: %w", cerr)
		}
	}
	return nil
}

func removeExistingSocket(path string) error {
	euid := currentEUID()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("consoleipc: stat console socket path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("consoleipc: console socket path must not be a symbolic link")
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("consoleipc: console socket path exists and is not a socket")
	}
	uid, ok := fileOwnerUID(info)
	if !ok || uid != euid {
		return errors.New("consoleipc: existing console socket is owned by another user")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("consoleipc: remove stale console socket: %w", err)
	}
	return nil
}

// listenSocket binds the Unix domain socket with a restrictive umask so the
// socket is created 0600 from the first instant, then re-checks the mode and
// owner on disk.
func listenSocket(path string) (net.Listener, error) {
	umaskMu.Lock()
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("consoleipc: listen on console socket: %w", err)
	}
	fail := func(e error) (net.Listener, error) {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, e
	}
	if err := os.Chmod(path, SocketMode); err != nil {
		return fail(fmt.Errorf("consoleipc: set console socket mode: %w", err))
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fail(fmt.Errorf("consoleipc: stat console socket: %w", err))
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return fail(errors.New("consoleipc: console socket path is not a socket"))
	}
	uid, ok := fileOwnerUID(info)
	if !ok || uid != currentEUID() {
		return fail(errors.New("consoleipc: console socket owner is not the service user"))
	}
	if info.Mode().Perm() != SocketMode {
		return fail(errors.New("consoleipc: console socket mode is not 0600"))
	}
	return ln, nil
}

// removeSocketIfOurs removes path only when it is a socket owned by the
// current process (never a symlink or another user's file).
func removeSocketIfOurs(path string) {
	euid := currentEUID()
	info, err := os.Lstat(path)
	if err != nil {
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return
	}
	uid, ok := fileOwnerUID(info)
	if !ok || uid != euid {
		return
	}
	_ = os.Remove(path)
}

func fileOwnerUID(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// InspectSocket checks the socket and its directory for `suzumemcp doctor`:
// the directory must be a real directory (not a symlink) with mode 0750 and
// the socket a real socket (not a symlink) with mode 0600, both owned by the
// current process EUID. A missing socket is not an issue (the service may be
// stopped); Issues lists every deviation that is present.
func InspectSocket(path string) SocketInspection {
	out := SocketInspection{Path: path, Dir: filepath.Dir(path)}
	if err := validateSocketPath(path); err != nil {
		out.Issues = append(out.Issues, err.Error())
		return out
	}
	euid := currentEUID()

	if info, err := os.Lstat(out.Dir); errors.Is(err, os.ErrNotExist) {
		out.DirPresent = false
	} else if err != nil {
		out.Issues = append(out.Issues, "socket directory cannot be inspected")
	} else {
		out.DirPresent = true
		out.DirMode = info.Mode().Perm()
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			out.Issues = append(out.Issues, "socket directory is a symbolic link")
		case !info.IsDir():
			out.Issues = append(out.Issues, "socket directory path is not a directory")
		default:
			if uid, ok := fileOwnerUID(info); ok {
				out.DirUID = uid
				if uid != euid {
					out.Issues = append(out.Issues, fmt.Sprintf("socket directory owner uid is %d, want %d", uid, euid))
				}
			}
			if out.DirMode != DirMode {
				out.Issues = append(out.Issues, fmt.Sprintf("socket directory mode is %04o, want 0750", uint32(out.DirMode)))
			}
		}
	}

	if info, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		out.Present = false
	} else if err != nil {
		out.Issues = append(out.Issues, "console socket cannot be inspected")
	} else {
		out.Present = true
		out.SocketMode = info.Mode().Perm()
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			out.Issues = append(out.Issues, "console socket path is a symbolic link")
		case info.Mode()&os.ModeSocket == 0:
			out.Issues = append(out.Issues, "console socket path is not a socket")
		default:
			if uid, ok := fileOwnerUID(info); ok {
				out.OwnerUID = uid
				if uid != euid {
					out.Issues = append(out.Issues, fmt.Sprintf("console socket owner uid is %d, want %d", uid, euid))
				}
			}
			if out.SocketMode != SocketMode {
				out.Issues = append(out.Issues, fmt.Sprintf("console socket mode is %04o, want 0600", uint32(out.SocketMode)))
			}
		}
	}
	return out
}
