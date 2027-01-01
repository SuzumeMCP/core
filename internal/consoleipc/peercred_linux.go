//go:build linux

package consoleipc

import (
	"errors"
	"math"
	"net"
	"syscall"
)

var errInvalidFD = errors.New("consoleipc: invalid connection file descriptor")

// platformPeerUID reads the peer UID of an accepted Unix domain socket
// connection with SO_PEERCRED. The kernel fills the credentials at connect
// time, so a peer cannot forge them.
func platformPeerUID(conn net.Conn) (uint32, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("consoleipc: not a unix domain socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		uid  uint32
		gerr error
	)
	if cerr := raw.Control(func(fd uintptr) {
		// Guard the uintptr -> int narrowing before the syscall so the
		// conversion can never overflow.
		if fd > uintptr(math.MaxInt) {
			gerr = errInvalidFD
			return
		}
		cred, cerr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if cerr != nil {
			gerr = cerr
			return
		}
		uid = cred.Uid
	}); cerr != nil {
		return 0, cerr
	}
	if gerr != nil {
		return 0, gerr
	}
	return uid, nil
}
