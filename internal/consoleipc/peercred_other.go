//go:build !linux

package consoleipc

import (
	"errors"
	"net"
)

// platformPeerUID has no SO_PEERCRED outside Linux in this build; returning an
// error makes the server reject the connection (fail-closed).
func platformPeerUID(net.Conn) (uint32, error) {
	return 0, errors.New("consoleipc: SO_PEERCRED is only available on Linux")
}
