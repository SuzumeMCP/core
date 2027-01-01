//go:build windows

package consoleipc

import (
	"errors"
	"net"
)

// The Console socket is a Unix domain socket feature (PR-09); on Windows the
// package still builds but refuses to create a socket and rejects every peer
// (fail-closed). The server itself runs on Unix hosts.

func defaultAllowedUIDs() []uint32 { return nil }

func prepareSocketPath(string) error {
	return errors.New("consoleipc: console socket is not supported on windows")
}

func listenSocket(string) (net.Listener, error) {
	return nil, errors.New("consoleipc: console socket is not supported on windows")
}

func removeSocketIfOurs(string) {}

// InspectSocket reports the socket as unsupported on Windows.
func InspectSocket(path string) SocketInspection {
	out := SocketInspection{Path: path}
	out.Issues = append(out.Issues, "console socket is not supported on windows")
	return out
}
