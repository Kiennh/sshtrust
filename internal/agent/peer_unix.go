//go:build darwin || linux

package agent

import (
	"net"
	"os"
)

// peerIsSelf reports whether the process on the other end of a unix socket runs
// as our user (the in-process agent serves only its own user).
func peerIsSelf(c net.Conn) bool {
	uid, ok := peerUID(c)
	return ok && int(uid) == os.Geteuid()
}

// peerIsSelfOrRoot is the rule for an ssh-agent we dial (SSH_AUTH_SOCK): the
// socket must be served by our user or by root. The socket path is user
// controlled, so a socket served by someone else is refused before any key is
// sent to it (R3-04).
func peerIsSelfOrRoot(c net.Conn) bool {
	uid, ok := peerUID(c)
	return ok && peerOwnerAllowed(uid, uint32(os.Geteuid()))
}
