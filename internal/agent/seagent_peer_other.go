//go:build !darwin && !linux

package agent

import "net"

// peerIsSelf and peerIsSelfOrRoot fail closed on systems where the peer uid of
// a unix socket cannot be read here: nothing is accepted from such a socket.
// The 0700 directory and 0600 socket are not enough to tell the owner of a
// socket that another user created in a shared directory (R4-04). Secure
// Enclave keys exist only on darwin, so no in-process agent is served here in
// practice. dialAgent on these systems refuses unix sockets as untrusted.
func peerIsSelf(net.Conn) bool { return false }

func peerIsSelfOrRoot(net.Conn) bool { return false }
