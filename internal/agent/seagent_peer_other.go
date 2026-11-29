//go:build !darwin && !linux

package agent

import "net"

// peerIsSelf cannot verify the peer on this system; the 0700 directory and
// 0600 socket are the protection.
func peerIsSelf(net.Conn) bool { return true }

// peerIsSelfOrRoot cannot verify the peer on this system either (see peerIsSelf).
func peerIsSelfOrRoot(net.Conn) bool { return true }
