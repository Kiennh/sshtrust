//go:build linux

package agent

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// peerIsSelf reports whether the process on the other end of a unix socket
// runs as our user (SO_PEERCRED).
func peerIsSelf(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var uid uint32
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		u, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil {
			gerr = e
			return
		}
		uid = u.Uid
	}); err != nil || gerr != nil {
		return false
	}
	return int(uid) == os.Geteuid()
}
