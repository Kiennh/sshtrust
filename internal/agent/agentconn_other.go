//go:build !windows

package agent

import "net"

// dialAgent connects to the unix socket named by SSH_AUTH_SOCK. The server must
// be our own user's or root's (peerIsSelfOrRoot): a socket another user serves
// would receive the signing request and the certificate (R3-04). The check
// runs before anything is sent.
func dialAgent(sock string) (net.Conn, error) {
	network, addr, err := agentTarget(sock, false)
	if err != nil {
		return nil, err
	}
	if network != "unix" {
		return nil, errNoAgent // a named pipe path cannot be dialled off Windows
	}
	conn, err := net.Dial(network, addr)
	if err != nil {
		return nil, err
	}
	if !peerIsSelfOrRoot(conn) {
		conn.Close()
		return nil, untrusted("socket %s is served by another user", addr)
	}
	return conn, nil
}
