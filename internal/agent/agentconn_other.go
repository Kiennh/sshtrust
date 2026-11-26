//go:build !windows

package agent

import "net"

// dialAgent connects to the unix socket named by SSH_AUTH_SOCK.
func dialAgent(sock string) (net.Conn, error) {
	network, addr, err := agentTarget(sock, false)
	if err != nil {
		return nil, err
	}
	if network != "unix" {
		return nil, errNoAgent // a named pipe path cannot be dialled off Windows
	}
	return net.Dial(network, addr)
}
