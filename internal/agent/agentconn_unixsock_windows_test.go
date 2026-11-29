package agent

import (
	"errors"
	"testing"
)

// A unix socket in SSH_AUTH_SOCK is never dialled on Windows: its owner cannot
// be verified (R4-02). The check runs before any connection, so no listener is
// needed. Not run on the CI of the other platforms (build tag windows).
func TestDialAgentRefusesUnixSocketOnWindows(t *testing.T) {
	for _, sock := range []string{`C:\Users\Public\agent.sock`, `C:/tmp/ssh/agent.sock`} {
		_, err := dialAgent(sock)
		if !errors.Is(err, ErrUntrustedAgent) {
			t.Fatalf("dialAgent(%q) err = %v, want ErrUntrustedAgent", sock, err)
		}
	}
}
