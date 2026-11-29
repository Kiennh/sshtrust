//go:build !windows

package agent

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// On a system where the peer uid cannot be read, dialAgent refuses every unix
// socket (R4-04): nothing is sent to a socket whose owner is unknown.
func TestDialAgentRefusesWhenPeerUnverifiable(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		t.Skip("peer uid is readable here")
	}
	dir, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix socket: %v", err)
	}
	defer ln.Close()
	go func() { _, _ = ln.Accept() }()
	if _, err := dialAgent(sock); !errors.Is(err, ErrUntrustedAgent) {
		t.Fatalf("err = %v, want ErrUntrustedAgent", err)
	}
}

// peerOwnerAllowed: the agent we dial must be served by our uid or by root.
func TestPeerOwnerAllowed(t *testing.T) {
	const me = 501
	cases := []struct {
		name string
		uid  uint32
		want bool
	}{
		{"same user", me, true},
		{"root", 0, true},
		{"another user", 502, false},
		{"nobody", 65534, false},
	}
	for _, c := range cases {
		if got := peerOwnerAllowed(c.uid, me); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if !peerOwnerAllowed(0, 0) {
		t.Error("root running sshtrust is refused")
	}
}

// dialAgent reaches a socket served by our own process (the case of a user's
// ssh-agent, launchd or forwarded, which runs as the user). The peer uid of the
// accepted connection is ours.
func TestDialAgentAcceptsOwnSocket(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("the peer uid of a unix socket is not readable on this OS: dialAgent refuses (R4-04)")
	}
	dir, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix socket: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	conn, err := dialAgent(sock)
	if err != nil {
		t.Fatalf("dialAgent refused our own socket: %v", err)
	}
	defer conn.Close()
	srv := <-accepted
	defer srv.Close()
	if !peerIsSelfOrRoot(conn) {
		t.Fatal("peer of our own socket not accepted")
	}
}

// The check runs before anything is sent: a refused peer surfaces as
// ErrUntrustedAgent. The peer owner cannot be changed in a test, so this checks
// the mapping from the rule to the error the caller sees.
func TestUntrustedAgentErrorFromPeerRule(t *testing.T) {
	err := untrusted("socket %s is served by another user", "/tmp/x.sock")
	if !errors.Is(err, ErrUntrustedAgent) {
		t.Fatalf("untrusted error does not match ErrUntrustedAgent: %v", err)
	}
}

// A socket path that nothing listens on is a plain dial error, not a trust
// failure: InstallCert then treats it as "no agent".
func TestDialAgentNoListenerIsNotUntrusted(t *testing.T) {
	dir, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_, err = dialAgent(filepath.Join(dir, "none.sock"))
	if err == nil || errors.Is(err, ErrUntrustedAgent) {
		t.Fatalf("err = %v", err)
	}
}
