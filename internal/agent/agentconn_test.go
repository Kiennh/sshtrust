package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestAgentTarget(t *testing.T) {
	cases := []struct {
		sock      string
		win       bool
		network   string
		addr      string
		wantNoSet bool
	}{
		{sock: "", win: true, network: "pipe", addr: `\\.\pipe\openssh-ssh-agent`},
		{sock: "", win: false, wantNoSet: true},
		{sock: `\\.\pipe\custom-agent`, win: true, network: "pipe", addr: `\\.\pipe\custom-agent`},
		{sock: `\\.\PIPE\Custom`, win: true, network: "pipe", addr: `\\.\PIPE\Custom`},
		{sock: "/tmp/agent.sock", win: false, network: "unix", addr: "/tmp/agent.sock"},
		{sock: `C:\Users\x\agent.sock`, win: true, network: "unix", addr: `C:\Users\x\agent.sock`},
	}
	for _, c := range cases {
		n, a, err := agentTarget(c.sock, c.win)
		if c.wantNoSet {
			if !errors.Is(err, errNoAgent) {
				t.Errorf("%q win=%v: err = %v, want errNoAgent", c.sock, c.win, err)
			}
			continue
		}
		if err != nil || n != c.network || a != c.addr {
			t.Errorf("%q win=%v: got (%q,%q,%v), want (%q,%q)", c.sock, c.win, n, a, err, c.network, c.addr)
		}
	}
}

// A Windows pipe path must degrade gracefully (cert on disk, not loaded) when
// it cannot be reached, never fail the whole `sshtrust cert` run.
func TestInstallCertUnreachablePipe(t *testing.T) {
	userCA, user := p256(t), p256(t)
	c := &ssh.Certificate{Key: user.PublicKey(), CertType: ssh.UserCert, KeyId: "kien@dev", ValidPrincipals: []string{"x"},
		ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := c.SignCert(rand.Reader, userCA); err != nil {
		t.Fatal(err)
	}
	raw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t.Setenv("SSH_AUTH_SOCK", `\\.\pipe\sshtrust-test-does-not-exist`)
	loaded, err := InstallCert(filepath.Join(t.TempDir(), "id_ecdsa"), raw, c)
	if loaded || err != nil {
		t.Fatalf("loaded=%v err=%v", loaded, err)
	}
}

func TestAgentOwnerAllowed(t *testing.T) {
	const me = "S-1-5-21-111-222-333-1001"
	cases := []struct {
		name, owner, user string
		want              bool
	}{
		{"same user", me, me, true},
		{"same user, case differs", "s-1-5-21-111-222-333-1001", me, true},
		{"LocalSystem (ssh-agent service)", "S-1-5-18", me, true},
		{"another user on the box", "S-1-5-21-111-222-333-1002", me, false},
		{"prefix of my SID is not me", "S-1-5-21-111-222-333-100", me, false},
		{"Administrators group SID", "S-1-5-32-544", me, false},
		{"LocalService is not LocalSystem", "S-1-5-19", me, false},
		{"empty owner", "", me, false},
		{"both empty", "", "", false},
	}
	for _, c := range cases {
		if got := agentOwnerAllowed(c.owner, c.user); got != c.want {
			t.Errorf("%s: agentOwnerAllowed(%q,%q) = %v, want %v", c.name, c.owner, c.user, got, c.want)
		}
	}
}

func TestAgentServiceMatches(t *testing.T) {
	cases := []struct {
		name      string
		running   bool
		svcPID    uint32
		pipePID   uint32
		startName string
		want      bool
	}{
		{"genuine running service", true, 812, 812, "LocalSystem", true},
		{"start name case differs", true, 812, 812, "localsystem", true},
		{"service stopped (attacker runs ssh-agent -d)", false, 0, 4242, "LocalSystem", false},
		{"service stopped, pids happen to be zero", false, 0, 0, "LocalSystem", false},
		{"running service but pipe served by another pid", true, 812, 4242, "LocalSystem", false},
		{"running with pid 0", true, 0, 0, "LocalSystem", false},
		{"service reconfigured to a user account", true, 812, 812, `.\attacker`, false},
		{"LocalService", true, 812, 812, `NT AUTHORITY\LocalService`, false},
		{"empty start name", true, 812, 812, "", false},
	}
	for _, c := range cases {
		if got := agentServiceMatches(c.running, c.svcPID, c.pipePID, c.startName); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestStartedBefore(t *testing.T) {
	dial := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	if !startedBefore(dial.Add(-time.Hour), dial) {
		t.Error("process created long before dialing must pass")
	}
	if !startedBefore(dial, dial) {
		t.Error("equal timestamps must pass")
	}
	if startedBefore(dial.Add(time.Millisecond), dial) {
		t.Error("process created after dialing began must be rejected (recycled PID)")
	}
}

func TestUntrustedAgentHint(t *testing.T) {
	h := UntrustedAgentHint(`C:\Users\a\.sshtrust\id_ecdsa`)
	for _, want := range []string{"ssh -i C:\\Users\\a\\.sshtrust\\id_ecdsa user@host", "id_ecdsa-cert.pub", "SSH_AUTH_SOCK", "xác minh được chủ sở hữu"} {
		if !strings.Contains(h, want) {
			t.Errorf("hint lacks %q:\n%s", want, h)
		}
	}
}

// An untrusted agent must receive nothing and the cert must still reach disk.
func TestInstallCertUntrustedAgentSendsNothing(t *testing.T) {
	userCA, user := p256(t), p256(t)
	c := &ssh.Certificate{Key: user.PublicKey(), CertType: ssh.UserCert, KeyId: "kien@dev", ValidPrincipals: []string{"x"},
		ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := c.SignCert(rand.Reader, userCA); err != nil {
		t.Fatal(err)
	}
	raw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	old := dialAgentFn
	t.Cleanup(func() { dialAgentFn = old })
	dialAgentFn = func(string) (net.Conn, error) {
		return nil, untrusted("không đọc được chủ sở hữu tiến trình 4242: Access is denied")
	}
	t.Setenv("SSH_AUTH_SOCK", `\\.\pipe\openssh-ssh-agent`)

	keyPath := filepath.Join(t.TempDir(), "id_ecdsa")
	loaded, err := InstallCert(keyPath, raw, c)
	if loaded || !errors.Is(err, ErrUntrustedAgent) {
		t.Fatalf("loaded=%v err=%v, want not loaded + ErrUntrustedAgent", loaded, err)
	}
	for _, want := range []string{"không xác minh được chủ sở hữu ssh-agent", "tiến trình 4242"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if _, statErr := os.Stat(keyPath + "-cert.pub"); statErr != nil {
		t.Fatalf("cert file must still be written: %v", statErr)
	}
}
