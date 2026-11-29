package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// A CA that publishes no host_pattern: the client trusts the Host CA for no
// host. A known_hosts file left by an older version (with the "*" fallback) is
// removed, ssh gets no UserKnownHostsFile and no strict checking, and the user
// is told why.
func TestSSHWithoutHostPatternTrustsNoHostCA(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.a.disc, e.a.discDone = &agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c"}, true
	kh := filepath.Join(e.a.dir, "known_hosts")
	if err := os.MkdirAll(e.a.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kh, []byte("@cert-authority * ecdsa-sha2-nistp256 AAAAE2VjZHNh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if _, err := os.Stat(kh); !os.IsNotExist(err) {
		t.Fatalf("known_hosts with '*' survived: %v", err)
	}
	out := e.out.String()
	if strings.Contains(out, "UserKnownHostsFile") || strings.Contains(out, "StrictHostKeyChecking") {
		t.Fatalf("host CA trust still on: %s", out)
	}
	if !strings.Contains(e.errw.String(), "không tin Host CA cho host nào") {
		t.Fatalf("no notice about the missing host_pattern: %s", e.errw)
	}
}

// `cert` with no host_pattern stores no Host CA and says so.
func TestCertWithoutHostPatternStoresNoHostCA(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.a.disc, e.a.discDone = &agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c"}, true
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if _, err := os.Stat(filepath.Join(e.a.dir, "known_hosts")); !os.IsNotExist(err) {
		t.Fatalf("known_hosts written without a host_pattern: %v", err)
	}
	if !strings.Contains(e.errw.String(), "không tin Host CA cho host nào") {
		t.Fatalf("no notice: %s", e.errw)
	}
}

// With the CA's pattern known, `ssh` stores the Host CA for it (the harness
// answer is cached with harnessHostPattern).
func TestSSHWithHostPatternKeepsHostCA(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	b, err := os.ReadFile(filepath.Join(e.a.dir, "known_hosts"))
	// Each element also covers "[host]:port" (see agent knownHostsPattern).
	if err != nil || !strings.HasPrefix(string(b), "@cert-authority *.example.com,[*.example.com]:*,10.0.0.5,[10.0.0.5]:*,10.0.0.6,[10.0.0.6]:* ecdsa-sha2-") {
		t.Fatalf("known_hosts = %q %v", b, err)
	}
	if strings.Contains(e.errw.String(), "không tin Host CA") {
		t.Fatalf("notice printed although the CA publishes a pattern: %s", e.errw)
	}
}

// brokenKnownHosts makes the state's known_hosts unusable in one of the ways of
// R3-01: a symlink to a foreign file, or a directory.
func brokenKnownHosts(t *testing.T, dir, kind string) string {
	t.Helper()
	kh := filepath.Join(dir, "known_hosts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	switch kind {
	case "symlink":
		victim := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(victim, []byte("github.com ssh-ed25519 AAAAOWN\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, kh); err != nil {
			t.Skipf("symlink: %v", err)
		}
	case "directory":
		if err := os.Mkdir(kh, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return kh
}

// A certified host (sshd-1 is in the CA's pattern) must not fall back to TOFU
// when the state's known_hosts is a symlink or a directory: ssh is refused, with
// the cause in Vietnamese, and nothing is executed (R3-01).
func TestSSHRefusesCertifiedHostWhenKnownHostsUnusable(t *testing.T) {
	for _, kind := range []string{"symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			e := newTestEnv(t)
			e.enrollApproved()
			e.seed()
			brokenKnownHosts(t, e.a.dir, kind)
			if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code == 0 {
				t.Fatalf("ssh accepted with unusable known_hosts\nout: %s", e.out)
			}
			if strings.Contains(e.out.String(), "UserKnownHostsFile") || e.execed {
				t.Fatalf("ssh command produced despite refusal: %s", e.out)
			}
			msg := e.errw.String()
			if !strings.Contains(msg, "không dùng được Host CA") || !strings.Contains(msg, "không chuyển sang TOFU") {
				t.Fatalf("message does not name the cause: %s", msg)
			}
		})
	}
}

// sync-config refuses to write a config for a certified host when known_hosts
// is unusable, and does not blame a missing Host CA (R3-01).
func TestSyncConfigReportsUnusableKnownHosts(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	brokenKnownHosts(t, e.a.dir, "symlink")
	if code := e.exec("sync-config"); code == 0 {
		t.Fatalf("sync-config wrote a config for a certified host\nout: %s", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.a.dir, "ssh_config")); !os.IsNotExist(err) {
		t.Fatalf("ssh_config written despite refusal: %v", err)
	}
	msg := e.errw.String() + e.out.String()
	if strings.Contains(msg, "Chưa có host CA") {
		t.Fatalf("misreported as a missing host CA: %s", msg)
	}
	if !strings.Contains(msg, "không dùng được Host CA") {
		t.Fatalf("cause not reported: %s", msg)
	}
}

// For a host the pattern does not cover, an unusable known_hosts is only a
// warning: ssh runs as before, with no Host CA trust.
func TestSSHUncertifiedHostWarnsOnUnusableKnownHosts(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	other := e.addServer("lan-box", "192.168.77.9", 22, "dev", "ubuntu")
	e.addGrant(other, "ubuntu", "kien", nil)
	brokenKnownHosts(t, e.a.dir, "directory")
	if code := e.exec("ssh", "ubuntu@lan-box", "--print"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if !strings.Contains(e.errw.String(), "cảnh báo:") {
		t.Fatalf("no warning: %s", e.errw)
	}
	if strings.Contains(e.out.String(), "UserKnownHostsFile") {
		t.Fatalf("host CA trust on for an uncertified host: %s", e.out)
	}
}

// A foreign known_hosts that is set aside (the .bak name is taken by a
// directory) leaves no Host CA: a certified host is refused rather than TOFU'd.
func TestSSHRefusesWhenHostCAWasSetAside(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	// Issue the cert first, so that ssh below does not re-sign (and re-store the
	// Host CA).
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("cert: exit %d\nerr: %s", code, e.errw)
	}
	e.reset()
	kh := filepath.Join(e.a.dir, "known_hosts")
	if err := os.WriteFile(kh, []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(kh+".bak", 0o700); err != nil {
		t.Fatal(err)
	}
	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code == 0 {
		t.Fatalf("ssh accepted without a Host CA\nout: %s", e.out)
	}
	if !strings.Contains(e.errw.String(), "không dùng được Host CA") {
		t.Fatalf("cause not reported: %s", e.errw)
	}
	if b, err := os.ReadFile(filepath.Join(e.a.dir, "known_hosts.bak.1")); err != nil || string(b) != "hello\n" {
		t.Fatalf("foreign file not kept under a numbered .bak: %q %v", b, err)
	}
}
