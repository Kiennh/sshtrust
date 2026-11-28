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
