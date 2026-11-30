package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/server"
	"golang.org/x/crypto/ssh"
)

// Tests for R4-01: a certified host (sshd-1 is in the CA's pattern) must never
// fall back to TOFU because the Host CA file is missing. The CA's answer is
// recorded in host_ca.json, so a vanished known_hosts is told apart from a CA
// that has no Host CA.

// sshOnce runs `ssh ubuntu@sshd-1 --print` and returns the exit code.
func sshOnce(e *testEnv) int {
	e.reset()
	return e.exec("ssh", "ubuntu@sshd-1", "--print")
}

// restartApp simulates a new process: nothing from earlier runs is kept in
// memory, the CA's answer comes from the cache files only.
func restartApp(e *testEnv) {
	e.a.disc, e.a.discDone, e.a.priorDisc = nil, false, nil
}

// pinsHostCA reports whether the ssh command on out verifies host certificates
// with our known_hosts and refuses unknown keys.
func pinsHostCA(e *testEnv) bool {
	return strings.Contains(e.out.String(), "UserKnownHostsFile=") && strings.Contains(e.out.String(), "StrictHostKeyChecking=yes")
}

func knownHostsFile(e *testEnv) string { return filepath.Join(e.a.dir, "known_hosts") }

// First run learns the Host CA; the file is then deleted by hand. The second
// run asks the CA again and pins the host again, instead of TOFU.
func TestHostCARelearnedAfterKnownHostsDeleted(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if err := os.Remove(knownHostsFile(e)); err != nil {
		t.Fatal(err)
	}
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 2: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs == signs {
		t.Fatal("run 2 did not ask the CA for a certificate, so no Host CA was learned")
	}
	if !pinsHostCA(e) {
		t.Fatalf("run 2 without strict Host CA check (TOFU): %s", e.out)
	}
	if b, err := os.ReadFile(knownHostsFile(e)); err != nil || !strings.HasPrefix(string(b), "@cert-authority ") {
		t.Fatalf("known_hosts not restored: %q %v", b, err)
	}
}

// Two runs in a row where the second finds the file gone. The first run set a
// foreign known_hosts aside and refuses (R3-01); the second must re-learn the
// Host CA, not TOFU the certified host (the case of review R4-01).
func TestHostCAForeignFileSetAsideThenRerun(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("cert: exit %d\nerr: %s", code, e.errw)
	}
	if err := os.WriteFile(knownHostsFile(e), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := sshOnce(e); code == 0 {
		t.Fatalf("run 1 accepted a set-aside Host CA\nout: %s", e.out)
	}
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 2: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if !pinsHostCA(e) {
		t.Fatalf("run 2 TOFU'd the certified host: %s", e.out)
	}
	if b, err := os.ReadFile(filepath.Join(e.a.dir, "known_hosts.bak")); err != nil || string(b) != "hello\n" {
		t.Fatalf("foreign file not kept: %q %v", b, err)
	}
}

// The file vanished and the CA cannot be asked: the certified host is refused,
// with the command that fixes it, and nothing runs.
func TestHostCAVanishedAndCAUnreachableRefuses(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if err := os.Remove(knownHostsFile(e)); err != nil {
		t.Fatal(err)
	}
	e.api.Close()
	e.reset()
	if code := sshOnce(e); code == 0 {
		t.Fatalf("certified host connected without its Host CA\nout: %s", e.out)
	}
	if e.execed || strings.Contains(e.out.String(), "StrictHostKeyChecking") || strings.Contains(e.out.String(), "UserKnownHostsFile") {
		t.Fatalf("ssh produced despite the refusal: %s", e.out)
	}
	msg := e.errw.String()
	if !strings.Contains(msg, "không chuyển sang TOFU") || !strings.Contains(msg, "sshtrust cert -s sshd-1") {
		t.Fatalf("message does not name the fix: %s", msg)
	}
	if strings.Contains(msg, "sshtrust login") {
		t.Fatalf("message points to login, which does not fetch the Host CA: %s", msg)
	}
}

// The file vanished and the CA answers but refuses (step-up MFA): the host is
// refused, the message names the MFA step, and it does not claim the CA is
// unreachable.
func TestHostCAVanishedAndCARequiresMFARefuses(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if err := os.Remove(knownHostsFile(e)); err != nil {
		t.Fatal(err)
	}
	e.reset()
	e.a.sign = func(context.Context, string, []string) (*api.SignResponse, *ssh.Certificate, error) {
		return nil, nil, &agent.HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: 403, StatusText: "403 Forbidden", Message: "policy: step-up MFA required for requested principals"}
	}
	os.RemoveAll(filepath.Join(e.a.dir, "certs"))
	if code := sshOnce(e); code == 0 || e.execed {
		t.Fatalf("certified host connected without its Host CA\nout: %s", e.out)
	}
	msg := e.errw.String()
	if !strings.Contains(msg, "không chuyển sang TOFU") || !strings.Contains(msg, "sshtrust login") {
		t.Fatalf("message does not name the MFA step: %s", msg)
	}
	if strings.Contains(msg, "khi CA truy cập được") {
		t.Fatalf("message says the CA is unreachable though it answered: %s", msg)
	}
}

// discovery.json is removed and the CA is down, while the certificate is still
// valid. The host pattern comes from the Host CA record, so the certified host
// keeps its strict check.
func TestHostCAPatternFromRecordWhenDiscoveryGone(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if err := os.Remove(filepath.Join(e.a.dir, "discovery.json")); err != nil {
		t.Fatal(err)
	}
	e.api.Close()
	restartApp(e)
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 2: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs != signs {
		t.Fatal("a certificate was asked although the valid one covers the connection")
	}
	if !pinsHostCA(e) {
		t.Fatalf("certified host lost its strict check: %s", e.out)
	}
}

// The file vanished, the record says the CA has a Host CA, and the CA is down:
// the connection is refused even though discovery is gone too.
func TestHostCAMissingWithDiscoveryAndCAGoneRefuses(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if err := os.Remove(knownHostsFile(e)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.a.dir, "discovery.json")); err != nil {
		t.Fatal(err)
	}
	e.api.Close()
	restartApp(e)
	if code := sshOnce(e); code == 0 {
		t.Fatalf("connected without the Host CA\nout: %s", e.out)
	}
	if e.execed || strings.Contains(e.out.String(), "StrictHostKeyChecking") {
		t.Fatalf("ssh produced despite the refusal: %s", e.out)
	}
}

// syncKnownHosts fails (the state dir is ~/.ssh, where sshtrust never writes):
// the certified host is refused, not connected without a Host CA.
func TestHostCASyncFailureRefusesCertifiedHost(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	home := os.Getenv("HOME")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.a.dir = sshDir
	restartApp(e)
	if code := sshOnce(e); code == 0 {
		t.Fatalf("connected although the Host CA could not be stored\nout: %s", e.out)
	}
	if e.execed {
		t.Fatal("ssh ran without a stored Host CA")
	}
	if _, err := os.Stat(filepath.Join(sshDir, "known_hosts")); !os.IsNotExist(err) {
		t.Fatalf("sshtrust wrote known_hosts in ~/.ssh: %v", err)
	}
	if !strings.Contains(e.errw.String(), "không chuyển sang TOFU") {
		t.Fatalf("cause not reported: %s", e.errw)
	}
}

// A CA that really has no Host CA: the record says so, the connection goes
// ahead with a clear warning, and the CA is not asked again for each run.
func TestHostCANoHostCAOnCAWarnsOnce(t *testing.T) {
	e := newTestEnvWith(t, func(s *server.Server) { s.HostCA = nil })
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if !strings.Contains(e.errw.String(), "CA không có Host CA") {
		t.Fatalf("no warning about the missing Host CA: %s", e.errw)
	}
	if pinsHostCA(e) {
		t.Fatalf("strict check without any Host CA: %s", e.out)
	}
	st := agent.LoadHostCAState(e.a.dir)
	if st == nil || st.HasHostCA {
		t.Fatalf("record = %+v, want HasHostCA=false", st)
	}
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 2: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs != signs {
		t.Fatal("run 2 asked the CA again although the record says it has no Host CA")
	}
	if !strings.Contains(e.errw.String(), "CA không có Host CA") {
		t.Fatalf("run 2 without the warning: %s", e.errw)
	}
}

// sync-config refuses to write a config for a certified host while the CA may
// hold a Host CA (no record yet), and says how to get it.
func TestSyncConfigRefusesWhenHostCAMayExist(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("sync-config"); code == 0 {
		t.Fatalf("sync-config wrote a config for a certified host without a Host CA\nout: %s", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.a.dir, "ssh_config")); !os.IsNotExist(err) {
		t.Fatalf("ssh_config written despite the refusal: %v", err)
	}
	if !strings.Contains(e.errw.String()+e.out.String(), "sshtrust cert -s") {
		t.Fatalf("no command to fix it: %s%s", e.errw, e.out)
	}
}

// After the CA answered without a Host CA, sync-config writes the config with
// a warning instead of refusing.
func TestSyncConfigWritesWhenCAHasNoHostCA(t *testing.T) {
	e := newTestEnvWith(t, func(s *server.Server) { s.HostCA = nil })
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("ssh: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	e.reset()
	if code := e.exec("sync-config"); code != 0 {
		t.Fatalf("sync-config: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if !strings.Contains(e.errw.String(), "CA không có Host CA") {
		t.Fatalf("no warning: %s", e.errw)
	}
}

// Without a discovery answer, a cached record, or a CA that answers, the host
// pattern is unknown: nothing is connected, rather than a host the CA may
// certify being TOFU'd (R4-01).
func TestSSHRefusesWhenHostPatternUnknown(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	// Nothing is left that names the CA's pattern: discovery and the Host CA
	// record are gone, and the CA cannot be asked. The cert is still valid.
	if err := os.Remove(filepath.Join(e.a.dir, "discovery.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.a.dir, "host_ca.json")); err != nil {
		t.Fatal(err)
	}
	e.api.Close()
	restartApp(e)
	if code := sshOnce(e); code == 0 {
		t.Fatalf("connected with an unknown host pattern\nout: %s", e.out)
	}
	if e.execed || !strings.Contains(e.errw.String(), "không biết host_pattern") {
		t.Fatalf("execed=%v err: %s", e.execed, e.errw)
	}
}
