package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/agent/sefake"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// TestMain lets this test binary double as the `sshtrust-se` helper (see
// package sefake) when SSHTRUST_FAKE_SE=1.
func TestMain(m *testing.M) {
	if os.Getenv("SSHTRUST_FAKE_SE") == "1" {
		os.Exit(sefake.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// newSEEnv is newTestEnv with the fake helper installed and the macOS gate
// open, so `enroll` picks a "Secure Enclave" key. The returned path logs every
// helper invocation.
func newSEEnv(t *testing.T) (*testEnv, string) {
	t.Helper()
	e := newTestEnv(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logf := filepath.Join(t.TempDir(), "se.log")
	t.Setenv("SSHTRUST_FAKE_SE", "1")
	t.Setenv("SSHTRUST_FAKE_SE_LOG", logf)
	t.Setenv(agent.SEHelperEnv, exe)
	t.Setenv(agent.KeyProtectionEnv, "")
	t.Setenv("SSHTRUST_FAKE_SE_AVAILABLE", "")
	t.Cleanup(agent.SetSEEligibleForTest(true))
	return e, logf
}

func readLog(p string) string { b, _ := os.ReadFile(p); return string(b) }

func savedConfig(t *testing.T, dir string) clientConfig {
	t.Helper()
	var c clientConfig
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// enrollSE enrolls through the CLI and activates the device the way the admin
// portal would.
func (e *testEnv) enrollSE() {
	e.t.Helper()
	if code := e.exec("enroll", "--name", "mac-se"); code != 0 {
		e.t.Fatalf("enroll: %d\n%s\n%s", code, e.out, e.errw)
	}
	if err := e.store.SetDeviceStatus(context.Background(), e.a.cfg.DeviceID, registry.StatusActive); err != nil {
		e.t.Fatal(err)
	}
	e.reset()
}

func TestEnrollUsesSecureEnclaveWhenAvailable(t *testing.T) {
	e, logf := newSEEnv(t)
	if code := e.exec("enroll", "--name", "mac-se"); code != 0 {
		t.Fatalf("%d\n%s\n%s", code, e.out, e.errw)
	}
	if e.errw.Len() != 0 {
		t.Errorf("no notice expected when the Secure Enclave is used: %s", e.errw)
	}
	if !strings.Contains(e.out.String(), "Secure Enclave") {
		t.Errorf("output should say where the key lives:\n%s", e.out)
	}
	// The CA recorded what the client really used.
	devs, err := e.store.ListDevices(context.Background(), "u1")
	if err != nil || len(devs) != 1 {
		t.Fatalf("devices: %v %v", devs, err)
	}
	if devs[0].KeyProtection != "secure_enclave" {
		t.Fatalf("CA saw key_protection %q", devs[0].KeyProtection)
	}
	// ...and the client remembers it for good.
	if c := savedConfig(t, e.a.dir); c.KeyProtection != "secure_enclave" || c.DeviceID == "" {
		t.Fatalf("config: %+v", c)
	}
	if !strings.Contains(readLog(logf), "sign --dir") {
		t.Fatalf("enroll proof was not signed by the helper:\n%s", readLog(logf))
	}
	// No software key was created next to the hardware one.
	for _, n := range []string{"device_ecdsa", "id_ecdsa"} {
		if _, err := os.Stat(filepath.Join(e.a.dir, n)); err == nil {
			t.Errorf("%s must not exist for a Secure Enclave device", n)
		}
	}
}

func TestEnrollFallsBackToSoftwareWithNotice(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T){
		"không có helper":     func(t *testing.T) { t.Setenv(agent.SEHelperEnv, filepath.Join(t.TempDir(), "absent")) },
		"helper báo không có": func(t *testing.T) { t.Setenv("SSHTRUST_FAKE_SE_AVAILABLE", "0") },
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := newSEEnv(t)
			setup(t)
			if code := e.exec("enroll"); code != 0 {
				t.Fatalf("%d\n%s\n%s", code, e.out, e.errw)
			}
			if !strings.Contains(e.errw.String(), "khóa phần mềm") || strings.Count(e.errw.String(), "\n") != 1 {
				t.Errorf("exactly one Vietnamese notice expected, got: %q", e.errw)
			}
			if c := savedConfig(t, e.a.dir); c.KeyProtection != "software" {
				t.Fatalf("config: %+v", c)
			}
			devs, _ := e.store.ListDevices(context.Background(), "u1")
			if len(devs) != 1 || devs[0].KeyProtection != "software" {
				t.Fatalf("devices: %+v", devs)
			}
		})
	}
}

func TestEnrollSoftwareSwitchAndNoSilentChange(t *testing.T) {
	// SSHTRUST_KEY_PROTECTION=software: no helper involved at all.
	e, logf := newSEEnv(t)
	t.Setenv(agent.KeyProtectionEnv, "software")
	if code := e.exec("enroll"); code != 0 {
		t.Fatalf("%d\n%s", code, e.errw)
	}
	if readLog(logf) != "" || e.errw.Len() != 0 {
		t.Fatalf("forced software must not run the helper or print a notice: log=%q err=%q", readLog(logf), e.errw)
	}

	// An enrolled Secure Enclave device is never switched, whatever the env says.
	e2, _ := newSEEnv(t)
	e2.enrollSE()
	t.Setenv(agent.KeyProtectionEnv, "software")
	a := newApp(e2.a.dir, readConfig(e2.a.dir), e2.out, e2.errw)
	if a.ks.Protection() != "secure_enclave" || savedConfig(t, e2.a.dir).KeyProtection != "secure_enclave" {
		t.Fatal("enrolled device changed key type")
	}
}

func TestOldStateWithoutKeyProtectionIsSoftware(t *testing.T) {
	e, logf := newSEEnv(t)
	e.enrollApproved() // software key, config.json without key_protection
	e.a.cfg.KeyProtection = ""
	if err := saveConfig(e.a.dir, e.a.cfg); err != nil {
		t.Fatal(err)
	}
	cfg := readConfig(e.a.dir)
	if cfg.DeviceID == "" || cfg.KeyProtection != "" {
		t.Fatalf("setup: %+v", cfg)
	}
	a := newApp(e.a.dir, cfg, e.out, e.errw)
	if a.ks.Protection() != "software" {
		t.Fatalf("Protection = %q", a.ks.Protection())
	}
	if readLog(logf) != "" {
		t.Fatal("the helper must not be touched for a software device")
	}
}

func TestSecureEnclaveSSHUsesAgentNotExec(t *testing.T) {
	e, _ := newSEEnv(t)
	e.seed()
	e.enrollSE()

	var gotArgs []string
	var gotRun agent.SEAgentRun
	calls := 0
	e.a.runSSHAgent = func(run agent.SEAgentRun) (int, error) {
		calls++
		gotRun = run
		var err error
		gotArgs, err = run.BuildArgs("/tmp/sshtrust-test/a")
		return 0, err
	}
	if code := e.exec("ssh", "ubuntu@sshd-1", "--", "uptime"); code != 0 {
		t.Fatalf("%d\n%s\n%s", code, e.out, e.errw)
	}
	if e.execed {
		t.Fatal("syscall exec cannot be used: ssh needs the agent alive")
	}
	if calls != 1 || gotRun.SSHPath != "/usr/bin/ssh" {
		t.Fatalf("calls=%d ssh=%q", calls, gotRun.SSHPath)
	}
	line := strings.Join(gotArgs, " ")
	for _, want := range []string{"-o IdentityAgent=/tmp/sshtrust-test/a", "-o ForwardAgent=no", "-o IdentitiesOnly=yes",
		"-o IdentityFile=", "sshd-1__ubuntu-cert.pub", "-p 2222 -l ubuntu", "-- 10.0.0.5 uptime"} {
		if !strings.Contains(line, want) {
			t.Errorf("args lack %q:\n%s", want, line)
		}
	}
	// The agent serves the certificate that was just issued, for the SE key.
	c := e.readServerCert("sshd-1", "ubuntu")
	if string(gotRun.Cert.Marshal()) != string(c.Marshal()) {
		t.Error("agent would serve a different certificate than the one issued")
	}
	if string(gotRun.Signer.PublicKey().Marshal()) != string(c.Key.Marshal()) {
		t.Error("certificate is not for the Secure Enclave key")
	}
	if !strings.Contains(e.errw.String(), "Touch ID") {
		t.Errorf("the user should be told to expect an authentication box:\n%s", e.errw)
	}
	if strings.Contains(line, "CertificateFile") || strings.Contains(line, "id_se") {
		t.Errorf("ssh must be given the certificate only: %s", line)
	}
}

func TestSecureEnclaveSSHExitStatus(t *testing.T) {
	e, _ := newSEEnv(t)
	e.seed()
	e.enrollSE()
	e.a.runSSHAgent = func(agent.SEAgentRun) (int, error) { return 255, nil }
	if code := e.exec("ssh", "ubuntu@sshd-1"); code != 255 {
		t.Fatalf("ssh's status must be passed through, got %d", code)
	}
	if strings.Contains(e.errw.String(), "lỗi") {
		t.Errorf("no error message for a plain ssh exit status: %s", e.errw)
	}
	e.reset()
	e.a.runSSHAgent = func(agent.SEAgentRun) (int, error) { return 1, errors.New("không mở được ssh-agent tạm") }
	if code := e.exec("ssh", "ubuntu@sshd-1"); code != 1 || !strings.Contains(e.errw.String(), "ssh-agent tạm") {
		t.Fatalf("%d %s", code, e.errw)
	}
}

func TestSecureEnclaveSSHPrint(t *testing.T) {
	e, _ := newSEEnv(t)
	e.seed()
	e.enrollSE()
	e.a.runSSHAgent = func(agent.SEAgentRun) (int, error) { t.Fatal("--print must not run ssh"); return 0, nil }
	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if !strings.Contains(e.out.String(), "IdentityAgent=") || !strings.Contains(e.out.String(), "-cert.pub") {
		t.Errorf("print output: %s", e.out)
	}
	if !strings.Contains(e.errw.String(), "chỉ để tham khảo") {
		t.Errorf("print should warn that the agent socket is a placeholder: %s", e.errw)
	}
}

func TestSecureEnclaveSSHRenewsCertViaHelper(t *testing.T) {
	e, logf := newSEEnv(t)
	e.seed()
	e.enrollSE()
	e.a.runSSHAgent = func(agent.SEAgentRun) (int, error) { return 0, nil }
	e.exec("ssh", "ubuntu@sshd-1")
	first := e.signs
	if first != 1 {
		t.Fatalf("signs = %d", first)
	}
	// Second run reuses the valid certificate: no CA call, no device-key proof.
	signsBefore := strings.Count(readLog(logf), "sign --dir")
	e.exec("ssh", "ubuntu@sshd-1")
	if e.signs != first || strings.Count(readLog(logf), "sign --dir") != signsBefore {
		t.Fatalf("certificate was not reused (CA signs %d, helper signs %d -> %d)", e.signs, signsBefore, strings.Count(readLog(logf), "sign --dir"))
	}
}

func TestSecureEnclaveHelperMissingAfterEnroll(t *testing.T) {
	e, _ := newSEEnv(t)
	e.seed()
	e.enrollSE()
	t.Setenv(agent.SEHelperEnv, filepath.Join(t.TempDir(), "absent"))
	// Fresh process over the same state.
	a := newApp(e.a.dir, readConfig(e.a.dir), e.out, e.errw)
	e.a = a
	a.token = func(context.Context) (string, error) { return "user", nil }
	a.interactive = func() bool { return false }
	if code := e.exec("ssh", "ubuntu@sshd-1"); code != 1 {
		t.Fatalf("code %d", code)
	}
	msg := e.errw.String()
	if !strings.Contains(msg, "Secure Enclave") || !strings.Contains(msg, "sshtrust-se") {
		t.Errorf("message should explain the missing helper: %s", msg)
	}
	// It must not have quietly created a software key or changed the record.
	if _, err := os.Stat(filepath.Join(e.a.dir, "id_ecdsa")); err == nil {
		t.Error("software key created as a fallback")
	}
	if c := savedConfig(t, e.a.dir); c.KeyProtection != "secure_enclave" {
		t.Errorf("config changed: %+v", c)
	}
	// Commands that touch no key keep working.
	e.reset()
	if code := e.exec("status"); code != 0 || !strings.Contains(e.out.String(), "Loại khóa: secure_enclave") {
		t.Fatalf("status: %d\n%s\n%s", code, e.out, e.errw)
	}
}

func TestSecureEnclaveSyncConfigRefused(t *testing.T) {
	e, _ := newSEEnv(t)
	e.seed()
	e.enrollSE()
	if code := e.exec("sync-config"); code != 1 || !strings.Contains(e.errw.String(), "Secure Enclave") || !strings.Contains(e.errw.String(), "sshtrust ssh") {
		t.Fatalf("%d\n%s", code, e.errw)
	}
	if _, err := os.Stat(filepath.Join(e.a.dir, "ssh_config")); err == nil {
		t.Fatal("ssh_config written although it could not work")
	}
}

func TestSecureEnclaveCertCommand(t *testing.T) {
	e, _ := newSEEnv(t)
	e.seed()
	e.enrollSE()
	if code := e.exec("cert", "-s", "sshd-1:ubuntu"); code != 0 {
		t.Fatalf("%d\n%s\n%s", code, e.out, e.errw)
	}
	if strings.Contains(e.out.String(), "ssh -i") {
		t.Errorf("ssh -i cannot work for a Secure Enclave key:\n%s", e.out)
	}
	if !strings.Contains(e.out.String(), "sshtrust ssh") {
		t.Errorf("should point to `sshtrust ssh`:\n%s", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.a.dir, "id_se-cert.pub")); err != nil {
		t.Errorf("certificate next to the key: %v", err)
	}
	e.reset()
	if code := e.exec("status"); code != 0 || !strings.Contains(e.out.String(), "Chứng chỉ: kien@") {
		t.Fatalf("status: %d\n%s", code, e.out)
	}
}

func TestLogoutForgetDevice(t *testing.T) {
	e, logf := newSEEnv(t)
	e.seed()
	e.enrollSE()
	e.a.runSSHAgent = func(agent.SEAgentRun) (int, error) { return 0, nil }
	e.exec("ssh", "ubuntu@sshd-1")
	e.reset()

	// Plain logout keeps the device: its key is its identity at the CA.
	if code := e.exec("logout", "--local"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if strings.Contains(readLog(logf), "delete") || e.a.cfg.DeviceID == "" {
		t.Fatal("plain logout must not forget the device")
	}
	e.reset()
	if code := e.exec("logout", "--local", "--forget-device"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if !strings.Contains(readLog(logf), "delete --dir ") {
		t.Fatalf("helper delete not called:\n%s", readLog(logf))
	}
	for _, n := range []string{"device_se", "id_se", "certs"} {
		if _, err := os.Stat(filepath.Join(e.a.dir, n)); err == nil {
			t.Errorf("%s still exists", n)
		}
	}
	if c := savedConfig(t, e.a.dir); c.DeviceID != "" || c.KeyProtection != "" {
		t.Fatalf("config keeps the device: %+v", c)
	}
	if !strings.Contains(e.out.String(), "thu hồi") {
		t.Errorf("should tell the admin must revoke the device:\n%s", e.out)
	}
	// Idempotent.
	e.reset()
	if code := e.exec("logout", "--local", "--forget-device"); code != 0 || !strings.Contains(e.out.String(), "chưa đăng ký") {
		t.Fatalf("%d\n%s\n%s", code, e.out, e.errw)
	}
}

func TestLogoutForgetDeviceSoftware(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.a.cfg.KeyProtection = "software"
	if err := saveConfig(e.a.dir, e.a.cfg); err != nil {
		t.Fatal(err)
	}
	if code := e.exec("logout", "--local", "--forget-device"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	for _, n := range []string{"device_ecdsa", "id_ecdsa"} {
		if _, err := os.Stat(filepath.Join(e.a.dir, n)); err == nil {
			t.Errorf("%s still exists", n)
		}
	}
	if c := savedConfig(t, e.a.dir); c.DeviceID != "" {
		t.Fatalf("config: %+v", c)
	}
}

func TestSoftwareSSHStillExecs(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.a.runSSHAgent = func(agent.SEAgentRun) (int, error) { t.Fatal("software keys must keep the exec path"); return 0, nil }
	if code := e.exec("ssh", "ubuntu@sshd-1"); code != 0 || !e.execed {
		t.Fatalf("%d execed=%v %s", code, e.execed, e.errw)
	}
	if strings.Contains(strings.Join(e.execArgs, " "), "IdentityAgent") {
		t.Errorf("software args changed: %v", e.execArgs)
	}
}
