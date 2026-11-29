package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func needSSHKeygen(t *testing.T) {
	t.Helper()
	if _, err := sshKeygenPath(); err != nil {
		t.Skip("ssh-keygen not installed in " + strings.Join(keygenDirs, ", "))
	}
}

// krlHeader parses the fixed KRL header (PROTOCOL.krl): magic, format
// version, krl_version, generated_date.
func krlHeader(t *testing.T, b []byte) (version, generated uint64) {
	t.Helper()
	if len(b) < 8+4+8+8 || string(b[:8]) != "SSHKRL\n\x00" {
		t.Fatalf("not a KRL: %q", b)
	}
	if f := binary.BigEndian.Uint32(b[8:12]); f != 1 {
		t.Fatalf("format version %d", f)
	}
	return binary.BigEndian.Uint64(b[12:20]), binary.BigEndian.Uint64(b[20:28])
}

func TestBuildKRL(t *testing.T) {
	needSSHKeygen(t)
	b, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), []uint64{1, 42}, 1767225600)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := krlHeader(t, b); v != 1767225600 {
		t.Fatalf("krl_version = %d, want 1767225600", v)
	}
}

func TestBuildKRLVersionIncreases(t *testing.T) {
	needSSHKeygen(t)
	pub := newSigner(t).PublicKey()
	t0 := time.Unix(1767225600, 0)
	var prev uint64
	for i, at := range []time.Time{t0, t0.Add(time.Second), t0.Add(time.Hour)} {
		b, err := BuildKRL(context.Background(), pub, nil, KRLVersion(at))
		if err != nil {
			t.Fatal(err)
		}
		v, _ := krlHeader(t, b)
		if v != uint64(at.Unix()) {
			t.Fatalf("krl_version = %d, want %d", v, at.Unix())
		}
		if i > 0 && v <= prev {
			t.Fatalf("krl_version not increasing: %d after %d", v, prev)
		}
		prev = v
	}
}

func TestBuildKRLRejectsZeroVersion(t *testing.T) {
	if _, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), nil, 0); err == nil {
		t.Fatal("version 0 accepted")
	}
	if KRLVersion(time.Unix(0, 0)) == 0 || KRLVersion(time.Time{}) == 0 {
		t.Fatal("KRLVersion returned 0")
	}
}

// R2-04: ssh-keygen -k rejects `serial: 0` and writes no KRL; BuildKRL drops
// it (with an ERROR log) so the other revocations are still published.
func TestBuildKRLSkipsSerialZero(t *testing.T) {
	needSSHKeygen(t)
	signer := newSigner(t)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)

	b, err := BuildKRL(context.Background(), signer.PublicKey(), []uint64{0, 42, 0}, 1767225600)
	if err != nil {
		t.Fatalf("a serial 0 broke the whole KRL: %v", err)
	}
	if v, _ := krlHeader(t, b); v != 1767225600 {
		t.Fatalf("krl_version = %d", v)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "serial 0") {
		t.Fatalf("no ERROR log for serial 0: %q", logs.String())
	}
	// 42 is on the KRL; 43 is not.
	for serial, want := range map[uint64]bool{42: true, 43: false} {
		if got := krlRevokesSerial(t, b, signer, serial); got != want {
			t.Errorf("serial %d revoked = %v, want %v", serial, got, want)
		}
	}
	// Only serial 0: still a valid (empty) KRL.
	if _, err := BuildKRL(context.Background(), signer.PublicKey(), []uint64{0}, 1767225600); err != nil {
		t.Fatalf("KRL of serial 0 only: %v", err)
	}
}

// The local issuer never signs serial 0.
func TestRandomSerialIsNeverZero(t *testing.T) {
	for range 1000 {
		if randomSerial() == 0 {
			t.Fatal("serial 0")
		}
	}
}

// krlRevokesSerial asks ssh-keygen -Q whether krl revokes a cert with serial
// signed by signer (exit status 1 when it does).
func krlRevokesSerial(t *testing.T, krl []byte, signer ssh.Signer, serial uint64) bool {
	t.Helper()
	dir := t.TempDir()
	cert := &ssh.Certificate{Key: newSigner(t).PublicKey(), Serial: serial, CertType: ssh.UserCert, KeyId: "x",
		ValidPrincipals: []string{"x"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	krlPath, certPath := filepath.Join(dir, "krl"), filepath.Join(dir, "cert.pub")
	if err := os.WriteFile(krlPath, krl, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("ssh-keygen", "-Q", "-f", krlPath, certPath).CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return false
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return true
	}
	t.Fatalf("ssh-keygen -Q: %v %s", err, out)
	return false
}

// R4-03: ssh-keygen runs with a minimal environment (none of the CA's
// secrets) and is found in fixed directories, never through the CA's PATH.
func TestBuildKRLChildEnvironmentAndBinary(t *testing.T) {
	needSSHKeygen(t)
	real, err := sshKeygenPath()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHTRUST_VAULT_TOKEN", "hvs.super-secret-token")
	t.Setenv("SSHTRUST_DB_DSN", "postgres://u:dbpassword@db/x")

	// A fake ssh-keygen planted first in the CA's PATH must never run.
	planted := t.TempDir()
	marker := filepath.Join(t.TempDir(), "planted-ran")
	if err := os.WriteFile(filepath.Join(planted, "ssh-keygen"), []byte("#!/bin/sh\ntouch "+marker+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", planted+":"+os.Getenv("PATH"))

	// Wrapper in the pinned directory: dump the environment, run the real one.
	wrapDir := t.TempDir()
	envDump := filepath.Join(t.TempDir(), "env")
	script := "#!/bin/sh\n/usr/bin/env > " + envDump + "\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(wrapDir, "ssh-keygen"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := keygenDirs
	keygenDirs = []string{wrapDir}
	defer func() { keygenDirs = old }()

	b, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), []uint64{7}, 1767225600)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := krlHeader(t, b); v != 1767225600 {
		t.Fatalf("krl_version = %d", v)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("ssh-keygen from the CA's PATH was executed")
	}
	dump, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatalf("wrapper did not run: %v", err)
	}
	for _, bad := range []string{"SSHTRUST_VAULT_TOKEN", "hvs.super-secret-token", "SSHTRUST_DB_DSN", "dbpassword", planted} {
		if strings.Contains(string(dump), bad) {
			t.Errorf("child environment contains %q:\n%s", bad, dump)
		}
	}
	if !strings.Contains(string(dump), "LC_ALL=C") || !strings.Contains(string(dump), "PATH="+wrapDir) {
		t.Errorf("unexpected child environment:\n%s", dump)
	}
}

func TestBuildKRLWithoutKeygenFails(t *testing.T) {
	old := keygenDirs
	keygenDirs = []string{t.TempDir()}
	defer func() { keygenDirs = old }()
	if _, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), nil, 1); err == nil || !strings.Contains(err.Error(), "ssh-keygen") {
		t.Fatalf("err = %v", err)
	}
}

// R5-01: the startup check builds a real (tiny) KRL.
func TestCheckKRLBuildOK(t *testing.T) {
	needSSHKeygen(t)
	if err := CheckKRLBuild(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// R5-01: a temp directory that cannot be written (read-only rootfs without a
// tmpfs) must fail with a message naming the cause and the compose fix, and
// BuildKRL itself reports the same sentinel.
func TestCheckKRLBuildTempDirNotWritable(t *testing.T) {
	needSSHKeygen(t)
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	t.Setenv("TMPDIR", ro)

	if _, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), nil, 1); !errors.Is(err, ErrKRLTempDir) {
		t.Fatalf("BuildKRL err = %v, want ErrKRLTempDir", err)
	}
	err := CheckKRLBuild(context.Background())
	if err == nil {
		t.Fatal("read-only temp dir accepted")
	}
	for _, want := range []string{"thư mục tạm", ro, "tmpfs: /tmp", "thu hồi"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

// R5-01: a TMPDIR that does not exist fails the same way.
func TestCheckKRLBuildTempDirMissing(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))
	err := CheckKRLBuild(context.Background())
	if err == nil || !strings.Contains(err.Error(), "tmpfs: /tmp") {
		t.Fatalf("err = %v", err)
	}
}

// R5-01: no ssh-keygen in the pinned directories fails the startup check and
// names the directories searched.
func TestCheckKRLBuildWithoutKeygen(t *testing.T) {
	old := keygenDirs
	keygenDirs = []string{t.TempDir()}
	defer func() { keygenDirs = old }()
	err := CheckKRLBuild(context.Background())
	if err == nil {
		t.Fatal("missing ssh-keygen accepted")
	}
	for _, want := range []string{"ssh-keygen", keygenDirs[0], "thu hồi"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

// R5-01: a broken ssh-keygen (exits non-zero) fails the startup check.
func TestCheckKRLBuildBrokenKeygen(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh-keygen"), []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := keygenDirs
	keygenDirs = []string{dir}
	defer func() { keygenDirs = old }()
	err := CheckKRLBuild(context.Background())
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
}
