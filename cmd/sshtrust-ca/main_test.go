package main

import (
	"flag"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Security review L6: the listener has read and idle deadlines. WriteTimeout
// stays unset on purpose (streamed /dl/* downloads).
func TestHTTPServerTimeouts(t *testing.T) {
	s := newHTTPServer(":0", http.NotFoundHandler())
	if s.ReadHeaderTimeout <= 0 || s.ReadHeaderTimeout > 30*time.Second {
		t.Errorf("ReadHeaderTimeout = %s", s.ReadHeaderTimeout)
	}
	if s.ReadTimeout <= 0 || s.ReadTimeout > time.Minute {
		t.Errorf("ReadTimeout = %s", s.ReadTimeout)
	}
	if s.IdleTimeout <= 0 || s.IdleTimeout > 5*time.Minute {
		t.Errorf("IdleTimeout = %s", s.IdleTimeout)
	}
	if s.WriteTimeout != 0 {
		t.Errorf("WriteTimeout = %s: would cut slow binary downloads", s.WriteTimeout)
	}
}

// R4-02/R4-03: the Vault token is required, trimmed, and removed from the
// environment as soon as it is read.
func TestTakeVaultToken(t *testing.T) {
	t.Setenv(vaultTokenEnv, "hvs.abc\n")
	got, err := takeVaultToken()
	if err != nil || got != "hvs.abc" {
		t.Fatalf("token %q, err %v", got, err)
	}
	if _, set := os.LookupEnv(vaultTokenEnv); set {
		t.Fatal("token still in the environment: a child process would inherit it")
	}
	if _, err := takeVaultToken(); err == nil || !strings.Contains(err.Error(), vaultTokenEnv) {
		t.Fatalf("second read (unset) = %v, want an error naming %s", err, vaultTokenEnv)
	}
	for _, v := range []string{"", "  \n"} {
		t.Setenv(vaultTokenEnv, v)
		if _, err := takeVaultToken(); err == nil {
			t.Errorf("token %q accepted", v)
		}
	}
}

func TestUnsetEnv(t *testing.T) {
	t.Setenv("SSHTRUST_TEST_DSN", "postgres://u:p@h/db")
	unsetEnv("SSHTRUST_TEST_DSN", "SSHTRUST_TEST_ABSENT")
	if _, set := os.LookupEnv("SSHTRUST_TEST_DSN"); set {
		t.Fatal("variable not removed")
	}
}

// helperMainEnv makes the test binary run main() with the config in that
// variable (see TestStartupFailsWhenKRLCannotBeBuilt).
const helperMainEnv = "SSHTRUST_CA_TEST_MAIN_CONFIG"

func TestHelperMainProcess(t *testing.T) {
	cfg := os.Getenv(helperMainEnv)
	if cfg == "" {
		t.Skip("helper process only")
	}
	os.Args = []string{"sshtrust-ca", "-config", cfg}
	flag.CommandLine = flag.NewFlagSet("sshtrust-ca", flag.ExitOnError)
	main()
}

// R5-01: the CA refuses to start (before listening, before any network
// access) when it cannot build a KRL, and says why, in Vietnamese.
func TestStartupFailsWhenKRLCannotBeBuilt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	if _, err := os.Stat("/usr/bin/ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed in /usr/bin")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ca.yaml")
	cfg := `listen: "127.0.0.1:0"
keycloak:
  issuer: "http://127.0.0.1:1/realms/x"
  audience: "sshtrust-ca"
  admin_portal_client: "sshtrust-admin"
signer:
  type: local
  local:
    user_ca_key: ` + filepath.Join(dir, "user_ca") + `
    host_ca_key: ` + filepath.Join(dir, "host_ca") + `
admin_group: "/sshtrust/admins"
policy:
  required_acr: "none"
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperMainProcess$")
	cmd.Env = append(os.Environ(), helperMainEnv+"="+cfgPath, "TMPDIR="+ro)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("CA did not stop: it started with an unwritable temp dir")
	}
	if err == nil {
		t.Fatalf("CA started with an unwritable temp dir:\n%s", out)
	}
	for _, want := range []string{`"msg":"krl"`, "thư mục tạm", "tmpfs: /tmp"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
