package main

import (
	"net/http"
	"os"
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
