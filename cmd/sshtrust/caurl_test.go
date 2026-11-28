package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ca_url over plain http is accepted for loopback only; the token of the user
// is sent to the CA on every request.
func TestLoadConfigRefusesInsecureCAURL(t *testing.T) {
	for _, u := range []string{"http://ca.example.com", "http://10.0.0.5:8443", "ftp://ca.example.com", "https://user:pw@ca.example.com"} {
		dir := t.TempDir()
		t.Setenv("SSHTRUST_CA_URL", u)
		if _, err := loadConfig(dir); err == nil {
			t.Errorf("%q must be refused", u)
		}
	}
	for _, u := range []string{"https://ca.example.com", "http://localhost:8443", "http://127.0.0.1:8443"} {
		dir := t.TempDir()
		t.Setenv("SSHTRUST_CA_URL", u)
		if _, err := loadConfig(dir); err != nil {
			t.Errorf("%q must be accepted: %v", u, err)
		}
	}
}

func TestLoadConfigInsecureCAURLFromFile(t *testing.T) {
	t.Setenv("SSHTRUST_CA_URL", "")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"ca_url":"http://ca.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadConfig(dir)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("config.json http ca_url: %v", err)
	}
}
