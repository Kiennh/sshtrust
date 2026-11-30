package main

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
)

// The Host CA KRL is taken from the configured CA URL only (same host, same scheme).
func TestHostCertKRLURLFollowsCAURL(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	key := filepath.Join(dir, "host_key")
	cert := filepath.Join(dir, "cert.pub")

	r := newHostCertRenewer(log, nil, "https://ca.example", "web1", dir, key, "web1.example.com", cert, "", "", "", "sshd")
	if want := "https://ca.example/v1/krl/host"; r.KRLURL != want {
		t.Errorf("KRLURL = %q, want %q", r.KRLURL, want)
	}
	if want := "https://ca.example/v1/hosts/sign"; r.URL != want {
		t.Errorf("URL = %q, want %q", r.URL, want)
	}
}
