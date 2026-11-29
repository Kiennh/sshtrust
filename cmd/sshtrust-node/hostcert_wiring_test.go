package main

import (
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
)

// R6-04: the default reload is gated by "systemctl is-active <unit>"; a custom reload command is
// used exactly as given (no state check).
func TestHostCertReloadDefaultsAndCustom(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	key := filepath.Join(dir, "host_key")
	cert := filepath.Join(dir, "cert.pub")

	t.Run("default", func(t *testing.T) {
		r := newHostCertRenewer(log, nil, "https://ca.example", "web1", dir, key, "web1.example.com", cert, "", "", "", "sshd")
		if !slices.Equal(r.ReloadCmd, []string{"systemctl", "reload", "sshd"}) {
			t.Errorf("ReloadCmd = %q", r.ReloadCmd)
		}
		if !slices.Equal(r.StateCmd, []string{"systemctl", "is-active", "sshd"}) {
			t.Errorf("StateCmd = %q, want the is-active check of the default unit", r.StateCmd)
		}
		if !slices.Equal(r.CheckCmd, []string{"sshd", "-t"}) {
			t.Errorf("CheckCmd = %q", r.CheckCmd)
		}
	})
	t.Run("custom reload and check", func(t *testing.T) {
		r := newHostCertRenewer(log, nil, "https://ca.example", "web1", dir, key, "web1.example.com", cert, "", "/usr/local/bin/reload-sshd now", "none", "sshd")
		if !slices.Equal(r.ReloadCmd, []string{"/usr/local/bin/reload-sshd", "now"}) {
			t.Errorf("ReloadCmd = %q", r.ReloadCmd)
		}
		if r.StateCmd != nil {
			t.Errorf("StateCmd = %q, want none for a custom reload command", r.StateCmd)
		}
		if r.CheckCmd != nil {
			t.Errorf("CheckCmd = %q, want none for check=none", r.CheckCmd)
		}
	})
	t.Run("reload none", func(t *testing.T) {
		r := newHostCertRenewer(log, nil, "https://ca.example", "web1", dir, key, "web1.example.com", cert, "", "none", "", "ssh")
		if r.ReloadCmd != nil {
			t.Errorf("ReloadCmd = %q, want none", r.ReloadCmd)
		}
	})
}
