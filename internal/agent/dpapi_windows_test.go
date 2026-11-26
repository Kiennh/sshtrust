//go:build windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDPAPITokenStore(t *testing.T) {
	s := DPAPITokenStore{Dir: filepath.Join(t.TempDir(), "d")}
	if _, err := s.Load(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("empty: %v", err)
	}
	tok := testToken()
	tok.RefreshToken = "refresh-secret-0123456789"
	if err := s.Save(tok); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || got.RefreshToken != tok.RefreshToken {
		t.Fatalf("load: %+v %v", got, err)
	}
	// Encrypted at rest: the plaintext token must not appear in the file.
	raw, err := os.ReadFile(s.path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), tok.RefreshToken) {
		t.Error("token stored in clear text")
	}
	if _, err := os.Stat(s.path() + ".tmp"); err == nil {
		t.Error("temp file left behind")
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestDPAPIEntropyBoundToDir(t *testing.T) {
	a := DPAPITokenStore{Dir: filepath.Join(t.TempDir(), "a")}
	b := DPAPITokenStore{Dir: filepath.Join(t.TempDir(), "b")}
	if err := a.Save(testToken()); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(a.path())
	if err := os.MkdirAll(b.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.path(), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Load(); err == nil || errors.Is(err, ErrNoToken) {
		t.Fatalf("blob from another state dir must not decrypt, got %v", err)
	}
}

func TestDPAPICorruptFallsBackToFile(t *testing.T) {
	dir := t.TempDir()
	s := FallbackTokenStore{Primary: DPAPITokenStore{Dir: dir}, Secondary: FileTokenStore{Dir: dir}}
	if err := os.WriteFile(filepath.Join(dir, "token.dpapi"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (FileTokenStore{Dir: dir}).Save(testToken()); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(); err != nil || got.RefreshToken != "r" {
		t.Fatalf("fallback load: %+v %v", got, err)
	}
	// Saving through DPAPI replaces the plaintext file.
	if err := s.Save(testToken()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "token.json")); err == nil {
		t.Error("plaintext token.json left after DPAPI save")
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultTokenStoreIsDPAPI(t *testing.T) {
	fb, ok := DefaultTokenStore(t.TempDir()).(FallbackTokenStore)
	if !ok {
		t.Fatalf("DefaultTokenStore is %T", DefaultTokenStore(t.TempDir()))
	}
	if _, ok := fb.Primary.(DPAPITokenStore); !ok {
		t.Fatalf("primary is %T", fb.Primary)
	}
}
