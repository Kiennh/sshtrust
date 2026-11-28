package agent

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"
)

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }

func TestSoftwareKeyStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	ks := &SoftwareKeyStore{Dir: dir}
	if ks.Protection() != "software" {
		t.Fatalf("protection = %q", ks.Protection())
	}
	user1, raw, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	// CLAUDE.md: unified key type is ECDSA P-256 (Secure Enclave has no Ed25519).
	if user1.PublicKey().Type() != "ecdsa-sha2-nistp256" {
		t.Fatalf("key type = %s", user1.PublicKey().Type())
	}
	if _, ok := raw.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("raw key is %T", raw)
	}
	dev1, err := ks.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(dev1.PublicKey().Marshal()) == string(user1.PublicKey().Marshal()) {
		t.Fatal("device and user key must differ")
	}

	// Persisted and stable across invocations.
	user2, _, err := (&SoftwareKeyStore{Dir: dir}).UserKey()
	if err != nil || string(user2.PublicKey().Marshal()) != string(user1.PublicKey().Marshal()) {
		t.Fatalf("key changed between loads: %v", err)
	}

	for _, name := range []string{"id_ecdsa", "device_ecdsa"} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s perm = %v, want 0600", name, st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Errorf("state dir perm = %v, want 0700", st.Mode().Perm())
	}
	pub, err := os.ReadFile(ks.UserKeyPath() + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if parsed, _, _, _, err := ssh.ParseAuthorizedKey(pub); err != nil || string(parsed.Marshal()) != string(user1.PublicKey().Marshal()) {
		t.Fatalf(".pub mismatch: %v", err)
	}
}

func TestSoftwareKeyStoreCorruptKey(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "id_ecdsa"), []byte("not a key"), 0o600)
	if _, _, err := (&SoftwareKeyStore{Dir: dir}).UserKey(); err == nil {
		t.Fatal("corrupt key must be an error, never silently regenerated")
	}
}

func testToken() *oauth2.Token {
	return &oauth2.Token{AccessToken: "a", RefreshToken: "r", TokenType: "Bearer"}
}

func TestFileTokenStore(t *testing.T) {
	s := FileTokenStore{Dir: filepath.Join(t.TempDir(), "d")}
	if _, err := s.Load(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("empty: %v", err)
	}
	if err := s.Save(testToken()); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(s.path()); st.Mode().Perm() != 0o600 {
		t.Errorf("perm = %v", st.Mode().Perm())
	}
	if got, err := s.Load(); err != nil || got.RefreshToken != "r" {
		t.Fatalf("load: %+v %v", got, err)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

type brokenStore struct{}

func (brokenStore) Load() (*oauth2.Token, error) { return nil, errors.New("keychain locked") }
func (brokenStore) Save(*oauth2.Token) error     { return errors.New("keychain locked") }
func (brokenStore) Delete() error                { return errors.New("keychain locked") }

func captureFallbackWarning(t *testing.T) *strings.Builder {
	t.Helper()
	var buf strings.Builder
	oldOut := fallbackWarnOut
	fallbackWarnOut = &buf
	fallbackWarnOnce = sync.Once{}
	t.Cleanup(func() { fallbackWarnOut = oldOut; fallbackWarnOnce = sync.Once{} })
	return &buf
}

func TestFallbackTokenStoreWarnsOncePerProcess(t *testing.T) {
	buf := captureFallbackWarning(t)
	file := FileTokenStore{Dir: t.TempDir()}

	// Healthy primary: silent, and no file left behind.
	if err := (FallbackTokenStore{Primary: &memStore{}, Secondary: file}).Save(testToken()); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("unexpected warning with healthy primary: %q", buf)
	}

	s := FallbackTokenStore{Primary: brokenStore{}, Secondary: file}
	for i := 0; i < 3; i++ {
		if err := s.Save(testToken()); err != nil {
			t.Fatal(err)
		}
	}
	out := buf.String()
	if strings.Count(out, "cảnh báo") != 1 {
		t.Fatalf("want exactly one warning, got %q", out)
	}
	for _, want := range []string{"token.json", "keychain locked"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning lacks %q: %q", want, out)
		}
	}
	if strings.Contains(out, "access") || strings.Contains(out, `"a"`) {
		t.Errorf("warning must not leak token contents: %q", out)
	}
}

func TestFallbackTokenStoreBothFail(t *testing.T) {
	captureFallbackWarning(t)
	// Secondary dir is a regular file, so the file store cannot write.
	blocker := filepath.Join(t.TempDir(), "blocker")
	os.WriteFile(blocker, nil, 0o600)
	s := FallbackTokenStore{Primary: brokenStore{}, Secondary: FileTokenStore{Dir: blocker}}
	err := s.Save(testToken())
	if err == nil || !strings.Contains(err.Error(), "keychain locked") {
		t.Fatalf("want joined error including primary failure, got %v", err)
	}
}

func TestFallbackTokenStore(t *testing.T) {
	captureFallbackWarning(t)
	file := FileTokenStore{Dir: t.TempDir()}
	s := FallbackTokenStore{Primary: brokenStore{}, Secondary: file}
	if err := s.Save(testToken()); err != nil {
		t.Fatalf("save must degrade to file: %v", err)
	}
	if got, err := s.Load(); err != nil || got.AccessToken != "a" {
		t.Fatalf("load via fallback: %+v %v", got, err)
	}
	// Logout reports the primary failure but still wipes the file copy.
	if err := s.Delete(); err == nil {
		t.Fatal("want primary delete error surfaced")
	}
	if _, err := file.Load(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("file token survived logout: %v", err)
	}

	// Healthy primary: save removes any stale file copy.
	mem := &memStore{}
	file.Save(testToken())
	s = FallbackTokenStore{Primary: mem, Secondary: file}
	if err := s.Save(testToken()); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Load(); !errors.Is(err, ErrNoToken) {
		t.Fatal("stale file token not removed")
	}
}

type memStore struct{ t *oauth2.Token }

func (m *memStore) Load() (*oauth2.Token, error) {
	if m.t == nil {
		return nil, ErrNoToken
	}
	return m.t, nil
}
func (m *memStore) Save(t *oauth2.Token) error { m.t = t; return nil }
func (m *memStore) Delete() error              { m.t = nil; return nil }

func TestWriteKnownHosts(t *testing.T) {
	dir := t.TempDir()
	if p, err := WriteKnownHosts(dir, "*", ""); p != "" || err != nil {
		t.Fatalf("empty CA: %q %v", p, err)
	}
	p, err := WriteKnownHosts(dir, "*.evg.internal", "ecdsa-sha2-nistp256 AAAA")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "@cert-authority *.evg.internal,[*.evg.internal]:* ecdsa-sha2-nistp256 AAAA\n" {
		t.Fatalf("known_hosts = %q", b)
	}
}
