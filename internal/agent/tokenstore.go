package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/oauth2"
)

// ErrNoToken means no token is cached (never logged in, or logged out).
var ErrNoToken = errors.New("no cached token")

// TokenStore persists the OAuth token between CLI invocations.
type TokenStore interface {
	Load() (*oauth2.Token, error) // ErrNoToken when absent
	Save(*oauth2.Token) error
	Delete() error // idempotent
}

// FileTokenStore keeps the token as Dir/token.json with 0600 permissions.
type FileTokenStore struct{ Dir string }

func (f FileTokenStore) path() string { return filepath.Join(f.Dir, "token.json") }

func (f FileTokenStore) Load() (*oauth2.Token, error) {
	b, err := os.ReadFile(f.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoToken
	}
	if err != nil {
		return nil, err
	}
	if err := tightenFile(f.path()); err != nil {
		return nil, err
	}
	return unmarshalToken(b)
}

func (f FileTokenStore) Save(t *oauth2.Token) error {
	if err := EnsurePrivateDir(f.Dir); err != nil {
		return err
	}
	b, err := marshalToken(t)
	if err != nil {
		return err
	}
	// Atomic and always 0600: os.WriteFile would keep the mode of an existing file.
	return WriteFileAtomic(f.path(), b, 0o600)
}

func (f FileTokenStore) Delete() error {
	if err := os.Remove(f.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// FallbackTokenStore prefers Primary (an OS secret store) and degrades to
// Secondary (a file) when the primary is unavailable, e.g. a locked keychain
// over SSH or in CI. Delete clears both so logout never leaves a token behind.
type FallbackTokenStore struct{ Primary, Secondary TokenStore }

func (s FallbackTokenStore) Load() (*oauth2.Token, error) {
	t, err := s.Primary.Load()
	if err == nil {
		return t, nil
	}
	if !errors.Is(err, ErrNoToken) {
		// Primary broken: a file token may still be valid.
		if t2, err2 := s.Secondary.Load(); err2 == nil {
			return t2, nil
		}
		return nil, err
	}
	return s.Secondary.Load()
}

// fallbackWarnOut / fallbackWarnOnce: the "token fell back to a plain file"
// warning goes to stderr at most once per process (variables so tests can
// capture and reset them).
var (
	fallbackWarnOut  io.Writer = os.Stderr
	fallbackWarnOnce sync.Once
)

func warnFileFallback(primary error) {
	fallbackWarnOnce.Do(func() {
		fmt.Fprintf(fallbackWarnOut, "cảnh báo: không lưu được token vào kho bảo mật của hệ điều hành (%s); "+
			"tạm lưu dạng tệp token.json (quyền 0600, không mã hóa). "+
			"Hãy mở khóa/sửa kho bảo mật rồi chạy lại `sshtrust login`.\n", Clean(fmt.Sprint(primary)))
	})
}

func (s FallbackTokenStore) Save(t *oauth2.Token) error {
	if perr := s.Primary.Save(t); perr != nil {
		if serr := s.Secondary.Save(t); serr != nil {
			return errors.Join(perr, serr)
		}
		warnFileFallback(perr)
		return nil
	}
	// Do not leave a stale (possibly longer-lived) copy on disk.
	return s.Secondary.Delete()
}

func (s FallbackTokenStore) Delete() error {
	return errors.Join(s.Primary.Delete(), s.Secondary.Delete())
}
