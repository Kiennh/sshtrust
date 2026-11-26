package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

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
	var t oauth2.Token
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (f FileTokenStore) Save(t *oauth2.Token) error {
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return os.WriteFile(f.path(), b, 0o600)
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

func (s FallbackTokenStore) Save(t *oauth2.Token) error {
	if err := s.Primary.Save(t); err != nil {
		return s.Secondary.Save(t)
	}
	// Do not leave a stale (possibly longer-lived) copy on disk.
	return s.Secondary.Delete()
}

func (s FallbackTokenStore) Delete() error {
	return errors.Join(s.Primary.Delete(), s.Secondary.Delete())
}
