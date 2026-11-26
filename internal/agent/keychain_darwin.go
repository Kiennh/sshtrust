//go:build darwin

package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/oauth2"
)

const keychainService = "sshtrust"

// KeychainTokenStore keeps the token in the user's login keychain through the
// `security` CLI, so no cgo (and no code signing) is needed and the binary
// still cross-compiles. The item is created by /usr/bin/security, so later
// reads by the same tool do not trigger a prompt.
//
// The secret goes through argv (`-w`), visible to same-user processes for a few
// milliseconds. `security -i` would avoid that but silently truncates lines at
// ~4 KB, which Keycloak tokens exceed. The exposure is no worse than the 0600
// token.json it replaces, and the token is now encrypted at rest.
type KeychainTokenStore struct {
	Service string // defaults to "sshtrust"
	Account string
}

// NewKeychainTokenStore scopes the item to a state dir, so SSHTRUST_HOME
// overrides do not share (or clobber) each other's login.
func NewKeychainTokenStore(dir string) *KeychainTokenStore {
	sum := sha256.Sum256([]byte(dir))
	return &KeychainTokenStore{Account: hex.EncodeToString(sum[:8])}
}

func (k *KeychainTokenStore) service() string {
	if k.Service != "" {
		return k.Service
	}
	return keychainService
}

// errSecItemNotFound is exit status 44 from `security`.
const securityNotFound = 44

func (k *KeychainTokenStore) Load() (*oauth2.Token, error) {
	out, err := exec.Command("security", "find-generic-password", "-s", k.service(), "-a", k.Account, "-w").Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == securityNotFound {
			return nil, ErrNoToken
		}
		return nil, fmt.Errorf("keychain: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, fmt.Errorf("keychain: corrupt item: %w", err)
	}
	var t oauth2.Token
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("keychain: corrupt item: %w", err)
	}
	return &t, nil
}

func (k *KeychainTokenStore) Save(t *oauth2.Token) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd := exec.Command("security", "add-generic-password", "-U",
		"-s", k.service(), "-a", k.Account, "-l", "SSHTrust token",
		"-w", base64.StdEncoding.EncodeToString(b))
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (k *KeychainTokenStore) Delete() error {
	err := exec.Command("security", "delete-generic-password", "-s", k.service(), "-a", k.Account).Run()
	var ee *exec.ExitError
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == securityNotFound) {
		return fmt.Errorf("keychain: %w", err)
	}
	return nil
}

// DefaultTokenStore is the login keychain with a file fallback.
func DefaultTokenStore(dir string) TokenStore {
	return FallbackTokenStore{Primary: NewKeychainTokenStore(dir), Secondary: FileTokenStore{Dir: dir}}
}
