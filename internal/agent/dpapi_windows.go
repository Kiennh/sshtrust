//go:build windows

package agent

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/oauth2"
	"golang.org/x/sys/windows"
)

// DPAPITokenStore keeps the token as Dir/token.dpapi, encrypted with the
// Windows Data Protection API (CryptProtectData, current-user scope), so the
// token is unreadable to other users and to the file when copied off the
// machine. Credential Manager is deliberately not used: its blob limit is
// 2560 bytes, which Keycloak tokens exceed.
//
// The entropy is derived from Dir, so a blob copied to another state dir (or
// another SSHTRUST_HOME) does not decrypt there.
type DPAPITokenStore struct{ Dir string }

func (d DPAPITokenStore) path() string { return filepath.Join(d.Dir, "token.dpapi") }

func (d DPAPITokenStore) entropy() []byte {
	sum := sha256.Sum256([]byte("sshtrust-token\x00" + filepath.Clean(d.Dir)))
	return sum[:]
}

func newBlob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func dpapiProtect(plain, entropy []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptProtectData(newBlob(plain), nil, newBlob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func dpapiUnprotect(enc, entropy []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(newBlob(enc), nil, newBlob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func (d DPAPITokenStore) Load() (*oauth2.Token, error) {
	enc, err := os.ReadFile(d.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoToken
	}
	if err != nil {
		return nil, err
	}
	plain, err := dpapiUnprotect(enc, d.entropy())
	if err != nil {
		return nil, err
	}
	var t oauth2.Token
	if err := json.Unmarshal(plain, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (d DPAPITokenStore) Save(t *oauth2.Token) error {
	plain, err := json.Marshal(t)
	if err != nil {
		return err
	}
	enc, err := dpapiProtect(plain, d.entropy())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return err
	}
	// Write-then-rename so a crash never leaves a truncated blob.
	tmp := d.path() + ".tmp"
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path())
}

func (d DPAPITokenStore) Delete() error {
	if err := os.Remove(d.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// DefaultTokenStore is DPAPI with a file fallback.
func DefaultTokenStore(dir string) TokenStore {
	return FallbackTokenStore{Primary: DPAPITokenStore{Dir: dir}, Secondary: FileTokenStore{Dir: dir}}
}
