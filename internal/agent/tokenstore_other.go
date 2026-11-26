//go:build !darwin && !windows

package agent

// DefaultTokenStore is a 0600 file on Linux until libsecret lands (macOS uses
// Keychain, Windows uses DPAPI).
func DefaultTokenStore(dir string) TokenStore { return FileTokenStore{Dir: dir} }
