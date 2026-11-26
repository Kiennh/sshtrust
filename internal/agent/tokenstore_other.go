//go:build !darwin

package agent

// DefaultTokenStore is a 0600 file until OS keystores (DPAPI, libsecret) land.
func DefaultTokenStore(dir string) TokenStore { return FileTokenStore{Dir: dir} }
