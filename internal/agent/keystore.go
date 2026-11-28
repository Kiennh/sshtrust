// Package agent contains the desktop client logic: key storage, Keycloak
// login, talking to the CA and loading certificates into ssh-agent.
package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// KeyStore abstracts where private keys live. Phase 1 ships SoftwareKeyStore;
// phase 2 adds TPM (Windows/Linux) and Secure Enclave (macOS) backends that
// return non-exportable signers and set Protection accordingly.
type KeyStore interface {
	// DeviceKey returns (creating if needed) the long-lived device identity key.
	DeviceKey() (ssh.Signer, error)
	// UserKey returns (creating if needed) the key that gets certified.
	// raw is the private key for ssh-agent; nil for hardware-backed keys.
	UserKey() (signer ssh.Signer, raw any, err error)
	Protection() string // registry.KeyProtection value
}

// SoftwareKeyStore keeps ECDSA P-256 keys as 0600 files under Dir.
// The CA caps TTL and principals for software keys (policy.software_key_*).
type SoftwareKeyStore struct{ Dir string }

func (s *SoftwareKeyStore) Protection() string { return "software" }

func (s *SoftwareKeyStore) DeviceKey() (ssh.Signer, error) {
	sg, _, err := s.loadOrCreate("device_ecdsa")
	return sg, err
}

func (s *SoftwareKeyStore) UserKey() (ssh.Signer, any, error) {
	return s.loadOrCreate("id_ecdsa")
}

// UserKeyPath is where the user private key lives (for `ssh -i`).
func (s *SoftwareKeyStore) UserKeyPath() string { return filepath.Join(s.Dir, "id_ecdsa") }

func (s *SoftwareKeyStore) loadOrCreate(name string) (ssh.Signer, any, error) {
	path := filepath.Join(s.Dir, name)
	if b, err := os.ReadFile(path); err == nil {
		if err := tightenFile(path); err != nil {
			return nil, nil, err
		}
		raw, err := ssh.ParseRawPrivateKey(b)
		if err != nil {
			return nil, nil, err
		}
		sg, err := ssh.NewSignerFromKey(raw)
		return sg, raw, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if err := EnsurePrivateDir(s.Dir); err != nil {
		return nil, nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(k, "sshtrust "+name)
	if err != nil {
		return nil, nil, err
	}
	// Atomic: a crash cannot leave a truncated private key behind.
	if err := WriteFileAtomic(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, nil, err
	}
	sg, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, nil, err
	}
	if err := WriteFileAtomic(path+".pub", ssh.MarshalAuthorizedKey(sg.PublicKey()), 0o644); err != nil {
		return nil, nil, err
	}
	return sg, k, nil
}
