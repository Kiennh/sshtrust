// Package ca issues short-lived OpenSSH user and host certificates.
package ca

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

// UserCertRequest describes a user certificate to issue.
type UserCertRequest struct {
	PublicKey     ssh.PublicKey
	KeyID         string // "<username>@<device-id>" — shows up in sshd logs
	Principals    []string
	TTL           time.Duration
	SourceAddress string            // optional critical option, comma-separated CIDRs
	Extensions    map[string]string // permit-pty, permit-port-forwarding, ...
}

// HostCertRequest describes a host certificate to issue.
type HostCertRequest struct {
	PublicKey ssh.PublicKey
	Hostnames []string
	TTL       time.Duration
}

// Issuer signs certificates. Implementations: LocalIssuer (key file, dev only)
// and VaultIssuer (key kept inside HashiCorp Vault's SSH secrets engine).
type Issuer interface {
	IssueUser(ctx context.Context, req UserCertRequest) (*ssh.Certificate, error)
	IssueHost(ctx context.Context, req HostCertRequest) (*ssh.Certificate, error)
	UserCAPublicKey() ssh.PublicKey
	// HostCAPublicKey returns the host CA public key (for @cert-authority in
	// clients' known_hosts), or nil when this issuer has no host CA.
	HostCAPublicKey() ssh.PublicKey
}

// DefaultUserExtensions are granted unless policy overrides them.
func DefaultUserExtensions() map[string]string {
	return map[string]string{
		"permit-pty":              "",
		"permit-agent-forwarding": "",
		"permit-port-forwarding":  "",
	}
}

// LocalIssuer signs with private keys loaded from disk. Use only for development:
// production keeps the CA key in Vault (see VaultIssuer).
type LocalIssuer struct {
	user ssh.Signer
	host ssh.Signer
	now  func() time.Time
}

// NewLocalIssuer loads the user CA and host CA private keys (OpenSSH format).
func NewLocalIssuer(userKeyPath, hostKeyPath string) (*LocalIssuer, error) {
	u, err := loadSigner(userKeyPath)
	if err != nil {
		return nil, fmt.Errorf("user CA key: %w", err)
	}
	h, err := loadSigner(hostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("host CA key: %w", err)
	}
	return &LocalIssuer{user: u, host: h, now: time.Now}, nil
}

// NewLocalIssuerFromSigners is used in tests.
func NewLocalIssuerFromSigners(user, host ssh.Signer) *LocalIssuer {
	return &LocalIssuer{user: user, host: host, now: time.Now}
}

func loadSigner(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

func (l *LocalIssuer) UserCAPublicKey() ssh.PublicKey { return l.user.PublicKey() }

func (l *LocalIssuer) HostCAPublicKey() ssh.PublicKey {
	if l.host == nil {
		return nil
	}
	return l.host.PublicKey()
}

func (l *LocalIssuer) IssueUser(_ context.Context, r UserCertRequest) (*ssh.Certificate, error) {
	if r.PublicKey == nil || r.KeyID == "" || len(r.Principals) == 0 || r.TTL <= 0 {
		return nil, errors.New("ca: incomplete user cert request")
	}
	now := l.now()
	ext := r.Extensions
	if ext == nil {
		ext = DefaultUserExtensions()
	}
	crit := map[string]string{}
	if r.SourceAddress != "" {
		crit["source-address"] = r.SourceAddress
	}
	cert := &ssh.Certificate{
		Key:             r.PublicKey,
		Serial:          randomSerial(),
		CertType:        ssh.UserCert,
		KeyId:           r.KeyID,
		ValidPrincipals: r.Principals,
		ValidAfter:      uint64(now.Add(-1 * time.Minute).Unix()), // tolerate clock skew
		ValidBefore:     uint64(now.Add(r.TTL).Unix()),
		Permissions:     ssh.Permissions{CriticalOptions: crit, Extensions: ext},
	}
	if err := cert.SignCert(rand.Reader, l.user); err != nil {
		return nil, err
	}
	return cert, nil
}

func (l *LocalIssuer) IssueHost(_ context.Context, r HostCertRequest) (*ssh.Certificate, error) {
	if r.PublicKey == nil || len(r.Hostnames) == 0 || r.TTL <= 0 {
		return nil, errors.New("ca: incomplete host cert request")
	}
	now := l.now()
	cert := &ssh.Certificate{
		Key:             r.PublicKey,
		Serial:          randomSerial(),
		CertType:        ssh.HostCert,
		KeyId:           r.Hostnames[0],
		ValidPrincipals: r.Hostnames,
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(r.TTL).Unix()),
	}
	if err := cert.SignCert(rand.Reader, l.host); err != nil {
		return nil, err
	}
	return cert, nil
}

func randomSerial() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}
