// Package ca issues short-lived OpenSSH user and host certificates.
package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// UserCertRequest describes a user certificate to issue.
type UserCertRequest struct {
	PublicKey     ssh.PublicKey
	KeyID         string // "<username>@<device-id>" — shows up in sshd logs
	Principals    []string
	TTL           time.Duration
	SourceAddress string // optional critical option, comma-separated CIDRs
	// ForceCommand: optional critical option force-command; sshd runs it
	// instead of whatever the client asked for (the original request stays in
	// SSH_ORIGINAL_COMMAND). Workload certificates carry
	// "/usr/local/bin/sshtrust-node exec <profile>@<version>".
	ForceCommand string
	Extensions   map[string]string // permit-pty, permit-port-forwarding, ...
}

// MaxForceCommandLen bounds UserCertRequest.ForceCommand.
const MaxForceCommandLen = 512

// criticalOptions returns the critical options of r (never nil) and refuses a
// force-command no signer may embed: empty-after-set cannot happen (empty
// means "none"), control characters would let a value smuggle a second line
// into sshd logs and tools, and an unbounded value is an easy way to bloat a
// certificate.
func criticalOptions(r UserCertRequest) (map[string]string, error) {
	crit := map[string]string{}
	if r.SourceAddress != "" {
		crit["source-address"] = r.SourceAddress
	}
	if r.ForceCommand != "" {
		if len(r.ForceCommand) > MaxForceCommandLen {
			return nil, fmt.Errorf("ca: force-command dài quá %d byte", MaxForceCommandLen)
		}
		if strings.IndexFunc(r.ForceCommand, unicode.IsControl) >= 0 || !utf8.ValidString(r.ForceCommand) {
			return nil, errors.New("ca: force-command chứa ký tự điều khiển hoặc UTF-8 không hợp lệ")
		}
		crit["force-command"] = r.ForceCommand
	}
	return crit, nil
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

// UserExtensions returns the extensions of a user certificate. A certificate
// carrying a sensitive principal (prod, root, policy.sensitive) has no
// permit-agent-forwarding: a forwarded agent would let anyone with root on
// that server sign as the user for as long as the session lasts
// (docs/vi/dev/keys.md 3.4). permit-port-forwarding is kept.
func UserExtensions(sensitive bool) map[string]string {
	ext := DefaultUserExtensions()
	if sensitive {
		delete(ext, "permit-agent-forwarding")
	}
	return ext
}

// checkNames refuses principals/hostnames the signers must never join into one
// comma-separated list (Vault's valid_principals): empty names, a ',' (which
// Vault would split into two principals), whitespace and control characters.
// Defence in depth behind policy.ValidLegacyPrincipal and the server/host
// name rules.
func checkNames(kind string, names []string) error {
	for _, n := range names {
		if n == "" {
			return fmt.Errorf("ca: %s rỗng", kind)
		}
		if strings.Contains(n, ",") {
			return fmt.Errorf("ca: %s %q chứa dấu ','", kind, n)
		}
		if strings.IndexFunc(n, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return fmt.Errorf("ca: %s %q chứa khoảng trắng hoặc ký tự điều khiển", kind, n)
		}
	}
	return nil
}

// errSharedCAKey: one key must not be both the user CA and the host CA.
var errSharedCAKey = errors.New("ca: khóa User CA và Host CA là cùng một khóa; hai khóa phải tách biệt")

func sameKey(a, b ssh.PublicKey) bool {
	return a != nil && b != nil && bytes.Equal(a.Marshal(), b.Marshal())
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
	if sameKey(u.PublicKey(), h.PublicKey()) {
		return nil, errSharedCAKey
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
	if err := checkNames("principal", r.Principals); err != nil {
		return nil, err
	}
	now := l.now()
	ext := r.Extensions
	if ext == nil {
		ext = DefaultUserExtensions()
	}
	crit, err := criticalOptions(r)
	if err != nil {
		return nil, err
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
	if err := checkNames("hostname", r.Hostnames); err != nil {
		return nil, err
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

// randomSerial is never 0: ssh-keygen -k rejects serial 0, so such a
// certificate could not go on a KRL (R2-04).
func randomSerial() uint64 {
	for {
		var b [8]byte
		_, _ = rand.Read(b[:])
		if s := binary.BigEndian.Uint64(b[:]); s != 0 {
			return s
		}
	}
}
