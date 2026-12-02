package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

const (
	// DefaultHostKeyPath is the sshd host key the certificate is issued for.
	DefaultHostKeyPath = "/etc/ssh/ssh_host_ecdsa_key"
	// HostCertFileName is the certificate's name inside the node directory; sshd
	// reads it through HostCertificate (deploy/sshd/sshtrust.conf).
	HostCertFileName = "ssh_host_ecdsa_key-cert.pub"

	maxHostSignResp = 64 << 10
	// maxHostnames mirrors policy.MaxHostnames (the CA refuses more).
	maxHostnames = 16
	// A certificate is renewed once less than 1/renewDivisor of its lifetime is left.
	renewDivisor = 3
	cmdTimeout   = 30 * time.Second
	maxCmdOutput = 2048
)

// CommandRunner runs an argv (never through a shell) and returns its combined
// output (truncated). Replaced in tests.
type CommandRunner func(ctx context.Context, argv []string) (string, error)

// ExecRunner is the production CommandRunner.
func ExecRunner(ctx context.Context, argv []string) (string, error) {
	if len(argv) == 0 {
		return "", errors.New("empty command")
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if len(s) > maxCmdOutput {
		s = s[:maxCmdOutput] + "..."
	}
	return s, err
}

// ParseCommand splits a command line into an argv for ExecRunner (whitespace
// separated, no quoting, no shell). "" and "none" mean "no command" (nil).
func ParseCommand(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "none") {
		return nil, nil
	}
	return strings.Fields(s), nil
}

// ParseHostNames splits a comma/whitespace separated list of host names.
func ParseHostNames(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}

// NormalizeHostnames lowercases, validates and de-duplicates the names (order
// kept). The rules mirror policy.NormalizeHostname of the CA: a DNS name or an
// IP literal, never a wildcard (OpenSSH would read it as a pattern inside a
// host certificate principal).
func NormalizeHostnames(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, h := range in {
		n, err := normalizeHostname(h)
		if err != nil {
			return nil, err
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no host names (-host-names / SSHTRUST_HOST_NAMES)")
	}
	if len(out) > maxHostnames {
		return nil, fmt.Errorf("too many host names (%d, max %d)", len(out), maxHostnames)
	}
	return out, nil
}

func normalizeHostname(h string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if n == "" || len(n) > 253 {
		return "", fmt.Errorf("invalid host name %q", h)
	}
	if ip := net.ParseIP(n); ip != nil {
		return ip.String(), nil
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid host name %q", h)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("invalid host name %q (letters, digits, '-' and '.' only; no wildcards)", h)
			}
		}
	}
	return n, nil
}

// LoadHostKey reads the private host key and returns a signer. Only ECDSA
// P-256 is accepted (the CA only certifies ecdsa-sha2-nistp256). The key
// material is never logged or put in an error.
func LoadHostKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading host key: %w", err)
	}
	raw, err := ssh.ParseRawPrivateKey(b)
	if err != nil {
		var pm *ssh.PassphraseMissingError
		if errors.As(err, &pm) {
			return nil, fmt.Errorf("host key %s is passphrase protected: not supported (sshd host keys have none)", path)
		}
		return nil, fmt.Errorf("host key %s is not a readable private key", path)
	}
	k, ok := raw.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("host key %s is %s, not ECDSA P-256: the CA certifies only ecdsa-sha2-nistp256 (create one: ssh-keygen -t ecdsa -b 256 -N '' -f %s)", path, keyKind(raw), path)
	}
	if k.Curve != elliptic.P256() {
		return nil, fmt.Errorf("host key %s is ECDSA %s, not P-256: the CA certifies only ecdsa-sha2-nistp256", path, k.Curve.Params().Name)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, fmt.Errorf("host key %s: %w", path, err)
	}
	if s.PublicKey().Type() != ssh.KeyAlgoECDSA256 {
		return nil, fmt.Errorf("host key %s: unexpected type %s", path, s.PublicKey().Type())
	}
	return s, nil
}

func keyKind(raw any) string {
	switch raw.(type) {
	case *ecdsa.PrivateKey:
		return "ECDSA"
	default:
		return strings.TrimPrefix(fmt.Sprintf("%T", raw), "*")
	}
}

// VerifyHostCert parses text (authorized_keys format) and verifies it as the
// host certificate this node asked for. It fails closed: the certificate must
// be a host certificate for exactly hostPub, with exactly the requested
// principals, no critical options, a finite validity that includes now, and a
// valid signature; when pins is not empty the signing CA key must match one of
// those SHA256 fingerprints. It does not apply the renewal threshold.
func VerifyHostCert(text string, hostPub ssh.PublicKey, hostnames, pins []string, now time.Time) (*ssh.Certificate, error) {
	pk, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		return nil, errors.New("not a valid authorized_keys line")
	}
	if len(opts) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("unexpected options or extra lines")
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("not a certificate")
	}
	if cert.CertType != ssh.HostCert {
		return nil, errors.New("not a host certificate (wrong certificate type)")
	}
	if !bytes.Equal(cert.Key.Marshal(), hostPub.Marshal()) {
		return nil, errors.New("certificate is for another key than the host key")
	}
	if len(cert.ValidPrincipals) != len(hostnames) {
		return nil, fmt.Errorf("principals %q differ from the requested host names %q", cert.ValidPrincipals, hostnames)
	}
	want := map[string]bool{}
	for _, h := range hostnames {
		want[h] = true
	}
	for _, p := range cert.ValidPrincipals {
		if !want[p] {
			return nil, fmt.Errorf("principals %q differ from the requested host names %q", cert.ValidPrincipals, hostnames)
		}
		delete(want, p)
	}
	if len(want) != 0 {
		return nil, fmt.Errorf("principals %q differ from the requested host names %q", cert.ValidPrincipals, hostnames)
	}
	if len(cert.CriticalOptions) != 0 {
		return nil, errors.New("certificate carries critical options")
	}
	if len(cert.Extensions) != 0 {
		return nil, errors.New("certificate carries extensions (a host certificate has none)")
	}
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return nil, errors.New("certificate never expires")
	}
	if cert.ValidBefore <= cert.ValidAfter {
		return nil, errors.New("certificate has an empty validity period")
	}
	if cert.SignatureKey == nil || cert.Signature == nil {
		return nil, errors.New("certificate is not signed")
	}
	if bytes.Equal(cert.SignatureKey.Marshal(), hostPub.Marshal()) {
		return nil, errors.New("certificate is signed by the host key itself, not by a CA")
	}
	if len(pins) > 0 {
		fp := ssh.FingerprintSHA256(cert.SignatureKey)
		pinned := false
		for _, p := range pins {
			if p == fp {
				pinned = true
				break
			}
		}
		if !pinned {
			return nil, fmt.Errorf("signed by CA key %s, which is not in the pinned host CA fingerprints", fp)
		}
	}
	checker := &ssh.CertChecker{Clock: func() time.Time { return now }}
	// CheckCert verifies the signature (against cert.SignatureKey, which the pin
	// above constrains), the validity window and the principal.
	if err := checker.CheckCert(cert.ValidPrincipals[0], cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// HostCertRenewer keeps the host certificate of the sshd host key fresh by
// asking the CA (POST /v1/hosts/sign). The node holds the host key (it proves
// possession with it) but never a CA key. Failures keep the current
// certificate: it stays valid until it expires.
type HostCertRenewer struct {
	CA        *CAClient
	Log       *slog.Logger
	URL       string   // full URL of /v1/hosts/sign
	KeyPath   string   // private host key (ECDSA P-256)
	CertPath  string   // where the certificate is written (HostCertificate in sshd)
	Hostnames []string // principals to request; normalized before use
	// Resolve supplies the names when Hostnames is empty (HostnameResolver.Resolve);
	// asked on every check. With neither, the renewer fails.
	Resolve func(ctx context.Context) ([]string, error)
	Pins    []string // host CA SHA256 fingerprints; empty = not pinned
	// KRLURL is GET /v1/krl/host of the CA (the Host CA's KRL, docs/vi/dev/keys.md section 9). Each check asks
	// it whether the current certificate is revoked (see hostcert_revoke.go). Empty = not checked.
	KRLURL string
	// HTTP fetches KRLURL (public: no token is sent). nil = NewHTTPClient.
	HTTP *http.Client
	// CheckCmd (sshd -t) must pass before ReloadCmd runs; both are argv lists
	// (no shell). An empty ReloadCmd means sshd is not reloaded.
	CheckCmd  []string
	ReloadCmd []string
	// StateCmd (optional, e.g. "systemctl is-active <unit>") is asked before a pending reload. When
	// its output is "inactive", "failed" or "unknown" sshd is not running: nothing is reloaded and
	// the pending reload is dropped, because sshd reads HostCertificate when it starts (and a
	// socket-activated sshd reads it per connection). Empty = always check and reload.
	StateCmd []string
	Runner   CommandRunner                    // nil = ExecRunner
	Now      func() time.Time                 // nil = time.Now
	Backoff  func(failures int) time.Duration // nil = defaultBackoff

	failures      int
	nextTry       time.Time
	reloadPending bool
	started       bool // the first check of this process has happened
	// Revocation loop guard (hostcert_revoke.go): issuedSerial is the serial of the certificate
	// written last; revokeStreak counts renewals whose new certificate came back revoked, and
	// revokeNext holds further revocation-driven requests until then.
	issuedSerial uint64
	revokeStreak int
	revokeNext   time.Time
}

func defaultBackoff(failures int) time.Duration {
	d := time.Minute << min(failures-1, 4) // 1m, 2m, 4m, 8m, 16m
	return min(d, 15*time.Minute)
}

func (r *HostCertRenewer) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *HostCertRenewer) run(ctx context.Context, argv []string) (string, error) {
	if r.Runner != nil {
		return r.Runner(ctx, argv)
	}
	return ExecRunner(ctx, argv)
}

// Run checks the certificate once and renews it when needed (see
// renewalReason). A returned error never touches the existing certificate. After
// a failure further attempts wait an exponential backoff (the CA rate limits
// hosts.sign), so calling Run every sync interval is fine.
func (r *HostCertRenewer) Run(ctx context.Context) error {
	now := r.now()
	if r.failures > 0 && now.Before(r.nextTry) {
		return nil
	}
	err := r.check(ctx, now)
	if err != nil {
		r.failures++
		bo := defaultBackoff
		if r.Backoff != nil {
			bo = r.Backoff
		}
		r.nextTry = now.Add(bo(r.failures))
		return err
	}
	r.failures = 0
	return nil
}

func (r *HostCertRenewer) check(ctx context.Context, now time.Time) error {
	signer, err := LoadHostKey(r.KeyPath)
	if err != nil {
		return err
	}
	pub := signer.PublicKey()
	hostnames := r.Hostnames
	if len(hostnames) == 0 && r.Resolve != nil {
		if hostnames, err = r.Resolve(ctx); err != nil {
			return err
		}
	}
	names, err := NormalizeHostnames(hostnames)
	if err != nil {
		return err
	}
	current, reason := r.inspect(pub, names, now)
	if reason == "" {
		// Usable and not near expiry: a revocation by the Host CA still makes it worthless.
		reason = r.revocationReason(ctx, current, now)
	}
	first := !r.started
	r.started = true
	if reason == "" {
		// A restart loses reloadPending: the file may have been written (or renewed) by the previous
		// process whose reload then failed or never ran, and sshd keeps serving the certificate it
		// loaded at its own start. So the first check of every process reloads once when the certificate
		// is good; the reload is idempotent and still goes through "sshd -t".
		if first {
			r.reloadPending = true
		}
		return r.retryReload(ctx)
	}
	r.log().Info("requesting host certificate", "reason", reason, "hostnames", names, "key", ssh.FingerprintSHA256(pub))
	cert, err := r.request(ctx, signer, names, now)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(r.CertPath), 0o755); err != nil {
		return err
	}
	changed, err := WriteFileAtomic(r.CertPath, ssh.MarshalAuthorizedKey(cert), 0o644)
	if err != nil {
		return fmt.Errorf("writing host certificate: %w", err)
	}
	r.log().Info("host certificate ready", "path", r.CertPath, "changed", changed, "serial", cert.Serial,
		"principals", cert.ValidPrincipals, "valid_before", time.Unix(int64(cert.ValidBefore), 0).UTC().Format(time.RFC3339),
		"ca", ssh.FingerprintSHA256(cert.SignatureKey))
	// Only a certificate obtained because the previous one was revoked is checked for revocation
	// on the next round by the loop guard (hostcert_revoke.go).
	r.issuedSerial = 0
	if strings.HasPrefix(reason, revokedReason) {
		r.issuedSerial = cert.Serial
	}
	if changed {
		r.reloadPending = true
	}
	return r.retryReload(ctx)
}

func (r *HostCertRenewer) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

// inspect returns the current certificate (nil when there is none usable) and
// why a new one is needed: "" when the current one is fine, i.e. it exists,
// verifies for this key and these names (and the pinned CA), and more than 1/3
// of its lifetime is left. Revocation is not part of it (see revocationReason).
func (r *HostCertRenewer) inspect(pub ssh.PublicKey, names []string, now time.Time) (*ssh.Certificate, string) {
	b, err := os.ReadFile(r.CertPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "no certificate yet"
	}
	if err != nil {
		return nil, "certificate unreadable: " + err.Error()
	}
	cert, err := VerifyHostCert(string(b), pub, names, r.Pins, now)
	if err != nil {
		return nil, "current certificate unusable: " + err.Error()
	}
	total := int64(cert.ValidBefore) - int64(cert.ValidAfter)
	left := int64(cert.ValidBefore) - now.Unix()
	if left*renewDivisor < total {
		return cert, fmt.Sprintf("less than 1/%d of the lifetime left (%s)", renewDivisor, (time.Duration(left) * time.Second).String())
	}
	return cert, ""
}

// request signs the proof with the host key, calls the CA and verifies the
// answer before anything is written.
func (r *HostCertRenewer) request(ctx context.Context, signer ssh.Signer, names []string, now time.Time) (*ssh.Certificate, error) {
	pub := signer.PublicKey()
	ts := now.Unix()
	proof, err := api.Prove(signer, api.HostSignMessage(ts, names, pub))
	if err != nil {
		return nil, fmt.Errorf("signing proof: %w", err)
	}
	body, err := json.Marshal(api.HostSignRequest{
		HostPublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Hostnames:     names, Timestamp: ts, Proof: proof,
	})
	if err != nil {
		return nil, err
	}
	resp, err := r.CA.do(ctx, http.MethodPost, r.URL, body, maxHostSignResp)
	if err != nil {
		var he *HTTPError
		if isStaleTokenRefusal(err) {
			return nil, fmt.Errorf("requesting host certificate: %w (the CA refused the token even after a new one was fetched with the current secret: check that the client secret file holds the secret of this node's client)", err)
		}
		if errors.As(err, &he) && he.Status == http.StatusForbidden {
			reason := ""
			if he.Detail != "" {
				reason = fmt.Sprintf(": %q", he.Detail)
			}
			return nil, fmt.Errorf("requesting host certificate: %w%s (the CA certifies only the hostname of this node's server in its registry, which must be within policy.host_allow, or names listed in a policy.hosts entry of this client; asked for %q: check the server's hostname in the admin portal, or set -host-names / SSHTRUST_HOST_NAMES to exactly that hostname; see deploy/README-node.md)", err, reason, names)
		}
		return nil, fmt.Errorf("requesting host certificate: %w", err)
	}
	var hs api.HostSignResponse
	if err := json.Unmarshal(resp, &hs); err != nil {
		return nil, errors.New("host certificate response is not valid JSON")
	}
	cert, err := VerifyHostCert(hs.Certificate, pub, names, r.Pins, now)
	if err != nil {
		return nil, fmt.Errorf("rejecting the CA's host certificate (nothing written): %w", err)
	}
	return cert, nil
}

// retryReload reloads sshd when a new certificate file is waiting to be read.
// The file is never removed on failure: the old certificate stays valid until
// it expires, and sshd keeps serving it from memory until a reload succeeds.
func (r *HostCertRenewer) retryReload(ctx context.Context) error {
	if !r.reloadPending {
		return nil
	}
	if len(r.ReloadCmd) == 0 {
		r.reloadPending = false
		return nil
	}
	if len(r.StateCmd) > 0 {
		out, err := r.run(ctx, r.StateCmd)
		state := strings.TrimSpace(out)
		switch state {
		case "inactive", "failed", "unknown":
			// The certificate file is already written: a sshd started later reads it.
			r.reloadPending = false
			r.log().Info("sshd is not running: nothing to reload, it reads the host certificate when it starts", "state", state)
			return nil
		}
		if err != nil {
			return fmt.Errorf("checking sshd with %q failed (certificate file kept, reload retried later): %w: %s", strings.Join(r.StateCmd, " "), err, out)
		}
	}
	if len(r.CheckCmd) > 0 {
		if out, err := r.run(ctx, r.CheckCmd); err != nil {
			return fmt.Errorf("not reloading sshd, %q failed (certificate file kept): %w: %s", strings.Join(r.CheckCmd, " "), err, out)
		}
	}
	if out, err := r.run(ctx, r.ReloadCmd); err != nil {
		return fmt.Errorf("reloading sshd with %q failed (certificate file kept; sshd serves the old one until a reload works): %w: %s", strings.Join(r.ReloadCmd, " "), err, out)
	}
	r.reloadPending = false
	r.log().Info("sshd reloaded for the new host certificate")
	return nil
}
