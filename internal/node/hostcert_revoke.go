package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Revoked host certificates (docs/vi/dev/keys.md section 9). The CA revokes a host
// certificate when its server is deleted or renamed, its node client changes
// or its secret is rotated, and publishes the revoked serials as the Host CA's
// KRL at GET /v1/krl/host. A client that trusts the Host CA refuses such a
// certificate, so the node asks the same KRL on every check and renews a
// certificate that is on it, instead of serving it until it expires.
//
// The serial is checked by ssh-keygen -Q, which is the test ssh itself applies
// to RevokedHostKeys: a home-made KRL parser would be one more place to miss a
// revocation.

// revokedReason starts the reason of a renewal caused by a revocation (see check).
const revokedReason = "certificate revoked by the host CA"

// maxHostKRL bounds the downloaded Host CA KRL. It is far above the serials of
// host certificates still valid (host_ttl) and far below the 16 MiB of the
// general downloads: a larger answer is refused, never truncated.
const maxHostKRL = 4 << 20

// hostKRLTimeout bounds one download when the renewer has no client of its own.
const hostKRLTimeout = 20 * time.Second

// revocationReason returns "certificate revoked ..." when the Host CA's KRL
// lists cert, or "" when it does not, when the KRL cannot be checked (fail-open:
// the certificate is kept, expiry still renews it), or when the revocation loop
// guard holds the request back.
//
// Loop guard: a certificate obtained for a revoked one is itself checked on
// the next round. If it is revoked too (the CA keeps refusing or revoking), the
// next request waits defaultBackoff (or Backoff) of the streak, instead of
// asking the CA every minute. A certificate that is not revoked clears it.
func (r *HostCertRenewer) revocationReason(ctx context.Context, cert *ssh.Certificate, now time.Time) string {
	if r.KRLURL == "" {
		return ""
	}
	revoked, err := r.revokedByHostKRL(ctx, cert)
	if err != nil {
		// Logged every round while the KRL cannot be read: the operator sees why revocation is not checked.
		r.log().Warn("host CA KRL not checked: the current host certificate is kept (fail-open; it is still renewed near expiry)",
			"serial", cert.Serial, "err", err)
		return ""
	}
	if !revoked {
		r.issuedSerial, r.revokeStreak, r.revokeNext = 0, 0, time.Time{}
		return ""
	}
	if r.issuedSerial != 0 && cert.Serial == r.issuedSerial {
		// The certificate this node obtained is revoked already. Counted once: the wait below covers it.
		r.issuedSerial = 0
		r.revokeStreak++
		bo := defaultBackoff
		if r.Backoff != nil {
			bo = r.Backoff
		}
		wait := bo(r.revokeStreak)
		r.revokeNext = now.Add(wait)
		r.log().Warn("the host certificate obtained for a revoked one is revoked too; the next request waits",
			"serial", cert.Serial, "streak", r.revokeStreak, "wait", wait.String())
	}
	if now.Before(r.revokeNext) {
		return ""
	}
	return fmt.Sprintf("%s (serial %d)", revokedReason, cert.Serial)
}

// revokedByHostKRL downloads the Host CA's KRL and asks ssh-keygen -Q whether
// cert is on it. ssh-keygen answers "...: REVOKED" with exit status 1 for a
// revoked certificate and "ok" with status 0 otherwise; anything else (a
// missing ssh-keygen, an unreadable KRL) is an error.
func (r *HostCertRenewer) revokedByHostKRL(ctx context.Context, cert *ssh.Certificate) (bool, error) {
	hc := r.HTTP
	if hc == nil {
		hc = NewHTTPClient(hostKRLTimeout)
	}
	krl, err := fetchHostKRL(ctx, hc, r.KRLURL)
	if err != nil {
		return false, err
	}
	if _, err := ParseKRL(krl); err != nil {
		return false, fmt.Errorf("host CA KRL: %w", err)
	}
	// A private directory beside the certificate: same file system, and nothing is left behind.
	work, err := os.MkdirTemp(filepath.Dir(r.CertPath), ".sshtrust-krlcheck-*")
	if err != nil {
		return false, fmt.Errorf("host CA KRL check: %w", err)
	}
	defer os.RemoveAll(work)
	krlFile := filepath.Join(work, "host_ca.krl")
	certFile := filepath.Join(work, "host_cert.pub")
	if err := os.WriteFile(krlFile, krl, 0o600); err != nil {
		return false, fmt.Errorf("host CA KRL check: %w", err)
	}
	if err := os.WriteFile(certFile, ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		return false, fmt.Errorf("host CA KRL check: %w", err)
	}
	// The output names temporary paths: it is not logged, only the status is.
	out, err := r.run(ctx, []string{"ssh-keygen", "-Q", "-f", krlFile, certFile})
	switch {
	case strings.Contains(out, ": REVOKED"):
		return true, nil
	case err == nil:
		return false, nil
	default:
		return false, fmt.Errorf("ssh-keygen -Q failed (is openssh-client installed?): %w", err)
	}
}

// fetchHostKRL downloads url (the CA's GET /v1/krl/host) and refuses a non-200
// answer, an empty one, one over maxHostKRL and one that is not a KRL.
func fetchHostKRL(ctx context.Context, hc *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sshtrust-node")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("host CA KRL: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("host CA KRL: status %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxHostKRL+1))
	if err != nil {
		return nil, fmt.Errorf("host CA KRL: %w", err)
	}
	if len(b) > maxHostKRL {
		return nil, errors.New("host CA KRL larger than the node accepts")
	}
	if len(b) == 0 {
		return nil, errors.New("host CA KRL: empty response")
	}
	return b, nil
}
