package node

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// krlServer serves GET /v1/krl/host. The KRL is built by the real ssh-keygen
// (the same way the CA builds it), so the parsing is the one ssh uses.
type krlServer struct {
	t      *testing.T
	srv    *httptest.Server
	caPub  ssh.PublicKey
	body   []byte // served when status is 0
	status int    // non-zero: answer this status
	ver    uint64
}

func newKRLServer(t *testing.T, caPub ssh.PublicKey) *krlServer {
	k := &krlServer{t: t, caPub: caPub, ver: 1700000000}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/krl/host", func(w http.ResponseWriter, r *http.Request) {
		if k.status != 0 {
			http.Error(w, "denied", k.status)
			return
		}
		_, _ = w.Write(k.body)
	})
	k.srv = httptest.NewServer(mux)
	t.Cleanup(k.srv.Close)
	k.revoke()
	return k
}

// revoke makes the served KRL list exactly these serials (none: an empty KRL).
func (k *krlServer) revoke(serials ...uint64) {
	k.t.Helper()
	dir := k.t.TempDir()
	caFile := filepath.Join(dir, "ca.pub")
	if err := os.WriteFile(caFile, ssh.MarshalAuthorizedKey(k.caPub), 0o600); err != nil {
		k.t.Fatal(err)
	}
	var spec strings.Builder
	for _, s := range serials {
		fmt.Fprintf(&spec, "serial: %d\n", s)
	}
	specFile := filepath.Join(dir, "spec")
	if err := os.WriteFile(specFile, []byte(spec.String()), 0o600); err != nil {
		k.t.Fatal(err)
	}
	out := filepath.Join(dir, "krl")
	k.ver++
	cmd := exec.Command("ssh-keygen", "-q", "-k", "-z", fmt.Sprint(k.ver), "-f", out, "-s", caFile, specFile)
	if b, err := cmd.CombinedOutput(); err != nil {
		k.t.Fatalf("ssh-keygen -k: %v: %s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		k.t.Fatal(err)
	}
	k.body = b
}

// newRevokeRig is the hcRig with the Host CA KRL served by krlServer, and
// ssh-keygen run for real (the other commands stay with the fake runner).
func newRevokeRig(t *testing.T) (*hcRig, *krlServer) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	g := newHCRig(t)
	k := newKRLServer(t, g.ca.PublicKey())
	g.r.KRLURL = k.srv.URL + "/v1/krl/host"
	fake := g.r.Runner
	g.r.Runner = func(ctx context.Context, argv []string) (string, error) {
		if argv[0] == "ssh-keygen" {
			return ExecRunner(ctx, argv)
		}
		return fake(ctx, argv)
	}
	return g, k
}

func certSerial(t *testing.T, text string) uint64 {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := pk.(*ssh.Certificate)
	if !ok {
		t.Fatal("not a certificate")
	}
	return c.Serial
}

func TestHostCertRevokedIsRenewed(t *testing.T) {
	g, k := newRevokeRig(t)
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 1 || certSerial(t, g.readCert()) != 1 {
		t.Fatalf("first issue: hits=%d serial=%d", g.hits, certSerial(t, g.readCert()))
	}

	// The CA revokes the certificate in use (say its server was renamed): the next round asks again.
	k.revoke(1)
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("revoked certificate: hits = %d, want a new request", g.hits)
	}
	if s := certSerial(t, g.readCert()); s != 2 {
		t.Fatalf("certificate on disk has serial %d, want 2", s)
	}
	if !strings.Contains(g.logs.String(), "certificate revoked by the host CA (serial 1)") {
		t.Errorf("log does not give the revocation as the reason:\n%s", g.logs.String())
	}

	// The new certificate is not on the KRL: no further request.
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("good certificate: hits = %d, want no request", g.hits)
	}
}

func TestHostCertKRLFailureKeepsCertificate(t *testing.T) {
	g, k := newRevokeRig(t)
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	before := g.readCert()

	for _, tc := range []struct {
		name   string
		status int
		body   []byte
	}{
		{"status 500", http.StatusInternalServerError, nil},
		{"status 404 (CA without a Host CA)", http.StatusNotFound, nil},
		{"not a KRL", 0, []byte("<html>proxy error</html>")},
		{"empty body", 0, []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k.status, k.body = tc.status, tc.body
			g.advance(time.Minute)
			logs := g.logs.Len()
			if err := g.r.Run(ctx); err != nil {
				t.Fatalf("a KRL failure must not fail the round: %v", err)
			}
			if g.hits != 1 {
				t.Fatalf("hits = %d: no request while the KRL is unknown", g.hits)
			}
			if got := g.readCert(); got != before {
				t.Fatal("certificate changed although the KRL could not be read")
			}
			if !strings.Contains(g.logs.String()[logs:], "host CA KRL not checked") {
				t.Errorf("no WARN about the unchecked KRL:\n%s", g.logs.String()[logs:])
			}
		})
	}
	// A KRL that cannot be read still leaves expiry renewal working (fail-open for the revocation check only).
	k.status = 0
	k.revoke()
	g.advance(70 * time.Hour)
	k.status = http.StatusServiceUnavailable
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("near expiry with the KRL down: hits = %d, want a renewal", g.hits)
	}
}

func TestHostCertRevokedAgainBacksOff(t *testing.T) {
	g, k := newRevokeRig(t)
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	k.revoke(1)
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("hits = %d, want the renewal of serial 1", g.hits)
	}

	// The CA revokes the certificate it just issued too: the loop guard holds the next request back.
	k.revoke(1, 2)
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("hits = %d right after the revoked renewal, want the wait", g.hits)
	}
	g.advance(30 * time.Second)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("hits = %d before the backoff ended, want no request", g.hits)
	}
	g.advance(31 * time.Second)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 3 {
		t.Fatalf("hits = %d after the backoff, want one more request", g.hits)
	}
	if s := certSerial(t, g.readCert()); s != 3 {
		t.Fatalf("certificate serial = %d, want 3", s)
	}
	if n := strings.Count(g.logs.String(), "obtained for a revoked one is revoked too"); n != 1 {
		t.Errorf("loop warning logged %d times, want once", n)
	}
}

func TestHostCertRevokedAndCARefusesBacksOff(t *testing.T) {
	g, k := newRevokeRig(t)
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	before := g.readCert()
	k.revoke(1)
	g.status = http.StatusForbidden
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err == nil {
		t.Fatal("CA refused: want an error")
	}
	if g.hits != 2 || g.readCert() != before {
		t.Fatalf("refused renewal: hits=%d, certificate kept=%v", g.hits, g.readCert() == before)
	}
	// Failures back off (existing renewal backoff): no request in the next round.
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("hits = %d during the backoff, want none", g.hits)
	}
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err == nil || g.hits != 3 {
		t.Fatalf("after the backoff: err=%v hits=%d, want another refused request", err, g.hits)
	}
}

func TestHostCertNoKRLURLSkipsRevocation(t *testing.T) {
	g := newHCRig(t)
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.cmdCount("ssh-keygen -Q") != 0 || g.hits != 1 {
		t.Fatalf("without KRLURL: ssh-keygen calls=%d hits=%d", g.cmdCount("ssh-keygen -Q"), g.hits)
	}
}

func TestRevokedByHostKRLReadsSshKeygenAnswer(t *testing.T) {
	g, _ := newRevokeRig(t)
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	cert, _ := g.r.inspect(g.host.PublicKey(), []string{"web1.prod.example.com"}, g.clock)
	if cert == nil {
		t.Fatal("no certificate to check")
	}
	answers := []struct {
		name    string
		out     string
		err     error
		want    bool
		wantErr bool
	}{
		{"revoked", "/tmp/x/host_cert.pub (c): REVOKED", fmt.Errorf("exit status 1"), true, false},
		{"ok", "/tmp/x/host_cert.pub (c): ok", nil, false, false},
		{"ssh-keygen missing", "", fmt.Errorf("exec: ssh-keygen: not found"), false, true},
		{"KRL unreadable", "Unable to load KRL: bad", fmt.Errorf("exit status 255"), false, true},
	}
	for _, a := range answers {
		t.Run(a.name, func(t *testing.T) {
			g.r.Runner = func(context.Context, []string) (string, error) { return a.out, a.err }
			got, err := g.r.revokedByHostKRL(ctx, cert)
			if (err != nil) != a.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, a.wantErr)
			}
			if got != a.want {
				t.Fatalf("revoked = %v, want %v", got, a.want)
			}
		})
	}
}

func TestFetchHostKRLBounds(t *testing.T) {
	hc := NewHTTPClient(2 * time.Second)
	ctx := context.Background()

	t.Run("oversized is refused, not truncated", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, maxHostKRL+1))
		}))
		defer srv.Close()
		if _, err := fetchHostKRL(ctx, hc, srv.URL+"/v1/krl/host"); err == nil {
			t.Fatal("want an error for a KRL over the limit")
		}
	})
	t.Run("redirect to another host is refused", func(t *testing.T) {
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("SSHKRL\n\x00"))
		}))
		defer other.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/v1/krl/host", http.StatusFound)
		}))
		defer srv.Close()
		if _, err := fetchHostKRL(ctx, hc, srv.URL+"/v1/krl/host"); err == nil {
			t.Fatal("want an error: the KRL is only taken from the configured CA host")
		}
	})
	t.Run("not a KRL is refused by the caller", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not a krl"))
		}))
		defer srv.Close()
		b, err := fetchHostKRL(ctx, hc, srv.URL+"/v1/krl/host")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseKRL(b); err == nil {
			t.Fatal("ParseKRL accepted garbage")
		}
	})
}
