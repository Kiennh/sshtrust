package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// Everything here uses keys generated on the spot; no real CA or host key is read.

func newECDSAKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newP256Signer(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(newECDSAKey(t, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// writeKey writes priv as an OpenSSH private key file (what ssh-keygen makes).
func writeKey(t *testing.T, path string, priv any, pass string) {
	t.Helper()
	var blk *pem.Block
	var err error
	if pass == "" {
		blk, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
}

// hcEnv is a fake CA (POST /v1/hosts/sign plus a token endpoint) and a mutable clock.
type hcEnv struct {
	t       *testing.T
	srv     *httptest.Server
	clock   time.Time
	ca      ssh.Signer
	ttl     time.Duration
	status  int                      // non-zero: answer this status instead of a certificate
	mutate  func(c *ssh.Certificate) // before signing
	post    func(c *ssh.Certificate) // after signing (breaks the signature)
	raw     func(text string) string // rewrites the certificate text in the answer
	fixed   string                   // if set, always answer this certificate text
	hits    int
	lastReq api.HostSignRequest
	// principals is the body of GET /v1/node/principals (empty: 404, like a CA without servers).
	principals   string
	principalsHi int // number of GET /v1/node/principals requests
}

func newHCEnv(t *testing.T) *hcEnv {
	e := &hcEnv{t: t, clock: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), ca: newP256Signer(t), ttl: 90 * time.Hour}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "token_type": "Bearer", "expires_in": 300})
	})
	mux.HandleFunc("POST /v1/hosts/sign", e.handleSign)
	mux.HandleFunc("GET /v1/node/principals", func(w http.ResponseWriter, r *http.Request) {
		e.principalsHi++
		if e.principals == "" {
			http.Error(w, "none", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(e.principals))
	})
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

// The tests are sequential: the handler runs while the test goroutine waits for the HTTP answer
// (the race detector models that as a happens-before edge), so plain fields are enough.
func (e *hcEnv) now() time.Time { return e.clock }

func (e *hcEnv) advance(d time.Duration) { e.clock = e.clock.Add(d) }

func (e *hcEnv) handleSign(w http.ResponseWriter, r *http.Request) {
	e.hits++
	if r.Header.Get("Authorization") != "Bearer tok" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	if e.status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(e.status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "denied"})
		return
	}
	var req api.HostSignRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	e.lastReq = req
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.HostPublicKey))
	if err != nil || pub.Type() != ssh.KeyAlgoECDSA256 {
		http.Error(w, "bad key", http.StatusBadRequest)
		return
	}
	// The same proof check the real CA does.
	if err := api.VerifyProof(pub, api.HostSignMessage(req.Timestamp, req.Hostnames, pub), req.Timestamp, req.Proof, e.clock); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	text := e.fixed
	if text == "" {
		cert := &ssh.Certificate{
			Key: pub, Serial: uint64(e.hits), CertType: ssh.HostCert, KeyId: req.Hostnames[0],
			ValidPrincipals: req.Hostnames,
			ValidAfter:      uint64(e.clock.Add(-5 * time.Minute).Unix()),
			ValidBefore:     uint64(e.clock.Add(e.ttl).Unix()),
		}
		if e.mutate != nil {
			e.mutate(cert)
		}
		if err := cert.SignCert(rand.Reader, e.ca); err != nil {
			e.t.Error(err)
			http.Error(w, "sign", http.StatusInternalServerError)
			return
		}
		if e.post != nil {
			e.post(cert)
		}
		text = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	}
	if e.raw != nil {
		text = e.raw(text)
	}
	_ = json.NewEncoder(w).Encode(api.HostSignResponse{Certificate: text, Hostnames: req.Hostnames})
}

type hcRig struct {
	*hcEnv
	dir, keyPath, certPath string
	host                   ssh.Signer
	r                      *HostCertRenewer
	runs                   [][]string // commands the runner saw, joined
	runErr                 map[string]error
	outs                   map[string]string // stdout per command (default "out")
	logs                   *bytes.Buffer
}

func newHCRig(t *testing.T, hostnames ...string) *hcRig {
	t.Helper()
	e := newHCEnv(t)
	dir := t.TempDir()
	g := &hcRig{hcEnv: e, dir: dir, keyPath: filepath.Join(dir, "host_key"), certPath: filepath.Join(dir, "sshtrust", HostCertFileName),
		runErr: map[string]error{}, outs: map[string]string{}, logs: &bytes.Buffer{}}
	hk := newECDSAKey(t, elliptic.P256())
	writeKey(t, g.keyPath, hk, "")
	g.host, _ = ssh.NewSignerFromKey(hk)
	hc := NewHTTPClient(2 * time.Second)
	if len(hostnames) == 0 {
		hostnames = []string{"Web1.Prod.Example.com."}
	}
	g.r = &HostCertRenewer{
		CA:  &CAClient{HTTP: hc, Tokens: &TokenSource{Client: hc, TokenURL: e.srv.URL + "/token", ClientID: "n", Secret: SecretFromValue("s")}},
		Log: slog.New(slog.NewTextHandler(g.logs, nil)),
		URL: e.srv.URL + "/v1/hosts/sign", KeyPath: g.keyPath, CertPath: g.certPath, Hostnames: hostnames,
		CheckCmd: []string{"sshd", "-t"}, ReloadCmd: []string{"systemctl", "reload", "ssh"},
		Now: e.now,
		Runner: func(_ context.Context, argv []string) (string, error) {
			c := strings.Join(argv, " ")
			g.runs = append(g.runs, argv)
			out, ok := g.outs[c]
			if !ok {
				out = "out"
			}
			return out, g.runErr[c]
		},
	}
	return g
}

func (g *hcRig) cmdCount(c string) int {
	n := 0
	for _, a := range g.runs {
		if strings.Join(a, " ") == c {
			n++
		}
	}
	return n
}

func (g *hcRig) readCert() string {
	g.t.Helper()
	b, err := os.ReadFile(g.certPath)
	if err != nil {
		g.t.Fatal(err)
	}
	return string(b)
}

func TestHostCertFirstIssue(t *testing.T) {
	g := newHCRig(t)
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	// File: 0644, a verified host certificate for exactly the normalized name.
	st, err := os.Stat(g.certPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v, want 0644", st.Mode().Perm())
	}
	cert, err := VerifyHostCert(g.readCert(), g.host.PublicKey(), []string{"web1.prod.example.com"}, nil, g.now())
	if err != nil {
		t.Fatalf("written certificate does not verify: %v", err)
	}
	if got := g.lastReq.Hostnames; len(got) != 1 || got[0] != "web1.prod.example.com" {
		t.Errorf("requested hostnames = %q, want the normalized name", got)
	}
	if cert.CertType != ssh.HostCert {
		t.Error("not a host cert")
	}
	// sshd was tested, then reloaded, once each, in that order.
	if len(g.runs) != 2 || strings.Join(g.runs[0], " ") != "sshd -t" || strings.Join(g.runs[1], " ") != "systemctl reload ssh" {
		t.Errorf("commands = %v, want sshd -t then systemctl reload ssh", g.runs)
	}
	// The private host key never reaches the logs.
	kb, _ := os.ReadFile(g.keyPath)
	for _, line := range strings.Split(string(kb), "\n") {
		if len(line) > 20 && !strings.HasPrefix(line, "-----") && strings.Contains(g.logs.String(), line) {
			t.Fatalf("log contains private key material: %q", line)
		}
	}
	// A second run with a fresh certificate: no CA call, no reload.
	hits := g.hits
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g.hits != hits || len(g.runs) != 2 {
		t.Errorf("fresh certificate triggered work: hits %d->%d, commands %v", hits, g.hits, g.runs)
	}
}

func TestHostCertRenewsAtOneThird(t *testing.T) {
	g := newHCRig(t)
	g.ttl = 90 * time.Hour // lifetime 90h5m; threshold: 30h1m40s left
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	first := g.readCert()
	g.advance(59 * time.Hour) // 31h left: more than a third
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 1 || g.readCert() != first {
		t.Fatalf("renewed too early (hits=%d)", g.hits)
	}
	g.advance(2 * time.Hour) // 29h left: less than a third
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 || g.readCert() == first {
		t.Fatalf("did not renew below 1/3 (hits=%d)", g.hits)
	}
	if n := g.cmdCount("systemctl reload ssh"); n != 2 {
		t.Errorf("reloads = %d, want 2 (one per changed file)", n)
	}
}

// restart returns a renewer over the same files with no in-memory state, like a restarted process.
func (g *hcRig) restart() *HostCertRenewer {
	r := *g.r
	r.failures, r.nextTry, r.reloadPending, r.started = 0, time.Time{}, false, false
	g.r = &r
	return g.r
}

func TestHostCertRestartKeepsFreshCert(t *testing.T) {
	g := newHCRig(t)
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := g.readCert()
	r2 := g.restart()
	if err := r2.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g.hits != 1 || g.readCert() != old {
		t.Errorf("restart re-requested a fresh certificate (hits=%d)", g.hits)
	}
	// The first check of the new process reloads sshd once (it may never have loaded this file) ...
	if n := g.cmdCount("systemctl reload ssh"); n != 2 {
		t.Errorf("reloads after a restart = %d, want 2 (one at first issue, one at start-up)", n)
	}
	// ... and only once.
	g.advance(2 * time.Minute)
	if err := r2.Run(context.Background()); err != nil || g.cmdCount("systemctl reload ssh") != 2 {
		t.Errorf("reload repeated after the start-up reload: err=%v", err)
	}
}

func TestHostCertReloadFailedThenRestartStillReloads(t *testing.T) {
	g := newHCRig(t)
	g.runErr["systemctl reload ssh"] = errors.New("exit 1")
	if err := g.r.Run(context.Background()); err == nil {
		t.Fatal("expected the reload error")
	}
	// The process dies here: reloadPending is gone. The new one must still reload.
	delete(g.runErr, "systemctl reload ssh")
	g.runs = nil
	if err := g.restart().Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g.hits != 1 || g.cmdCount("sshd -t") != 1 || g.cmdCount("systemctl reload ssh") != 1 {
		t.Errorf("hits=%d commands=%v, want no new request and sshd -t + reload", g.hits, g.runs)
	}
	// A start-up reload that cannot pass sshd -t is retried later, never skipped.
	g2 := newHCRig(t)
	if err := g2.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	g2.runErr["sshd -t"] = errors.New("exit 255")
	if err := g2.restart().Run(context.Background()); err == nil {
		t.Fatal("expected sshd -t failure to be reported")
	}
	delete(g2.runErr, "sshd -t")
	g2.advance(2 * time.Minute)
	n := g2.cmdCount("systemctl reload ssh")
	if err := g2.r.Run(context.Background()); err != nil || g2.cmdCount("systemctl reload ssh") != n+1 {
		t.Errorf("reload not retried after sshd -t recovered: err=%v", err)
	}
}

func TestHostCertRenewsWhenUnusable(t *testing.T) {
	ctx := context.Background()
	t.Run("expired", func(t *testing.T) {
		g := newHCRig(t)
		g.ttl = time.Hour
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		g.advance(2 * time.Hour)
		g.ttl = 90 * time.Hour
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if g.hits != 2 {
			t.Errorf("hits = %d, want 2", g.hits)
		}
	})
	t.Run("host key changed", func(t *testing.T) {
		g := newHCRig(t)
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		writeKey(t, g.keyPath, newECDSAKey(t, elliptic.P256()), "")
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if g.hits != 2 {
			t.Errorf("hits = %d, want 2", g.hits)
		}
		pk, _ := LoadHostKey(g.keyPath)
		if _, err := VerifyHostCert(g.readCert(), pk.PublicKey(), []string{"web1.prod.example.com"}, nil, g.now()); err != nil {
			t.Errorf("new certificate is not for the new key: %v", err)
		}
	})
	t.Run("host names changed", func(t *testing.T) {
		g := newHCRig(t)
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		g.r.Hostnames = []string{"web1.prod.example.com", "10.0.0.5"}
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if g.hits != 2 || len(g.lastReq.Hostnames) != 2 {
			t.Errorf("hits = %d, hostnames = %q", g.hits, g.lastReq.Hostnames)
		}
	})
	t.Run("garbage file", func(t *testing.T) {
		g := newHCRig(t)
		_ = os.MkdirAll(filepath.Dir(g.certPath), 0o755)
		_ = os.WriteFile(g.certPath, []byte("garbage\n"), 0o644)
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if g.hits != 1 {
			t.Errorf("hits = %d, want 1", g.hits)
		}
	})
	t.Run("signed by a CA that is no longer pinned", func(t *testing.T) {
		g := newHCRig(t)
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		newCA := newP256Signer(t)
		g.ca = newCA
		g.r.Pins = []string{ssh.FingerprintSHA256(newCA.PublicKey())}
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if g.hits != 2 {
			t.Errorf("hits = %d, want 2 (old cert is from an unpinned CA)", g.hits)
		}
	})
}

func TestHostCertRejectsBadCertificates(t *testing.T) {
	other := newP256Signer(t).PublicKey()
	cases := []struct {
		name string
		g    func(g *hcRig)
		want string
	}{
		{"wrong principal", func(g *hcRig) {
			g.mutate = func(c *ssh.Certificate) { c.ValidPrincipals = []string{"other.example.com"} }
		}, "principals"},
		{"extra principal", func(g *hcRig) {
			g.mutate = func(c *ssh.Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "evil.example.com") }
		}, "principals"},
		{"wildcard principal", func(g *hcRig) { g.mutate = func(c *ssh.Certificate) { c.ValidPrincipals = []string{"*"} } }, "principals"},
		{"wrong key", func(g *hcRig) { g.mutate = func(c *ssh.Certificate) { c.Key = other } }, "another key"},
		{"user certificate", func(g *hcRig) { g.mutate = func(c *ssh.Certificate) { c.CertType = ssh.UserCert } }, "not a host certificate"},
		{"expired", func(g *hcRig) {
			g.mutate = func(c *ssh.Certificate) {
				c.ValidAfter = uint64(g.now().Add(-2 * time.Hour).Unix())
				c.ValidBefore = uint64(g.now().Add(-time.Hour).Unix())
			}
		}, "expired"},
		{"not yet valid", func(g *hcRig) {
			g.mutate = func(c *ssh.Certificate) {
				c.ValidAfter = uint64(g.now().Add(time.Hour).Unix())
				c.ValidBefore = uint64(g.now().Add(2 * time.Hour).Unix())
			}
		}, "not yet valid"},
		{"never expires", func(g *hcRig) { g.mutate = func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity } }, "never expires"},
		{"critical option", func(g *hcRig) {
			g.mutate = func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "/bin/true"} }
		}, "critical options"},
		{"extensions", func(g *hcRig) {
			g.mutate = func(c *ssh.Certificate) { c.Extensions = map[string]string{"permit-pty": ""} }
		}, "extensions"},
		{"signed by the host key itself", func(g *hcRig) { g.ca = g.host }, "host key itself"},
		{"signature broken after signing", func(g *hcRig) { g.post = func(c *ssh.Certificate) { c.ValidBefore++ } }, "signature"},
		{"CA not pinned", func(g *hcRig) { g.r.Pins = []string{ssh.FingerprintSHA256(other)} }, "pinned"},
		{"not a certificate (plain key)", func(g *hcRig) {
			g.raw = func(string) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(g.host.PublicKey()))) }
		}, "not a certificate"},
		{"garbage", func(g *hcRig) { g.raw = func(string) string { return "not a cert" } }, "authorized_keys"},
		{"empty", func(g *hcRig) { g.raw = func(string) string { return "" } }, "authorized_keys"},
		{"two lines", func(g *hcRig) { g.raw = func(s string) string { return s + "\n" + s } }, "extra"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newHCRig(t)
			tc.g(g)
			err := g.r.Run(context.Background())
			if err == nil {
				t.Fatal("bad certificate accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
			if _, statErr := os.Stat(g.certPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Error("a rejected certificate was written")
			}
			if len(g.runs) != 0 {
				t.Errorf("sshd commands ran for a rejected certificate: %v", g.runs)
			}
		})
	}
}

func TestHostCertPinnedCAAccepted(t *testing.T) {
	g := newHCRig(t)
	g.r.Pins = []string{ssh.FingerprintSHA256(newP256Signer(t).PublicKey()), ssh.FingerprintSHA256(g.ca.PublicKey())}
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatalf("pinned CA (second of two pins) rejected: %v", err)
	}
}

func TestHostCertCAFailureKeepsOldAndBacksOff(t *testing.T) {
	g := newHCRig(t)
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	old := g.readCert()
	g.advance(70 * time.Hour) // below 1/3: renewal due
	g.status = http.StatusForbidden
	err := g.r.Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "policy.host_allow") || !strings.Contains(err.Error(), `"denied"`) {
		t.Fatalf("error = %v, want a 403 with the host_allow hint and the CA's reason", err)
	}
	if g.readCert() != old {
		t.Fatal("old certificate was changed by a failed renewal")
	}
	if n := g.cmdCount("systemctl reload ssh"); n != 1 {
		t.Errorf("failed renewal reloaded sshd (%d reloads)", n)
	}
	// Backoff: an immediate retry does not call the CA.
	hits := g.hits
	if err := g.r.Run(ctx); err != nil || g.hits != hits {
		t.Fatalf("retry inside the backoff: err=%v hits %d->%d", err, hits, g.hits)
	}
	// After the backoff the CA is asked again; a 5xx is also just an error.
	g.advance(2 * time.Minute)
	g.status = http.StatusInternalServerError
	if err := g.r.Run(ctx); err == nil || g.hits != hits+1 {
		t.Fatalf("after the backoff: err=%v hits=%d", err, g.hits)
	}
	if g.readCert() != old {
		t.Fatal("old certificate was changed by a failed renewal")
	}
	// The CA recovers: the next attempt (after a longer backoff) succeeds and resets the state.
	g.status = 0
	g.advance(20 * time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.readCert() == old || g.r.failures != 0 {
		t.Fatalf("not renewed after recovery (failures=%d)", g.r.failures)
	}
}

func TestHostCertCADownKeepsOld(t *testing.T) {
	g := newHCRig(t)
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := g.readCert()
	g.advance(70 * time.Hour)
	g.srv.Close() // CA down
	if err := g.r.Run(context.Background()); err == nil {
		t.Fatal("expected an error with the CA down")
	}
	if g.readCert() != old {
		t.Fatal("old certificate was changed while the CA was down")
	}
}

func TestHostCertReloadOnlyWhenFileChanged(t *testing.T) {
	g := newHCRig(t)
	ctx := context.Background()
	// The CA answers the very same certificate every time, so a renewal that
	// rewrites identical bytes must not reload sshd.
	g.ttl = 90 * time.Hour
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	g.fixed = strings.TrimSpace(g.readCert())
	g.advance(65 * time.Hour) // below 1/3 of the lifetime but still valid
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("hits = %d, want a renewal request", g.hits)
	}
	if n := g.cmdCount("systemctl reload ssh"); n != 1 {
		t.Errorf("reloads = %d, want 1: an unchanged file must not reload sshd", n)
	}
}

func TestHostCertReloadFailureKeepsCertAndRetries(t *testing.T) {
	ctx := context.Background()
	t.Run("reload fails", func(t *testing.T) {
		g := newHCRig(t)
		g.runErr["systemctl reload ssh"] = errors.New("exit 1")
		err := g.r.Run(ctx)
		if err == nil || !strings.Contains(err.Error(), "reloading sshd") {
			t.Fatalf("error = %v, want a reload error", err)
		}
		if _, e := os.Stat(g.certPath); e != nil {
			t.Fatal("certificate removed after a reload failure")
		}
		// Later (after the backoff): no new CA request, only the reload is retried.
		delete(g.runErr, "systemctl reload ssh")
		g.advance(2 * time.Minute)
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if g.hits != 1 || g.cmdCount("systemctl reload ssh") != 2 {
			t.Errorf("hits=%d reloads=%d, want 1 request and a second reload", g.hits, g.cmdCount("systemctl reload ssh"))
		}
		// And it is not retried again.
		g.advance(2 * time.Minute)
		if err := g.r.Run(ctx); err != nil || g.cmdCount("systemctl reload ssh") != 2 {
			t.Errorf("reload repeated: err=%v", err)
		}
	})
	t.Run("sshd -t fails: no reload", func(t *testing.T) {
		g := newHCRig(t)
		g.runErr["sshd -t"] = errors.New("exit 255")
		if err := g.r.Run(ctx); err == nil {
			t.Fatal("expected an error")
		}
		if g.cmdCount("systemctl reload ssh") != 0 {
			t.Error("sshd reloaded although sshd -t failed")
		}
		if _, e := os.Stat(g.certPath); e != nil {
			t.Fatal("certificate removed after sshd -t failed")
		}
	})
	t.Run("no reload command", func(t *testing.T) {
		g := newHCRig(t)
		g.r.ReloadCmd, g.r.CheckCmd = nil, nil
		if err := g.r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if len(g.runs) != 0 {
			t.Errorf("commands ran: %v", g.runs)
		}
	})
}

func TestLoadHostKeyRejectsOtherKeys(t *testing.T) {
	dir := t.TempDir()
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name string
		key  any
		pass string
		want string
	}{
		{"ed25519", ed, "", "not ECDSA P-256"},
		{"ecdsa P-384", newECDSAKey(t, elliptic.P384()), "", "not P-256"},
		{"passphrase", newECDSAKey(t, elliptic.P256()), "pw", "passphrase"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_"))
			writeKey(t, p, tc.key, tc.pass)
			_, err := LoadHostKey(p)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			b, _ := os.ReadFile(p)
			for _, line := range strings.Split(string(b), "\n") {
				if len(line) > 20 && !strings.HasPrefix(line, "-----") && strings.Contains(err.Error(), line) {
					t.Fatal("error contains private key material")
				}
			}
		})
	}
	if err := os.WriteFile(filepath.Join(dir, "junk"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostKey(filepath.Join(dir, "junk")); err == nil {
		t.Error("junk accepted as a key")
	}
	if _, err := LoadHostKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing key accepted")
	}
	p := filepath.Join(dir, "ok")
	writeKey(t, p, newECDSAKey(t, elliptic.P256()), "")
	if s, err := LoadHostKey(p); err != nil || s.PublicKey().Type() != ssh.KeyAlgoECDSA256 {
		t.Errorf("P-256 key rejected: %v", err)
	}
}

func TestHostCertBadHostKeyIsAnErrorNotARequest(t *testing.T) {
	g := newHCRig(t)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	writeKey(t, g.keyPath, ed, "")
	if err := g.r.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Fatalf("error = %v, want a P-256 message", err)
	}
	if g.hits != 0 {
		t.Error("CA was called with an unusable host key")
	}
}

func TestNormalizeHostnames(t *testing.T) {
	got, err := NormalizeHostnames([]string{" Web1.Example.COM. ", "web1.example.com", "10.0.0.5", "2001:DB8::1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"web1.example.com", "10.0.0.5", "2001:db8::1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"*.example.com", "web1_x.example.com", "-a.example.com", "a..b", "", "a b", "web1.example.com;rm"} {
		if _, err := NormalizeHostnames([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := NormalizeHostnames(nil); err == nil {
		t.Error("empty list accepted")
	}
	many := make([]string, maxHostnames+1)
	for i := range many {
		many[i] = "h" + string(rune('a'+i)) + ".example.com"
	}
	if _, err := NormalizeHostnames(many); err == nil {
		t.Error("too many names accepted")
	}
}

func TestParseCommand(t *testing.T) {
	for _, s := range []string{"", "  ", "none", "NONE"} {
		if c, err := ParseCommand(s); err != nil || c != nil {
			t.Errorf("ParseCommand(%q) = %v, %v; want nil", s, c, err)
		}
	}
	c, _ := ParseCommand("systemctl  reload sshd")
	if strings.Join(c, "|") != "systemctl|reload|sshd" {
		t.Errorf("got %q", c)
	}
}
