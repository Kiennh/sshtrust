package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
	"github.com/evgcorp/sshtrust/internal/server"
)

type fakeTokens map[string]*authn.Identity

func (f fakeTokens) Verify(_ context.Context, raw string) (*authn.Identity, error) {
	if id, ok := f[raw]; ok {
		return id, nil
	}
	return nil, errors.New("bad token")
}

func p256(t *testing.T) ssh.Signer {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// startAgent serves an in-memory ssh-agent on a unix socket (short path:
// macOS limits socket paths to 104 bytes) and points SSH_AUTH_SOCK at it.
func startAgent(t *testing.T) sshagent.Agent {
	t.Helper()
	dir, err := os.MkdirTemp("", "sst")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	kr := sshagent.NewKeyring()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); sshagent.ServeAgent(kr, c) }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
	return kr
}

// TestEndToEnd drives the real client code against the real CA handlers:
// enroll -> (pending is refused) -> admin approve -> sign -> install into
// ssh-agent -> authenticate to an SSH server that trusts only the User CA.
func TestEndToEnd(t *testing.T) {
	userCA, hostCA := p256(t), p256(t)
	pol := &policy.Config{}
	pol.Defaults()
	srv := &server.Server{
		Tokens: fakeTokens{
			"user":  {Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}},
			"admin": {Subject: "a1", PreferredUsername: "admin", Groups: []string{"/sshtrust/admins"}, AuthTime: time.Now().Unix()},
		},
		Issuer: ca.NewLocalIssuerFromSigners(userCA, hostCA), HostCA: hostCA.PublicKey(),
		Store: registry.NewMemoryStore(), Policy: pol, AdminGroup: "/sshtrust/admins",
		Log: slog.New(slog.DiscardHandler),
	}
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	kr := startAgent(t)
	ctx := context.Background()
	dir := t.TempDir()
	ks := &SoftwareKeyStore{Dir: dir}
	client := &CAClient{BaseURL: api.URL}

	dev, err := client.Enroll(ctx, "user", ks, "test-mac")
	if err != nil {
		t.Fatal(err)
	}
	if dev.Status != "pending" || dev.KeyProtection != "software" {
		t.Fatalf("enrolled device: %+v", dev)
	}

	if _, _, err := client.Sign(ctx, "user", ks, dev.ID, nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("pending device must be refused with 403, got %v", err)
	}

	req, _ := http.NewRequest(http.MethodPost, api.URL+"/v1/admin/devices/"+dev.ID+"/approve", nil)
	req.Header.Set("Authorization", "Bearer admin")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("approve: %v %v", resp, err)
	}

	resp, cert, err := client.Sign(ctx, "user", ks, dev.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cert.KeyId != "kien@"+dev.ID { // CLAUDE.md: sshd logs rely on this format
		t.Fatalf("KeyId = %q", cert.KeyId)
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "dev-team" {
		t.Fatalf("principals = %v", cert.ValidPrincipals)
	}
	if resp.HostCA == "" {
		t.Fatal("host CA missing from response")
	}

	_, raw, _ := ks.UserKey()
	loaded, err := InstallCert(ks.UserKeyPath(), raw, cert)
	if err != nil || !loaded {
		t.Fatalf("InstallCert loaded=%v err=%v", loaded, err)
	}
	keys, _ := kr.List()
	if len(keys) != 1 || !strings.Contains(keys[0].Comment, "kien@") {
		t.Fatalf("agent keys: %+v", keys)
	}

	// Cert file next to the key must be readable by OpenSSH itself.
	if p, err := exec.LookPath("ssh-keygen"); err == nil {
		out, err := exec.Command(p, "-L", "-f", ks.UserKeyPath()+"-cert.pub").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "dev-team") || !strings.Contains(string(out), "ecdsa-sha2-nistp256-cert-v01@openssh.com") {
			t.Fatalf("ssh-keygen -L: %v\n%s", err, out)
		}
	}

	// Real SSH handshake: the server trusts only the User CA, and the client
	// authenticates with whatever the agent offers.
	checker := &ssh.CertChecker{
		IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(userCA.PublicKey().Marshal()) },
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		return checker.Authenticate(c, k)
	}}
	cfg.AddHostKey(hostCA)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	srvErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err == nil {
			go ssh.DiscardRequests(reqs)
			go func() {
				for range chans {
				}
			}()
			sc.Close()
		}
		srvErr <- err
	}()

	conn, err := net.Dial("unix", os.Getenv("SSH_AUTH_SOCK"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cc, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User: "dev-team", Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(sshagent.NewClient(conn).Signers)},
		HostKeyCallback: ssh.FixedHostKey(hostCA.PublicKey()), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh login with CA-issued cert failed: %v", err)
	}
	cc.Close()
	if err := <-srvErr; err != nil {
		t.Fatalf("server side: %v", err)
	}

	// Devices listing as shown by `sshtrust status`.
	ds, err := client.Devices(ctx, "user")
	if err != nil || len(ds) != 1 || ds[0].Status != "active" {
		t.Fatalf("devices: %+v %v", ds, err)
	}

	// Bad token surfaces the server message.
	if _, err := client.Devices(ctx, "nope"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401, got %v", err)
	}
}

func TestInstallCertEdgeCases(t *testing.T) {
	userCA := p256(t)
	user := p256(t)
	mk := func(validBefore uint64) *ssh.Certificate {
		c := &ssh.Certificate{Key: user.PublicKey(), CertType: ssh.UserCert, KeyId: "kien@dev", ValidPrincipals: []string{"x"},
			ValidAfter: 0, ValidBefore: validBefore}
		if err := c.SignCert(rand.Reader, userCA); err != nil {
			t.Fatal(err)
		}
		return c
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ecdsa")

	// No agent: cert is still written for `ssh -i`, caller is told it was not loaded.
	t.Setenv("SSH_AUTH_SOCK", "")
	loaded, err := InstallCert(keyPath, nil, mk(uint64(time.Now().Add(time.Hour).Unix())))
	if err != nil || loaded {
		t.Fatalf("no agent: loaded=%v err=%v", loaded, err)
	}
	if _, err := os.Stat(keyPath + "-cert.pub"); err != nil {
		t.Fatal(err)
	}

	// Dead socket: not an error, just not loaded.
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "missing.sock"))
	raw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if loaded, err := InstallCert(keyPath, raw, mk(uint64(time.Now().Add(time.Hour).Unix()))); loaded || err != nil {
		t.Fatalf("dead socket: loaded=%v err=%v", loaded, err)
	}

	// Expired cert must not be pushed with a wrapped-around (huge) lifetime.
	startAgent(t)
	if loaded, err := InstallCert(keyPath, raw, mk(uint64(time.Now().Add(-time.Hour).Unix()))); loaded || err == nil {
		t.Fatalf("expired: loaded=%v err=%v", loaded, err)
	}
}
