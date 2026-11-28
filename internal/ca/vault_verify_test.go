package ca

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// signingVault is a fake Vault SSH engine that signs what it is asked for,
// like the real one, with hooks to make it misbehave. It serves
// ssh-user/sign/* with userCA and ssh-host/sign/* with hostCA.
type signingVault struct {
	userCA, hostCA ssh.Signer
	// edit changes the certificate before it is signed and may return the
	// signer to use instead of the mount's CA (nil = default).
	edit func(c *ssh.Certificate) ssh.Signer
	// post changes the certificate after it is signed (breaks the signature).
	post func(c *ssh.Certificate)
	hits atomic.Int32
}

func (s *signingVault) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/sign/") {
			http.NotFound(w, r)
			return
		}
		s.hits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			PublicKey       string            `json:"public_key"`
			CertType        string            `json:"cert_type"`
			ValidPrincipals string            `json:"valid_principals"`
			TTL             string            `json:"ttl"`
			KeyID           string            `json:"key_id"`
			Extensions      map[string]string `json:"extensions"`
			CriticalOptions map[string]string `json:"critical_options"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, `{"errors":["bad json"]}`, http.StatusBadRequest)
			return
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
		if err != nil {
			http.Error(w, `{"errors":["bad key"]}`, http.StatusBadRequest)
			return
		}
		ttl, _ := time.ParseDuration(req.TTL)
		now := time.Now()
		cert := &ssh.Certificate{
			Key: pub, Serial: 7, CertType: ssh.UserCert, KeyId: req.KeyID,
			ValidPrincipals: strings.Split(req.ValidPrincipals, ","),
			ValidAfter:      uint64(now.Add(-30 * time.Second).Unix()),
			ValidBefore:     uint64(now.Add(ttl).Unix()),
			Permissions:     ssh.Permissions{CriticalOptions: req.CriticalOptions, Extensions: req.Extensions},
		}
		signer := s.userCA
		if req.CertType == "host" {
			cert.CertType = ssh.HostCert
			cert.KeyId = "vault-host-id"
			signer = s.hostCA
		}
		if s.edit != nil {
			if o := s.edit(cert); o != nil {
				signer = o
			}
		}
		if err := cert.SignCert(rand.Reader, signer); err != nil {
			http.Error(w, `{"errors":["sign"]}`, http.StatusInternalServerError)
			return
		}
		if s.post != nil {
			s.post(cert)
		}
		out, _ := json.Marshal(map[string]any{"data": map[string]string{
			"signed_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))}})
		w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// issuer returns a VaultIssuer wired to the fake with both CA keys loaded.
func (s *signingVault) issuer(t *testing.T) *VaultIssuer {
	t.Helper()
	srv := s.serve(t)
	return &VaultIssuer{Addr: srv.URL, Token: testVaultToken, UserMount: "ssh-user", UserRole: "u",
		HostMount: "ssh-host", HostRole: "h", HTTP: srv.Client(), Log: slog.New(slog.DiscardHandler),
		userCA: s.userCA.PublicKey(), hostCA: s.hostCA.PublicKey()}
}

func newSigningVault(t *testing.T) *signingVault {
	return &signingVault{userCA: newSigner(t), hostCA: newSigner(t)}
}

func userReq(t *testing.T) UserCertRequest {
	return UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "alice@dev1",
		Principals: []string{"alice", "web1:deploy"}, TTL: time.Hour, Extensions: UserExtensions(false)}
}

func hostReq(t *testing.T) HostCertRequest {
	return HostCertRequest{PublicKey: newSigner(t).PublicKey(), Hostnames: []string{"web1.dev.evg.internal"}, TTL: 168 * time.Hour}
}

func TestVaultVerifyAcceptsFaithfulCertificates(t *testing.T) {
	sv := newSigningVault(t)
	v := sv.issuer(t)
	ur := userReq(t)
	cert, err := v.IssueUser(context.Background(), ur)
	if err != nil {
		t.Fatalf("user cert: %v", err)
	}
	if cert.KeyId != "alice@dev1" || len(cert.ValidPrincipals) != 2 {
		t.Fatalf("cert = %+v", cert)
	}
	ur.SourceAddress = "10.0.0.0/8"
	ur.Extensions = UserExtensions(true) // sensitive: no agent forwarding
	if cert, err = v.IssueUser(context.Background(), ur); err != nil {
		t.Fatalf("user cert with source-address: %v", err)
	}
	if _, ok := cert.Extensions["permit-agent-forwarding"]; ok {
		t.Fatal("sensitive cert has permit-agent-forwarding")
	}
	if _, err := v.IssueHost(context.Background(), hostReq(t)); err != nil {
		t.Fatalf("host cert: %v", err)
	}
}

// Order and duplicates of principals do not matter, the set does.
func TestVaultVerifyPrincipalOrderAndDuplicates(t *testing.T) {
	sv := newSigningVault(t)
	sv.edit = func(c *ssh.Certificate) ssh.Signer {
		c.ValidPrincipals = []string{"web1:deploy", "alice", "alice"}
		return nil
	}
	v := sv.issuer(t)
	if _, err := v.IssueUser(context.Background(), userReq(t)); err != nil {
		t.Fatalf("reordered principals refused: %v", err)
	}
}

// Security review M3: whatever Vault returns that is not exactly the request
// is an error and no certificate is returned.
func TestVaultVerifyRejectsUnfaithfulCertificates(t *testing.T) {
	other := newSigner(t)
	cases := []struct {
		name string
		host bool
		edit func(c *ssh.Certificate) ssh.Signer
		post func(c *ssh.Certificate)
	}{
		{name: "other public key", edit: func(c *ssh.Certificate) ssh.Signer { c.Key = other.PublicKey(); return nil }},
		{name: "host type for a user request", edit: func(c *ssh.Certificate) ssh.Signer { c.CertType = ssh.HostCert; return nil }},
		{name: "user type for a host request", host: true, edit: func(c *ssh.Certificate) ssh.Signer { c.CertType = ssh.UserCert; return nil }},
		{name: "other key id", edit: func(c *ssh.Certificate) ssh.Signer { c.KeyId = "mallory@dev9"; return nil }},
		{name: "extra principal", edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidPrincipals = append(c.ValidPrincipals, "root")
			return nil
		}},
		{name: "missing principal", edit: func(c *ssh.Certificate) ssh.Signer { c.ValidPrincipals = c.ValidPrincipals[:1]; return nil }},
		{name: "replaced principal", edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidPrincipals = []string{"alice", "root"}
			return nil
		}},
		{name: "extra host name", host: true, edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidPrincipals = append(c.ValidPrincipals, "db.prod.evg.internal")
			return nil
		}},
		{name: "wildcard host principal", host: true, edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidPrincipals = []string{"*"}
			return nil
		}},
		{name: "no principals (valid for everyone)", edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidPrincipals = nil
			return nil
		}},
		{name: "signed by the host CA (user request)", edit: func(c *ssh.Certificate) ssh.Signer { return other }},
		{name: "signed by an unknown CA (host request)", host: true, edit: func(c *ssh.Certificate) ssh.Signer { return other }},
		{name: "valid far beyond the TTL", edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidBefore = uint64(time.Now().Add(30 * 24 * time.Hour).Unix())
			return nil
		}},
		{name: "valid forever", edit: func(c *ssh.Certificate) ssh.Signer { c.ValidBefore = ssh.CertTimeInfinity; return nil }},
		{name: "host cert valid beyond the TTL", host: true, edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidBefore = uint64(time.Now().Add(400 * 24 * time.Hour).Unix())
			return nil
		}},
		{name: "already expired", edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidAfter, c.ValidBefore = uint64(time.Now().Add(-2*time.Hour).Unix()), uint64(time.Now().Add(-time.Hour).Unix())
			return nil
		}},
		{name: "not valid yet", edit: func(c *ssh.Certificate) ssh.Signer {
			c.ValidAfter = uint64(time.Now().Add(30 * time.Minute).Unix())
			return nil
		}},
		{name: "extra extension", edit: func(c *ssh.Certificate) ssh.Signer {
			c.Extensions["permit-X11-forwarding"] = ""
			return nil
		}},
		{name: "missing extension", edit: func(c *ssh.Certificate) ssh.Signer { delete(c.Extensions, "permit-pty"); return nil }},
		{name: "role default critical option (force-command)", edit: func(c *ssh.Certificate) ssh.Signer {
			c.CriticalOptions = map[string]string{"force-command": "/bin/true"}
			return nil
		}},
		{name: "dropped source-address", edit: func(c *ssh.Certificate) ssh.Signer {
			delete(c.CriticalOptions, "source-address")
			return nil
		}},
		{name: "host cert with an extension", host: true, edit: func(c *ssh.Certificate) ssh.Signer {
			c.Extensions = map[string]string{"permit-pty": ""}
			return nil
		}},
		// R2-04: serial 0 breaks `ssh-keygen -k`, a cert with it could never be revoked.
		{name: "serial 0 (user)", edit: func(c *ssh.Certificate) ssh.Signer { c.Serial = 0; return nil }},
		{name: "serial 0 (host)", host: true, edit: func(c *ssh.Certificate) ssh.Signer { c.Serial = 0; return nil }},
		{name: "signature broken after signing", post: func(c *ssh.Certificate) { c.Nonce[0] ^= 0xff }},
		{name: "principals changed after signing", post: func(c *ssh.Certificate) {
			c.ValidPrincipals = []string{"alice", "web1:deploy"} // same set, but the signature covered the old order
			c.Serial++
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sv := newSigningVault(t)
			sv.edit, sv.post = tc.edit, tc.post
			v := sv.issuer(t)
			var cert *ssh.Certificate
			var err error
			if tc.host {
				cert, err = v.IssueHost(context.Background(), hostReq(t))
			} else {
				ur := userReq(t)
				ur.SourceAddress = "10.0.0.0/8"
				cert, err = v.IssueUser(context.Background(), ur)
			}
			if err == nil || cert != nil {
				t.Fatalf("unfaithful certificate accepted: cert=%+v err=%v", cert, err)
			}
			if sv.hits.Load() == 0 {
				t.Fatal("vault was never called: the case tests nothing")
			}
		})
	}
}

// Without a loaded CA key (Init did not run, or no host mount) nothing can be
// verified, so nothing is returned.
func TestVaultVerifyFailsClosedWithoutCAKey(t *testing.T) {
	sv := newSigningVault(t)
	v := sv.issuer(t)
	v.userCA, v.hostCA = nil, nil
	if cert, err := v.IssueUser(context.Background(), userReq(t)); err == nil || cert != nil {
		t.Fatalf("user: cert=%v err=%v", cert, err)
	}
	if cert, err := v.IssueHost(context.Background(), hostReq(t)); err == nil || cert != nil {
		t.Fatalf("host: cert=%v err=%v", cert, err)
	}
}

// Security review H1 (depth): a ',' in a principal or hostname would be split
// by Vault into several principals; the signers refuse it before any request.
func TestIssuersRefuseUnsafeNames(t *testing.T) {
	sv := newSigningVault(t)
	v := sv.issuer(t)
	local := NewLocalIssuerFromSigners(sv.userCA, sv.hostCA)
	bad := [][]string{{"dev,prod-web"}, {"alice", "dev,root"}, {""}, {"a b"}, {"a\nb"}, {"a\tb"}, {"dev,"}}
	for _, names := range bad {
		ur := userReq(t)
		ur.Principals = names
		hr := hostReq(t)
		hr.Hostnames = names
		for _, iss := range []struct {
			name string
			Issuer
		}{{"vault", v}, {"local", local}} {
			if cert, err := iss.IssueUser(context.Background(), ur); err == nil || cert != nil {
				t.Errorf("%s user %q accepted", iss.name, names)
			}
			if cert, err := iss.IssueHost(context.Background(), hr); err == nil || cert != nil {
				t.Errorf("%s host %q accepted", iss.name, names)
			}
		}
	}
	if sv.hits.Load() != 0 {
		t.Fatalf("vault called %d times for refused names", sv.hits.Load())
	}
	// Unusual but legal host names are fine (IP, glob label).
	hr := hostReq(t)
	hr.Hostnames = []string{"10.0.0.5", "web1"}
	if _, err := local.IssueHost(context.Background(), hr); err != nil {
		t.Fatalf("legal hostnames refused: %v", err)
	}
}

func TestVaultInitRejectsSharedCAKey(t *testing.T) {
	shared := newSigner(t).PublicKey()
	vs := fakeVault(t, map[string]ssh.PublicKey{"ssh-user": shared, "ssh-host": shared})
	v := &VaultIssuer{Addr: vs.URL, UserMount: "ssh-user", HostMount: "ssh-host"}
	if err := v.Init(context.Background()); err == nil {
		t.Fatal("same key as user CA and host CA must fail Init")
	}
	if v.HostCAPublicKey() != nil {
		t.Fatal("host CA kept despite error")
	}
}

func TestUserExtensionsSensitiveDropsAgentForwarding(t *testing.T) {
	normal, sensitive := UserExtensions(false), UserExtensions(true)
	for _, k := range []string{"permit-pty", "permit-agent-forwarding", "permit-port-forwarding"} {
		if _, ok := normal[k]; !ok {
			t.Errorf("normal certificate lacks %s", k)
		}
	}
	if _, ok := sensitive["permit-agent-forwarding"]; ok {
		t.Fatal("sensitive certificate must not allow agent forwarding")
	}
	if _, ok := sensitive["permit-pty"]; !ok {
		t.Fatal("sensitive certificate lost permit-pty")
	}
	// The two results are independent maps.
	delete(normal, "permit-pty")
	if _, ok := UserExtensions(false)["permit-pty"]; !ok {
		t.Fatal("UserExtensions shares state between calls")
	}
	// The local issuer honours the extensions it is given.
	iss := NewLocalIssuerFromSigners(newSigner(t), newSigner(t))
	ur := userReq(t)
	ur.Extensions = sensitive
	cert, err := iss.IssueUser(context.Background(), ur)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cert.Extensions["permit-agent-forwarding"]; ok {
		t.Fatal("local cert has permit-agent-forwarding")
	}
}
