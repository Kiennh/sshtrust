package ca

import (
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const testForceCommand = "sshtrust-node exec deploy-web@3"

func TestLocalIssuerForceCommandAndSourceAddress(t *testing.T) {
	userCA, hostCA := newSigner(t), newSigner(t)
	iss := NewLocalIssuerFromSigners(userCA, hostCA)
	req := UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "wl-web@0123456789abcdef",
		Principals: []string{"web1:deploy"}, TTL: 5 * time.Minute, SourceAddress: "10.0.0.0/8,192.0.2.0/24",
		ForceCommand: testForceCommand, Extensions: map[string]string{}}
	cert, err := iss.IssueUser(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"force-command": testForceCommand, "source-address": "10.0.0.0/8,192.0.2.0/24"}
	if len(cert.CriticalOptions) != len(want) {
		t.Fatalf("critical options %v", cert.CriticalOptions)
	}
	for k, v := range want {
		if cert.CriticalOptions[k] != v {
			t.Fatalf("critical option %s = %q, want %q", k, cert.CriticalOptions[k], v)
		}
	}
	if len(cert.Extensions) != 0 {
		t.Fatalf("extensions %v: a workload certificate without a pty profile carries none", cert.Extensions)
	}
	// The cert verifies against the CA and sshd's view of force-command survives parsing.
	checker := ssh.CertChecker{SupportedCriticalOptions: []string{"force-command"}, IsUserAuthority: func(a ssh.PublicKey) bool {
		return string(a.Marshal()) == string(userCA.PublicKey().Marshal())
	}}
	perms, err := checker.Authenticate(connMeta{"web1:deploy"}, cert)
	if err != nil || perms.CriticalOptions["force-command"] != testForceCommand {
		t.Fatalf("authenticate: %+v %v", perms, err)
	}
}

func TestLocalIssuerNoForceCommandByDefault(t *testing.T) {
	iss := NewLocalIssuerFromSigners(newSigner(t), newSigner(t))
	cert, err := iss.IssueUser(context.Background(), UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "a@b",
		Principals: []string{"x"}, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.CriticalOptions) != 0 {
		t.Fatalf("critical options %v on a plain user cert", cert.CriticalOptions)
	}
}

func TestForceCommandRefusedValues(t *testing.T) {
	for name, fc := range map[string]string{
		"newline":      "sshtrust-node exec a@1\nsshtrust-node exec b@1",
		"NUL":          "sshtrust-node exec a@1\x00",
		"escape":       "x\x1b[2J",
		"too long":     strings.Repeat("a", MaxForceCommandLen+1),
		"invalid utf8": "x\xff",
	} {
		t.Run(name, func(t *testing.T) {
			req := UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "a@b", Principals: []string{"x"}, TTL: time.Minute,
				ForceCommand: fc}
			if _, err := NewLocalIssuerFromSigners(newSigner(t), newSigner(t)).IssueUser(context.Background(), req); err == nil {
				t.Fatal("local signer accepted the force-command")
			}
			sv := newSigningVault(t)
			if _, err := sv.issuer(t).IssueUser(context.Background(), req); err == nil {
				t.Fatal("vault signer accepted the force-command")
			}
			if sv.hits.Load() != 0 {
				t.Fatal("a refused force-command reached Vault")
			}
		})
	}
}

func TestVaultForceCommandFaithful(t *testing.T) {
	sv := newSigningVault(t)
	v := sv.issuer(t)
	ur := userReq(t)
	ur.ForceCommand = testForceCommand
	ur.SourceAddress = "10.0.0.0/8"
	cert, err := v.IssueUser(context.Background(), ur)
	if err != nil {
		t.Fatal(err)
	}
	if cert.CriticalOptions["force-command"] != testForceCommand || cert.CriticalOptions["source-address"] != "10.0.0.0/8" {
		t.Fatalf("critical options %v", cert.CriticalOptions)
	}
	// force-command alone is fine too.
	ur.SourceAddress = ""
	if cert, err = v.IssueUser(context.Background(), ur); err != nil || len(cert.CriticalOptions) != 1 {
		t.Fatalf("force-command only: %+v %v", cert, err)
	}
}

// Vault must hand back exactly the force-command that was asked for: a role
// that overrides, drops or invents one is refused (docs section 5.2/10).
func TestVaultForceCommandUnfaithfulRefused(t *testing.T) {
	cases := map[string]func(c *ssh.Certificate){
		"dropped":     func(c *ssh.Certificate) { delete(c.CriticalOptions, "force-command") },
		"replaced":    func(c *ssh.Certificate) { c.CriticalOptions["force-command"] = "/bin/sh" },
		"also source": func(c *ssh.Certificate) { c.CriticalOptions["source-address"] = "0.0.0.0/0" },
		"extra":       func(c *ssh.Certificate) { c.CriticalOptions["verify-required"] = "" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			sv := newSigningVault(t)
			sv.edit = func(c *ssh.Certificate) ssh.Signer {
				if c.CriticalOptions == nil {
					c.CriticalOptions = map[string]string{}
				}
				edit(c)
				return nil
			}
			ur := userReq(t)
			ur.ForceCommand = testForceCommand
			cert, err := sv.issuer(t).IssueUser(context.Background(), ur)
			if err == nil || cert != nil {
				t.Fatalf("unfaithful cert accepted: %+v %v", cert, err)
			}
			if sv.hits.Load() == 0 {
				t.Fatal("vault never called")
			}
		})
	}
}

// A request without force-command must not come back with one (a role default).
func TestVaultInventedForceCommandRefused(t *testing.T) {
	sv := newSigningVault(t)
	sv.edit = func(c *ssh.Certificate) ssh.Signer {
		c.CriticalOptions = map[string]string{"force-command": "/bin/true"}
		return nil
	}
	if cert, err := sv.issuer(t).IssueUser(context.Background(), userReq(t)); err == nil || cert != nil {
		t.Fatalf("invented force-command accepted: %+v %v", cert, err)
	}
}
