package ca

import (
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Workload certificates (docs/vi/dev/plans/agent-clients.md, section 10,
// "Chứng chỉ (local và Vault)"): the extension set is exactly what the caller
// asks for, the force-command bounds hold on both signers, and Vault cannot
// hand back a source-address or an extension the request did not ask for.

// A workload request carries an explicit, possibly empty, extension map; an
// empty map must mean "no extensions" on the local signer, not the defaults.
func TestLocalWorkloadExtensionSets(t *testing.T) {
	iss := NewLocalIssuerFromSigners(newSigner(t), newSigner(t))
	issue := func(ext map[string]string) *ssh.Certificate {
		t.Helper()
		cert, err := iss.IssueUser(context.Background(), UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "wl-a@0123456789abcdef",
			Principals: []string{"web1:deploy"}, TTL: 5 * time.Minute, ForceCommand: testForceCommand, Extensions: ext})
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	if c := issue(map[string]string{}); len(c.Extensions) != 0 {
		t.Fatalf("empty extension map gave %v; it must not fall back to the defaults", c.Extensions)
	}
	if c := issue(map[string]string{"permit-pty": ""}); len(c.Extensions) != 1 || c.Extensions["permit-pty"] != "" {
		t.Fatalf("pty profile: extensions %v, want exactly permit-pty", c.Extensions)
	}
	// Contrast: nil means the signer's defaults, which include agent forwarding.
	if c := issue(nil); len(c.Extensions) == 0 {
		t.Fatal("nil extensions gave no defaults; the empty-map check above proves nothing")
	}
}

// The force-command bounds apply to every character, not only the first
// (a trailing control byte, an escape, a tab) and the limit is inclusive.
func TestForceCommandBoundaries(t *testing.T) {
	req := func(fc string) UserCertRequest {
		return UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "a@b", Principals: []string{"x"}, TTL: time.Minute,
			ForceCommand: fc, Extensions: map[string]string{}}
	}
	exact := strings.Repeat("a", MaxForceCommandLen)
	if _, err := NewLocalIssuerFromSigners(newSigner(t), newSigner(t)).IssueUser(context.Background(), req(exact)); err != nil {
		t.Fatalf("force-command of exactly %d bytes refused: %v", MaxForceCommandLen, err)
	}
	for name, fc := range map[string]string{
		"tab":            "sshtrust-node exec a@1\tx",
		"DEL":            "sshtrust-node exec a@1\x7f",
		"trailing CR":    "sshtrust-node exec a@1\r",
		"C1 control":     "sshtrust-node exec a@1\u0085",
		"ESC at the end": "sshtrust-node exec a@1\x1b",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewLocalIssuerFromSigners(newSigner(t), newSigner(t)).IssueUser(context.Background(), req(fc)); err == nil {
				t.Fatal("local signer accepted the force-command")
			}
		})
	}
}

// Vault may not widen the source-address of a request, nor add an extension
// the request did not ask for, even when the critical option set matches.
func TestVaultWorkloadCertificateIsFaithful(t *testing.T) {
	cases := map[string]struct {
		edit func(c *ssh.Certificate) ssh.Signer
	}{
		"source-address replaced by 0/0": {func(c *ssh.Certificate) ssh.Signer {
			c.CriticalOptions["source-address"] = "0.0.0.0/0"
			return nil
		}},
		"source-address widened": {func(c *ssh.Certificate) ssh.Signer {
			c.CriticalOptions["source-address"] = "10.0.0.0/7"
			return nil
		}},
		"agent forwarding added to a workload": {func(c *ssh.Certificate) ssh.Signer {
			c.Extensions["permit-agent-forwarding"] = ""
			return nil
		}},
		"pty added to a shell-less workload": {func(c *ssh.Certificate) ssh.Signer {
			c.Extensions["permit-pty"] = ""
			return nil
		}},
		"port forwarding added": {func(c *ssh.Certificate) ssh.Signer {
			c.Extensions["permit-port-forwarding"] = ""
			return nil
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			sv := newSigningVault(t)
			sv.edit = tc.edit
			ur := userReq(t)
			ur.SourceAddress = "10.0.0.0/8"
			ur.ForceCommand = testForceCommand
			ur.Extensions = map[string]string{}
			if cert, err := sv.issuer(t).IssueUser(context.Background(), ur); err == nil || cert != nil {
				t.Fatalf("unfaithful workload certificate accepted: %+v %v", cert, err)
			}
		})
	}

	// The faithful certificate of a pty profile is accepted as is.
	sv := newSigningVault(t)
	ur := userReq(t)
	ur.SourceAddress = "10.0.0.0/8"
	ur.ForceCommand = testForceCommand
	ur.Extensions = map[string]string{"permit-pty": ""}
	cert, err := sv.issuer(t).IssueUser(context.Background(), ur)
	if err != nil {
		t.Fatalf("faithful pty workload certificate: %v", err)
	}
	if len(cert.Extensions) != 1 || cert.CriticalOptions["source-address"] != "10.0.0.0/8" {
		t.Fatalf("certificate %+v", cert)
	}
}
