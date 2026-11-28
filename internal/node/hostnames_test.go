package node

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// useResolver makes the rig ask the CA for the host names (no explicit names).
func useResolver(g *hcRig, server string) *HostnameResolver {
	res := &HostnameResolver{CA: g.r.CA, Log: g.r.Log, URL: g.srv.URL + "/v1/node/principals", Server: server,
		OSHostname: func() (string, error) { return "Fallback-Host.Example.com", nil }}
	g.r.Hostnames = nil
	g.r.Resolve = res.Resolve
	return res
}

func TestServerHostname(t *testing.T) {
	cases := []struct {
		name, body, server, want string
		wantErr                  string
	}{
		{"one server", `{"servers":[{"name":"db1","hostname":"DB1.Prod.Example.com.","accounts":{}}]}`, "", "db1.prod.example.com", ""},
		{"picked by -server", `{"servers":[{"name":"a","hostname":"a.example.com","accounts":{}},{"name":"b","hostname":"b.example.com","accounts":{}}]}`, "b", "b.example.com", ""},
		{"several without -server", `{"servers":[{"name":"a","hostname":"a.example.com"},{"name":"b","hostname":"b.example.com"}]}`, "", "", "-server"},
		{"-server not listed", `{"servers":[{"name":"a","hostname":"a.example.com"}]}`, "zzz", "", "zzz"},
		{"old CA: no hostname field", `{"servers":[{"name":"db1","accounts":{"alice":["db1:alice"]}}]}`, "", "", ""},
		{"empty hostname", `{"servers":[{"name":"db1","hostname":"  "}]}`, "", "", ""},
		{"no servers", `{"servers":[]}`, "", "", ""},
		{"IP literal", `{"servers":[{"name":"db1","hostname":"10.0.0.5"}]}`, "", "10.0.0.5", ""},
		{"wildcard is refused, not used", `{"servers":[{"name":"db1","hostname":"*.example.com"}]}`, "", "", "unusable hostname"},
		{"not the document", `{"nope":1}`, "", "", "servers"},
		{"not json", `x`, "", "", "invalid JSON"},
	}
	for _, c := range cases {
		got, err := ServerHostname([]byte(c.body), c.server)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v, want containing %q", c.name, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v, want %q", c.name, got, err, c.want)
		}
	}
}

// Principals keep working the same way with the new field present (old and new CA).
func TestBuildPrincipalsIgnoresHostname(t *testing.T) {
	with := `{"servers":[{"name":"db1","hostname":"db1.example.com","accounts":{"alice":["db1:alice"]}}]}`
	without := `{"servers":[{"name":"db1","accounts":{"alice":["db1:alice"]}}]}`
	a, pa, err := BuildPrincipals([]byte(with), "")
	if err != nil || len(pa) != 0 {
		t.Fatal(err, pa)
	}
	b, _, err := BuildPrincipals([]byte(without), "db1")
	if err != nil || len(a) != 1 || len(b) != 1 || a["alice"][0] != "db1:alice" || b["alice"][0] != "db1:alice" {
		t.Fatalf("a=%v b=%v err=%v", a, b, err)
	}
}

func TestHostCertDefaultsToServerHostnameFromCA(t *testing.T) {
	g := newHCRig(t)
	g.principals = `{"servers":[{"name":"db1","hostname":"db1.prod.example.com","accounts":{"alice":["db1:alice"]}}]}`
	useResolver(g, "db1")
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := g.lastReq.Hostnames; len(got) != 1 || got[0] != "db1.prod.example.com" {
		t.Fatalf("requested %q, want exactly the server's hostname from the CA", got)
	}
	if _, err := VerifyHostCert(g.readCert(), g.host.PublicKey(), []string{"db1.prod.example.com"}, nil, g.now()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(g.logs.String(), "level=WARN") {
		t.Errorf("no warning expected when the CA reports the hostname:\n%s", g.logs)
	}
	// A fresh certificate: no new signing request, names asked again (cheap GET) but unchanged.
	hits := g.hits
	if err := g.r.Run(context.Background()); err != nil || g.hits != hits {
		t.Fatalf("fresh certificate triggered a signing request: err=%v hits %d->%d", err, hits, g.hits)
	}
	// The admin renames the server in the CA: the certificate no longer matches and is renewed
	// for the new name without restarting the node.
	g.principals = `{"servers":[{"name":"db1","hostname":"db1-new.prod.example.com","accounts":{}}]}`
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := g.lastReq.Hostnames; len(got) != 1 || got[0] != "db1-new.prod.example.com" || g.hits != hits+1 {
		t.Fatalf("after rename: requested %q, hits %d->%d", got, hits, g.hits)
	}
}

func TestHostCertFallsBackToOSHostnameWithWarning(t *testing.T) {
	for name, body := range map[string]string{
		"old CA (no hostname field)": `{"servers":[{"name":"db1","accounts":{"alice":["db1:alice"]}}]}`,
		"no servers":                 `{"servers":[]}`,
		"empty hostname":             `{"servers":[{"name":"db1","hostname":""}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			g := newHCRig(t)
			g.principals = body
			useResolver(g, "")
			if err := g.r.Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := g.lastReq.Hostnames; len(got) != 1 || got[0] != "fallback-host.example.com" {
				t.Fatalf("requested %q, want the normalized os.Hostname()", got)
			}
			if !strings.Contains(g.logs.String(), "level=WARN") || !strings.Contains(g.logs.String(), "os.Hostname()") {
				t.Errorf("expected a clear warning about the fallback:\n%s", g.logs)
			}
			// The warning is not repeated every sync.
			n := strings.Count(g.logs.String(), "level=WARN")
			g.advance(time.Minute)
			if err := g.r.Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			if strings.Count(g.logs.String(), "level=WARN") != n {
				t.Errorf("fallback warning repeated:\n%s", g.logs)
			}
		})
	}
}

func TestHostCertExplicitNamesBypassTheCA(t *testing.T) {
	g := newHCRig(t, "explicit.example.com")
	g.principals = `{"servers":[{"name":"db1","hostname":"other.example.com"}]}`
	useResolver(g, "")
	g.r.Hostnames = []string{"explicit.example.com"} // -host-names wins; the resolver is not even asked
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := g.lastReq.Hostnames; len(got) != 1 || got[0] != "explicit.example.com" || g.principalsHi != 0 {
		t.Fatalf("requested %q, principals requests %d; explicit names must win without asking the CA", got, g.principalsHi)
	}
}

// CA problems while resolving never fall back silently and never touch the current certificate.
func TestHostCertResolveFailureKeepsCertificate(t *testing.T) {
	g := newHCRig(t)
	g.principals = `{"servers":[{"name":"db1","hostname":"db1.prod.example.com"}]}`
	useResolver(g, "")
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	old := g.readCert()
	g.advance(70 * time.Hour) // renewal due
	hits := g.hits

	g.principals = "" // 404 from the principals endpoint
	if err := g.r.Run(ctx); err == nil || !strings.Contains(err.Error(), "hostname") {
		t.Fatalf("err = %v, want a failure fetching the hostname", err)
	}
	g.advance(20 * time.Minute)
	g.principals = `{"servers":[{"name":"a","hostname":"a.example.com"},{"name":"b","hostname":"b.example.com"}]}` // ambiguous
	if err := g.r.Run(ctx); err == nil || !strings.Contains(err.Error(), "-server") {
		t.Fatalf("err = %v, want the ambiguity error", err)
	}
	if g.hits != hits || g.readCert() != old {
		t.Fatalf("a failed resolution asked for a certificate or changed the file (hits %d->%d)", hits, g.hits)
	}
}

func TestHostnameResolverOSHostnameFailure(t *testing.T) {
	g := newHCRig(t)
	g.principals = `{"servers":[]}`
	res := useResolver(g, "")
	res.OSHostname = func() (string, error) { return "", errors.New("boom") }
	if err := g.r.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "os.Hostname()") {
		t.Fatalf("err = %v", err)
	}
}

func TestHTTPErrorCarriesCAReason(t *testing.T) {
	g := newHCRig(t, "x.example.com")
	g.status = 403
	err := g.r.Run(context.Background())
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != 403 || !strings.Contains(he.Detail, "denied") {
		t.Fatalf("err = %v, want an HTTPError with the CA's text", err)
	}
}
