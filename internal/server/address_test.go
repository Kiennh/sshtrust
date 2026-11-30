package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func TestNormalizeAddress(t *testing.T) {
	ok := map[string]string{
		"":                "",
		"10.0.0.5":        "10.0.0.5",
		"Web1.Dev.EVG.":   "web1.dev.evg",
		"2001:DB8::1":     "2001:db8::1",
		"bastion":         "bastion",
		"a-b.example.com": "a-b.example.com",
	}
	for in, want := range ok {
		if got, err := normalizeAddress(in); err != nil || got != want {
			t.Errorf("normalizeAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"-oProxyCommand=x", "-host", "a b", "a\tb", "a\nb", "a,b", "10.0.0.5:22", "[::1]", "[::1]:22",
		"*.dev", "host_name", "a..b", ".a", "user@host", "a/b", "a;b", "a\x00b", " ", "ho$t",
		strings.Repeat("a", 254), strings.Repeat("a", 64) + ".com", "fe80::1%eth0",
	}
	for _, in := range bad {
		if got, err := normalizeAddress(in); err == nil {
			t.Errorf("normalizeAddress(%q) = %q, want error", in, got)
		}
	}
}

func TestServerAddressAPI(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Address: "10.1.2.3",
		Env: "dev", Accounts: []string{"app"}})
	if sv.Address != "10.1.2.3" || sv.Hostname != "web1.dev.evg.internal" {
		t.Fatalf("create: %+v", sv)
	}
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Address: "-oProxyCommand=x", Env: "dev"})
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Address: "10.0.0.1:22", Env: "dev"})

	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	my := decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "kien", nil))
	if len(my) != 1 || my[0].Address != "10.1.2.3" || my[0].Hostname != "web1.dev.evg.internal" {
		t.Fatalf("GET /v1/servers: %+v", my)
	}

	// Changing address revokes no host cert (it is not a principal); changing
	// hostname still does.
	live := f.now.Add(time.Hour)
	if err := f.store.RecordHostCert(context.Background(), &registry.HostCert{Serial: 77, KeyID: "web1.dev.evg.internal",
		Hostnames: []string{"web1.dev.evg.internal"}, HostKeyFP: "SHA256:x", ValidAfter: f.now.Add(-time.Minute),
		ValidUntil: live, CreatedAt: f.now}); err != nil {
		t.Fatal(err)
	}
	put := api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Address: "10.9.9.9", Env: "dev", Accounts: []string{"app"}}
	up := decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", put))
	if up.Server.Address != "10.9.9.9" || up.RevokedHostCerts != 0 {
		t.Fatalf("update address: %+v", up)
	}
	got := decode[api.ServerResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers/"+sv.ID, "admin", nil))
	if got.Address != "10.9.9.9" {
		t.Fatalf("get: %+v", got)
	}
	// Empty address clears it.
	put.Address = ""
	up = decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", put))
	if up.Server.Address != "" {
		t.Fatalf("clear: %+v", up)
	}
	// Audit records address.
	evs, err := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionServerUpdate}})
	if err != nil || len(evs) == 0 {
		t.Fatalf("audit: %v %v", evs, err)
	}
	if _, ok := evs[0].Detail["address"]; !ok {
		t.Fatalf("audit detail lacks address: %+v", evs[0].Detail)
	}
}
