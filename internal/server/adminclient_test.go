package server

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// adminRoutes lists every /v1/admin/* route of Handler (keep in sync).
func adminRoutes(serverID, grantID, deviceID string) []struct{ method, path string } {
	return []struct{ method, path string }{
		{"POST", "/v1/admin/devices/" + deviceID + "/approve"},
		{"POST", "/v1/admin/devices/" + deviceID + "/attest"},
		{"DELETE", "/v1/admin/devices/" + deviceID + "/attest"},
		{"DELETE", "/v1/admin/devices/" + deviceID},
		{"POST", "/v1/admin/users/u1/revoke"},
		{"GET", "/v1/admin/devices"},
		{"GET", "/v1/admin/users"},
		{"GET", "/v1/admin/users/kien/access"},
		{"GET", "/v1/admin/directory/users?q=kien"},
		{"GET", "/v1/admin/features"},
		{"GET", "/v1/admin/servers"},
		{"POST", "/v1/admin/servers"},
		{"GET", "/v1/admin/servers/" + serverID},
		{"PUT", "/v1/admin/servers/" + serverID},
		{"DELETE", "/v1/admin/servers/" + serverID},
		{"POST", "/v1/admin/servers/" + serverID + "/install-sessions"},
		{"POST", "/v1/admin/servers/" + serverID + "/node-client/rotate-secret"},
		{"GET", "/v1/admin/grants"},
		{"POST", "/v1/admin/grants"},
		{"DELETE", "/v1/admin/grants/" + grantID},
		{"GET", "/v1/admin/audit"},
		{"GET", "/v1/admin/certs"},
		{"GET", "/v1/admin/host-allow"},
		{"POST", "/v1/admin/host-allow"},
		{"DELETE", "/v1/admin/host-allow?pattern=ads3"},
		{"GET", "/v1/admin/server-groups"},
		{"POST", "/v1/admin/server-groups"},
		{"GET", "/v1/admin/server-groups/" + serverID},
		{"PUT", "/v1/admin/server-groups/" + serverID},
		{"DELETE", "/v1/admin/server-groups/" + serverID},
		{"POST", "/v1/admin/server-groups/" + serverID + "/members"},
		{"DELETE", "/v1/admin/server-groups/" + serverID + "/members/" + serverID},
		{"PUT", "/v1/admin/servers/" + serverID + "/tags"},
		{"GET", "/v1/admin/tags"},
	}
}

type adminClientState struct {
	servers, grants int
	pending         bool
	kienActive      bool
}

// adminClientFixture: access fixture (keycloak.admin_api off: no
// NodeClients, no elevated client) with a server, a grant, a pending device
// and admin tokens of several clients.
func adminClientFixture(t *testing.T) (f *accessFixture, serverID, grantID, pendingID string, state func() adminClientState) {
	t.Helper()
	f = newAccessFixture(t)
	toks := f.srv.Tokens.(fakeTokens)
	for tok, azp := range map[string]string{
		"admin-cli":   "sshtrust-client",
		"admin-noazp": "",
		"admin-other": "some-other-app",
		"admin-case":  "SSHTrust-Admin",
	} {
		toks[tok] = &authn.Identity{Subject: "s-" + tok, PreferredUsername: tok, AuthorizedParty: azp,
			Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix()}
	}
	sv := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"app"}})
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	_, activeID := f.enrollActive(t, "kien", registry.KeyTPM)
	dev := signer(t)
	pendingID = registry.DeviceID(dev.PublicKey())
	if err := f.store.CreateDevice(context.Background(), &registry.Device{ID: pendingID, OwnerSub: "u2", OwnerUsername: "lan",
		Name: "pc", Platform: registry.Linux, PublicKey: "x", KeyProtection: registry.KeyTPM,
		Status: registry.StatusPending, CreatedAt: f.now, LastSeenAt: f.now}); err != nil {
		t.Fatal(err)
	}
	state = func() adminClientState {
		ctx := context.Background()
		svs, _ := f.store.ListServers(ctx)
		gs, _ := f.store.ListGrants(ctx, registry.GrantFilter{})
		p, _ := f.store.GetDevice(ctx, pendingID)
		a, _ := f.store.GetDevice(ctx, activeID)
		return adminClientState{servers: len(svs), grants: len(gs),
			pending: p != nil && p.Status == registry.StatusPending, kienActive: a != nil && a.Status == registry.StatusActive}
	}
	return f, sv.ID, g.ID, pendingID, state
}

// User decision: /v1/admin/* takes only tokens of the admin portal's
// clients, NEVER a CLI (sshtrust-client) token, whatever the configuration —
// here with keycloak.admin_api off and no elevated client.
func TestAdminRefusesNonPortalClientWithoutAdminAPI(t *testing.T) {
	f, serverID, grantID, pendingID, state := adminClientFixture(t)
	if f.srv.NodeClients != nil || f.srv.AdminElevatedClient != "" {
		t.Fatal("fixture must have admin_api off")
	}
	body := api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Env: "dev"}
	before := state()
	for _, tok := range []string{"admin-cli", "admin-noazp", "admin-other", "admin-case"} {
		for _, rt := range adminRoutes(serverID, grantID, pendingID) {
			rec := do(t, f.h, rt.method, rt.path, tok, body)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s as %s: got %d, want 403: %s", rt.method, rt.path, tok, rec.Code, rec.Body)
				continue
			}
			if e := decode[api.ErrorResponse](t, rec); !strings.Contains(e.Error, "chỉ dùng được qua admin portal") {
				t.Errorf("%s %s as %s: message %q", rt.method, rt.path, tok, e.Error)
			}
		}
	}
	if after := state(); after != before {
		t.Fatalf("refused admin requests changed state: %+v -> %+v", before, after)
	}
	if e := decode[api.ErrorResponse](t, do(t, f.h, "GET", "/v1/admin/servers", "admin-cli", nil)); !strings.Contains(e.Error, `"sshtrust-client"`) {
		t.Errorf("message should name the token's client: %q", e.Error)
	}
	// The portal token still works.
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers", "admin", nil)
	// Non-admins get the generic message, whatever their client.
	if e := decode[api.ErrorResponse](t, do(t, f.h, "GET", "/v1/admin/servers", "kien", nil)); e.Error != "chỉ dành cho admin" {
		t.Errorf("non-admin message %q", e.Error)
	}
}

// AdminPortalClient empty (a Server built without config.Validate): every
// admin request fails closed, even from tokens that would otherwise pass;
// there is no "any client" mode.
func TestAdminFailsClosedWithoutPortalClient(t *testing.T) {
	f, serverID, grantID, pendingID, state := adminClientFixture(t)
	f.srv.AdminPortalClient = ""
	f.h = f.srv.Handler()
	body := api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Env: "dev"}
	before := state()
	for _, tok := range []string{"admin", "admin-cli", "admin-noazp"} {
		for _, rt := range adminRoutes(serverID, grantID, pendingID) {
			rec := do(t, f.h, rt.method, rt.path, tok, body)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s as %s: got %d, want 403: %s", rt.method, rt.path, tok, rec.Code, rec.Body)
				continue
			}
			e := decode[api.ErrorResponse](t, rec)
			if !strings.Contains(e.Error, "keycloak.admin_portal_client") || !strings.Contains(e.Error, "admin portal") {
				t.Errorf("%s %s as %s: message %q", rt.method, rt.path, tok, e.Error)
			}
		}
	}
	if after := state(); after != before {
		t.Fatalf("fail-closed admin requests changed state: %+v -> %+v", before, after)
	}
	// Non-admins learn nothing about the configuration.
	if e := decode[api.ErrorResponse](t, do(t, f.h, "GET", "/v1/admin/servers", "kien", nil)); e.Error != "chỉ dành cho admin" {
		t.Errorf("non-admin message %q", e.Error)
	}
	// Elevated client alone does not help either.
	f.srv.AdminElevatedClient = "sshtrust-admin-elevated"
	f.srv.Tokens.(fakeTokens)["admin-elev"] = &authn.Identity{Subject: "s-e", PreferredUsername: "admin-elev",
		AuthorizedParty: "sshtrust-admin-elevated", Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix()}
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusForbidden, "GET", "/v1/admin/servers", "admin-elev", nil)
	// User endpoints are unaffected.
	f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "kien", nil)
}

// registeredRoutes returns every "METHOD /path" pattern registered with
// mux.Handle/mux.HandleFunc in server.go, read from the source so a route
// added later is covered without editing any test list.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "mux" {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			t.Errorf("route pattern is not a string literal: %#v", call.Args[0])
			return true
		}
		p, _ := strconv.Unquote(lit.Value)
		out = append(out, p)
		return true
	})
	return out
}

// L1: every route under /v1/admin/ in Handler refuses an admin token of the
// CLI, so a new admin route registered without s.admin is caught.
func TestEveryAdminRouteRefusesCLIToken(t *testing.T) {
	f, serverID, grantID, pendingID, state := adminClientFixture(t)
	wildcard := regexp.MustCompile(`\{[^}]+\}`)
	known := map[string]bool{}
	for _, rt := range adminRoutes(serverID, grantID, pendingID) {
		known[rt.method+" "+strings.SplitN(rt.path, "?", 2)[0]] = true
	}
	before := state()
	var n int
	for _, pat := range registeredRoutes(t) {
		method, path, ok := strings.Cut(pat, " ")
		if !ok {
			method, path = "", pat
		}
		if !strings.HasPrefix(path, "/v1/admin/") {
			if strings.HasPrefix(path, "/v1/admin") {
				t.Errorf("route %q: admin routes must live under /v1/admin/", pat)
			}
			continue
		}
		n++
		methods := []string{method}
		if method == "" {
			methods = []string{"GET", "POST", "PUT", "DELETE"}
		}
		concrete := wildcard.ReplaceAllString(path, serverID)
		for _, m := range methods {
			rec := do(t, f.h, m, concrete, "admin-cli", api.ServerRequest{Name: "x", Hostname: "x", Env: "dev"})
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "admin portal") {
				t.Errorf("%s %s with a CLI admin token: got %d %s, want 403 (route registered without s.admin?)", m, concrete, rec.Code, rec.Body)
			}
		}
		// Keep the hand-written list (used with real ids above) complete.
		withIDs := wildcard.ReplaceAllStringFunc(path, func(w string) string {
			switch w {
			case "{sub}":
				return "u1"
			case "{username}":
				return "kien"
			}
			if strings.HasPrefix(path, "/v1/admin/grants/") {
				return grantID
			}
			if strings.HasPrefix(path, "/v1/admin/devices/") {
				return pendingID
			}
			return serverID
		})
		if !known[method+" "+withIDs] {
			t.Errorf("route %q missing from adminRoutes", pat)
		}
	}
	if n < len(adminRoutes(serverID, grantID, pendingID)) || !slices.ContainsFunc(registeredRoutes(t), func(p string) bool {
		return p == "GET /v1/admin/servers"
	}) {
		t.Fatalf("route discovery found only %d admin routes", n)
	}
	if after := state(); after != before {
		t.Fatalf("refused requests changed state: %+v -> %+v", before, after)
	}
}

// M1: POST /v1/devices/{id}/revoke on someone else's device is admin power,
// under the same rule as /v1/admin/*: a CLI token of an admin is refused;
// the owner may still revoke their own device with any client.
func TestRevokeOtherDeviceNeedsPortalToken(t *testing.T) {
	f, _, _, _, _ := adminClientFixture(t)
	ctx := context.Background()
	status := func(id string) registry.DeviceStatus {
		d, err := f.store.GetDevice(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return d.Status
	}
	_, lanDev := f.enrollActive(t, "lan", registry.KeyTPM)
	for _, tok := range []string{"admin-cli", "admin-noazp", "admin-other"} {
		rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/devices/"+lanDev+"/revoke", tok, nil)
		if !strings.Contains(rec.Body.String(), "admin portal") {
			t.Errorf("%s: %s", tok, rec.Body)
		}
		if st := status(lanDev); st != registry.StatusActive {
			t.Fatalf("%s revoked another user's device: %s", tok, st)
		}
	}
	// Non-admin, other user's device: refused as before.
	f.mustDo(t, http.StatusForbidden, "POST", "/v1/devices/"+lanDev+"/revoke", "kien", nil)
	// Fail closed without a portal client, even for a portal token.
	f.srv.AdminPortalClient = ""
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusForbidden, "POST", "/v1/devices/"+lanDev+"/revoke", "admin", nil)
	if st := status(lanDev); st != registry.StatusActive {
		t.Fatalf("revoked without portal client: %s", st)
	}
	f.srv.AdminPortalClient = "sshtrust-admin"
	f.h = f.srv.Handler()
	// Admin through the portal: allowed.
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/devices/"+lanDev+"/revoke", "admin", nil)
	if st := status(lanDev); st != registry.StatusRevoked {
		t.Fatalf("portal admin revoke: %s", st)
	}
	// The owner revokes their own device with the CLI client.
	_, kienDev := f.enrollActive(t, "kien", registry.KeyTPM)
	if azp := f.srv.Tokens.(fakeTokens)["kien"].AuthorizedParty; azp != "sshtrust-client" {
		t.Fatalf("kien token azp %q", azp)
	}
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/devices/"+kienDev+"/revoke", "kien", nil)
	if st := status(kienDev); st != registry.StatusRevoked {
		t.Fatalf("owner revoke: %s", st)
	}
	// An admin revoking their own device needs no portal token either.
	_, ownDev := f.enrollActive(t, "admin-cli", registry.KeyTPM)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/devices/"+ownDev+"/revoke", "admin-cli", nil)
}
