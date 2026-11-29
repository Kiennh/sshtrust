package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func rotatePath(id string) string { return "/v1/admin/servers/" + id + "/node-client/rotate-secret" }

func TestRotateNodeClientSecret(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	// An unused install session holds the old secret: rotation cancels it.
	_, tok := f.newSession(t, sv.ID, nil)
	rec := f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	resp := decode[api.NodeClientSecretResponse](t, rec)
	cur := f.kc.ByClientID("sshtrust-node-db1").Secret
	if resp.NodeClient != "sshtrust-node-db1" || resp.NodeClientSecret == "" || resp.NodeClientSecret == sv.NodeClientSecret ||
		resp.NodeClientSecret != cur || resp.CancelledInstallSessions != 1 || f.kc.RotateCalls != 1 {
		t.Fatalf("resp %+v, rotations %d", resp, f.kc.RotateCalls)
	}
	if r := do(t, f.h, "GET", "/i/"+tok, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("session with the old secret still usable: %d", r.Code)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionNodeClientRotateSecret}, Limit: 10})
	if len(evs) != 1 || evs[0].Result != registry.ResultOK || evs[0].TargetID != sv.ID || evs[0].ActorUsername != "admin" ||
		evs[0].Detail["node_client"] != "sshtrust-node-db1" {
		t.Fatalf("audit = %+v", evs)
	}
	// The new secret is in this response only.
	f.assertNoSecret(t, resp.NodeClientSecret)
	for _, p := range []string{"/v1/admin/servers", "/v1/admin/servers/" + sv.ID} {
		if strings.Contains(f.mustDo(t, http.StatusOK, "GET", p, "admin", nil).Body.String(), resp.NodeClientSecret) {
			t.Errorf("GET %s returns the secret", p)
		}
	}
	// A session created afterwards carries the new secret.
	_, tok2 := f.newSession(t, sv.ID, nil)
	if r := do(t, f.h, "GET", "/i/"+tok2, "", nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), resp.NodeClientSecret) {
		t.Fatalf("new session: %d", r.Code)
	}
}

// Only clients SSHTrust created for this server are rotated; everything
// else is refused without touching Keycloak's secrets.
func TestRotateNodeClientSecretRefused(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	hand := f.kc.Add("sshtrust-node-hand", nil)
	handSv := f.createServer(t, api.ServerRequest{Name: "hand1", Hostname: "h.evg.internal", Env: "dev", NodeClient: "sshtrust-node-hand"})
	other := f.kc.Add("sshtrust-node-other", map[string]string{keycloakadmin.ManagedAttribute: sv.ID})
	otherSv := f.createServer(t, api.ServerRequest{Name: "other1", Hostname: "o.evg.internal", Env: "dev", NodeClient: "sshtrust-node-other"})
	gone := f.createServer(t, api.ServerRequest{Name: "gone1", Hostname: "g.evg.internal", Env: "dev", NodeClient: "sshtrust-node-gone"})
	plain := f.createServer(t, api.ServerRequest{Name: "plain1", Hostname: "p.evg.internal", Env: "dev"})
	for _, id := range []string{handSv.ID, otherSv.ID, gone.ID, plain.ID} {
		f.mustDo(t, http.StatusConflict, "POST", rotatePath(id), "admin", nil)
	}
	f.mustDo(t, http.StatusNotFound, "POST", rotatePath("0123456789abcdef0123456789abcdef"), "admin", nil)
	f.mustDo(t, http.StatusNotFound, "POST", rotatePath("bad"), "admin", nil)
	// Not admins, stale login: refused before Keycloak.
	f.mustDo(t, http.StatusForbidden, "POST", rotatePath(sv.ID), "kien", nil)
	f.mustDo(t, http.StatusForbidden, "POST", rotatePath(sv.ID), "node", nil)
	f.mustDo(t, http.StatusUnauthorized, "POST", rotatePath(sv.ID), "", nil)
	f.srv.Tokens.(fakeTokens)["admin-old"] = &authn.Identity{Subject: "a9", PreferredUsername: "admin-old", AuthorizedParty: "sshtrust-admin",
		Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix() - 301}
	f.kc.Allow("admin-old", kctest.AllRoles)
	before := f.kc.Requests()
	rec := f.mustDo(t, http.StatusUnauthorized, "POST", rotatePath(sv.ID), "admin-old", nil)
	if decode[api.ErrorResponse](t, rec).Code != api.ErrCodeReauthRequired || f.kc.Requests() != before {
		t.Fatalf("stale login: %s, Keycloak requests %d", rec.Body, f.kc.Requests()-before)
	}
	// Admin without manage-clients: 403 keycloak_forbidden.
	f.srv.Tokens.(fakeTokens)["admin-view"] = &authn.Identity{Subject: "a8", PreferredUsername: "admin-view", AuthorizedParty: "sshtrust-admin",
		Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix()}
	f.kc.Allow("admin-view", kctest.Roles{ViewUsers: true})
	rec = f.mustDo(t, http.StatusForbidden, "POST", rotatePath(sv.ID), "admin-view", nil)
	if decode[api.ErrorResponse](t, rec).Code != api.ErrCodeKeycloakForbidden {
		t.Errorf("forbidden: %s", rec.Body)
	}
	// Feature off.
	nc := f.srv.NodeClients
	f.srv.NodeClients = nil
	f.mustDo(t, http.StatusConflict, "POST", rotatePath(sv.ID), "admin", nil)
	f.srv.NodeClients = nc
	if f.kc.RotateCalls != 0 || f.kc.ByClientID("sshtrust-node-hand").Secret != hand.Secret ||
		f.kc.ByClientID("sshtrust-node-other").Secret != other.Secret ||
		f.kc.ByClientID("sshtrust-node-db1").Secret != sv.NodeClientSecret {
		t.Fatalf("a refused request rotated a secret (%d)", f.kc.RotateCalls)
	}
}

// R3-03: under the secret-rotation client policy the rotation also deletes
// the old ("rotated") secret, so the old secret stops working at once.
func TestRotateNodeClientSecretPurgesRotatedSecret(t *testing.T) {
	f := newSessFixture(t)
	f.kc.Set(func(k *kctest.Fake) { k.SecretRotationPolicy = true })
	sv := f.provisioned(t, "db1")
	rec := f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
	resp := decode[api.NodeClientSecretResponse](t, rec)
	if f.kc.PurgeCalls != 1 || f.kc.SecretValid("sshtrust-node-db1", sv.NodeClientSecret) || !f.kc.SecretValid("sshtrust-node-db1", resp.NodeClientSecret) {
		t.Fatalf("purge calls %d, old secret valid %v", f.kc.PurgeCalls, f.kc.SecretValid("sshtrust-node-db1", sv.NodeClientSecret))
	}
	ev := f.lastAudit(t, api.ActionNodeClientRotateSecret)
	if ev.Detail["rotated_secret_purge_failed"] != nil || ev.Detail["rotated_secret_purge_skipped"] != nil || resp.RotatedSecretPurgeFailed {
		t.Fatalf("audit %+v, response %+v", ev.Detail, resp)
	}
	// omitempty: a clean rotation carries no flag at all.
	if strings.Contains(rec.Body.String(), "rotated_secret_purge_failed") {
		t.Fatalf("flag in a clean response: %s", rec.Body.String())
	}
}

// A purge failure never loses the new secret: it is logged and audited, and
// the rotation (mark, revocation) is still recorded. 404/405 are silent.
func TestRotateNodeClientSecretPurgeFailureIsReported(t *testing.T) {
	f := newSessFixture(t)
	f.kc.Set(func(k *kctest.Fake) { k.SecretRotationPolicy, k.FailPurge = true, true })
	sv := f.provisioned(t, "db1")
	rec := f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
	resp := decode[api.NodeClientSecretResponse](t, rec)
	if resp.NodeClientSecret == "" || resp.NodeClientSecret != f.kc.ByClientID("sshtrust-node-db1").Secret {
		t.Fatalf("new secret lost: %+v", resp)
	}
	// R4-01: the admin sees that a manual step is left.
	if !resp.RotatedSecretPurgeFailed || !strings.Contains(rec.Body.String(), `"rotated_secret_purge_failed":true`) {
		t.Fatalf("purge failure not in the response: %s", rec.Body.String())
	}
	ev := f.lastAudit(t, api.ActionNodeClientRotateSecret)
	if ev.Result != registry.ResultOK || ev.Detail["rotated_secret_purge_failed"] != true || ev.Detail["rotated_secret_purge_error"] == nil ||
		!strings.Contains(f.log.String(), "purge rotated secret failed") {
		t.Fatalf("audit %+v", ev)
	}
	f.assertNoSecret(t, resp.NodeClientSecret)
	if got, _ := f.store.GetServer(context.Background(), sv.ID); got.NodeClientRotatedAt.IsZero() {
		t.Fatal("the rotation mark was not recorded after a purge failure")
	}

	// An endpoint Keycloak does not have (404/405): not a failure (no flag in
	// the response) but audited as skipped, with the status (R4-01).
	for _, st := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		f.kc.Set(func(k *kctest.Fake) { k.FailPurge, k.PurgeStatus = false, st })
		f.now = f.now.Add(time.Hour)
		f.relogin("admin")
		rec := f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
		if r := decode[api.NodeClientSecretResponse](t, rec); r.RotatedSecretPurgeFailed {
			t.Fatalf("status %d: flagged as failed", st)
		}
		ev := f.lastAudit(t, api.ActionNodeClientRotateSecret)
		if ev.Detail["rotated_secret_purge_failed"] != nil || ev.Detail["rotated_secret_purge_skipped"] != true ||
			ev.Detail["rotated_secret_purge_status"] != float64(st) && ev.Detail["rotated_secret_purge_status"] != st {
			t.Fatalf("status %d: audit %+v", st, ev.Detail)
		}
	}
}
