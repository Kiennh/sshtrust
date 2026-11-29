package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// nodeTokenIAT registers a client-credentials token whose iat is at.
func (f *provFixture) nodeTokenIAT(tok, client, sub string, at int64) {
	f.srv.Tokens.(fakeTokens)[tok] = &authn.Identity{Subject: sub, IssuedAt: at,
		PreferredUsername: "service-account-" + strings.ToLower(client), AuthorizedParty: client}
}

const staleMsg = "token cấp trước khi xoay secret"

// R2-01: an access token made with the old secret stays valid offline until
// exp, so after a rotation the node endpoints refuse tokens issued at or
// before the rotation, the absent iat included, and accept later ones.
func TestRotatedSecretRefusesEarlierTokens(t *testing.T) {
	f := newHostRegFixture(t)
	sv := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		provReq("db1", "sshtrust-node-db1")))
	other := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		provReq("web1", "sshtrust-node-web1")))
	sub := f.kc.ByClientID("sshtrust-node-db1").ServiceAccountUserID
	subOther := f.kc.ByClientID("sshtrust-node-web1").ServiceAccountUserID
	old := f.now.Add(-time.Minute).Unix()

	// Never rotated: every token works, iat or not, however old.
	f.nodeTokenIAT("old", "sshtrust-node-db1", sub, old)
	f.nodeTokenIAT("noiat", "sshtrust-node-db1", sub, 0)
	f.hostSign(t, http.StatusOK, "old", "db1.evg.internal")
	f.hostSign(t, http.StatusOK, "noiat", "db1.evg.internal")
	f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "noiat", nil)

	f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
	if got, _ := f.store.GetServer(context.Background(), sv.ID); !got.NodeClientRotatedAt.Equal(f.now) {
		t.Fatalf("rotation mark %v, want %v", got.NodeClientRotatedAt, f.now)
	}
	if got, _ := f.store.GetServer(context.Background(), other.ID); !got.NodeClientRotatedAt.IsZero() {
		t.Fatalf("other server marked: %v", got.NodeClientRotatedAt)
	}

	// R3-01: Keycloak's clock may run ahead of the CA's, so a token made with
	// the old secret just before the rotation can carry iat > mark: the margin
	// NodeTokenRotationSkew is refused as well.
	skew := int64(policy.NodeTokenRotationSkew / time.Second)
	f.nodeTokenIAT("equal", "sshtrust-node-db1", sub, f.now.Unix())
	f.nodeTokenIAT("ahead1", "sshtrust-node-db1", sub, f.now.Unix()+1)
	f.nodeTokenIAT("aheadmax", "sshtrust-node-db1", sub, f.now.Unix()+skew)
	f.nodeTokenIAT("fresh", "sshtrust-node-db1", sub, f.now.Unix()+skew+1)
	events := api.NodeEventsRequest{Events: []api.NodeEvent{}}
	for _, tok := range []string{"old", "noiat", "equal", "ahead1", "aheadmax"} {
		for _, tc := range []struct{ method, path string }{
			{"POST", "/v1/hosts/sign"}, {"GET", "/v1/node/principals"}, {"POST", "/v1/node/events"},
		} {
			var body any
			switch tc.path {
			case "/v1/hosts/sign":
				body = hostReq(t, signer(t), []string{"db1.evg.internal"}, f.now.Unix())
			case "/v1/node/events":
				body = events
			}
			rec := f.mustDo(t, http.StatusForbidden, tc.method, tc.path, tok, body)
			if !strings.Contains(rec.Body.String(), staleMsg) {
				t.Errorf("%s %s with %q: %s", tc.method, tc.path, tok, rec.Body)
			}
		}
	}
	deny := f.lastAudit(t, api.ActionHostCertDeny)
	if deny.Server != "db1" || deny.Detail["source"] != policy.SourceServerRegistry ||
		!strings.Contains(deny.Detail["reason"].(string), staleMsg) {
		t.Fatalf("deny audit %+v", deny)
	}
	// A token issued after the rotation passes everywhere.
	f.hostSign(t, http.StatusOK, "fresh", "db1.evg.internal")
	f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "fresh", nil)
	f.mustDo(t, http.StatusOK, "POST", "/v1/node/events", "fresh", events)
	// Another client, however old its token, is not affected.
	f.nodeTokenIAT("other-old", "sshtrust-node-web1", subOther, old)
	f.hostSign(t, http.StatusOK, "other-old", "web1.evg.internal")
	// A wrong-sub token of the same client gets no rotation hint (and no server).
	f.nodeTokenIAT("impostor", "sshtrust-node-db1", "human-1", old)
	if out := decode[api.NodePrincipalsResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "impostor", nil)); len(out.Servers) != 0 {
		t.Fatalf("impostor sees servers: %+v", out)
	}
	rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", "impostor", hostReq(t, signer(t), []string{"db1.evg.internal"}, f.now.Unix()))
	if strings.Contains(rec.Body.String(), staleMsg) {
		t.Fatalf("rotation leaked to a wrong-sub token: %s", rec.Body)
	}
	// Rotating again moves the mark forward: the earlier fresh token is stale now.
	f.now = f.now.Add(time.Hour)
	f.relogin("admin")
	f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
	if rec := f.mustDo(t, http.StatusForbidden, "GET", "/v1/node/principals", "fresh", nil); !strings.Contains(rec.Body.String(), staleMsg) {
		t.Fatalf("second rotation: %s", rec.Body)
	}
}

// The mark survives edits of the server row that keep the client, never moves
// backwards, and goes away when the node_client changes (it is about one
// client's secret).
func TestRotationMarkLifecycle(t *testing.T) {
	f := newHostRegFixture(t)
	sv := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		provReq("db1", "sshtrust-node-db1")))
	f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
	f.putServer(t, sv.ID, api.ServerRequest{Name: "db1", Hostname: "db1.evg.internal", Port: 2222, Env: "dev",
		Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-db1"})
	got, _ := f.store.GetServer(context.Background(), sv.ID)
	if !got.NodeClientRotatedAt.Equal(f.now) {
		t.Fatalf("mark lost by an update: %v", got.NodeClientRotatedAt)
	}
	if _, err := f.store.RotateNodeClient(context.Background(), sv.ID, "sshtrust-node-db1", f.now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.store.GetServer(context.Background(), sv.ID); !got.NodeClientRotatedAt.Equal(f.now) {
		t.Fatalf("mark moved backwards: %v", got.NodeClientRotatedAt)
	}
	if _, err := f.store.RotateNodeClient(context.Background(), sv.ID, "other-client", f.now); err != registry.ErrNotFound {
		t.Fatalf("other client: %v", err)
	}
	f.kc.Add("sshtrust-node-db1c", nil)
	f.putServer(t, sv.ID, api.ServerRequest{Name: "db1", Hostname: "db1.evg.internal", Port: 2222, Env: "dev",
		Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-db1c"})
	if got, _ := f.store.GetServer(context.Background(), sv.ID); !got.NodeClientRotatedAt.IsZero() {
		t.Fatalf("mark kept across a node_client change: %v", got.NodeClientRotatedAt)
	}
}
