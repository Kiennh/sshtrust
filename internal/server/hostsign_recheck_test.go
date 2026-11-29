package server

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// beforeHostRecord runs hook once, just before the host cert is recorded:
// the moment a concurrent server change finishes its sweep without seeing a
// cert that is still being written (R3-02).
type beforeHostRecord struct {
	registry.Store
	hook func()
}

func (s *beforeHostRecord) RecordHostCert(ctx context.Context, c *registry.HostCert) error {
	if h := s.hook; h != nil {
		s.hook = nil
		h()
	}
	return s.Store.RecordHostCert(ctx, c)
}

// R3-02: POST /v1/hosts/sign re-reads the server after recording the cert; a
// delete / hostname change / node_client change / secret rotation that raced
// with the issuance revokes the recorded cert and answers 409.
func TestHostSignRecheckRevokesAfterConcurrentServerChange(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook func(t *testing.T, f *provFixture, sv api.ServerCreateResponse)
		want int
	}{
		{"unrelated change", func(t *testing.T, f *provFixture, sv api.ServerCreateResponse) {
			f.putServer(t, sv.ID, api.ServerRequest{Name: "db1", Hostname: "db1.evg.internal", Port: 2222, Env: "dev",
				Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-db1"})
		}, http.StatusOK},
		{"server deleted", func(t *testing.T, f *provFixture, sv api.ServerCreateResponse) {
			f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+sv.ID, "admin", nil)
		}, http.StatusConflict},
		{"hostname changed", func(t *testing.T, f *provFixture, sv api.ServerCreateResponse) {
			f.putServer(t, sv.ID, api.ServerRequest{Name: "db1", Hostname: "db1b.evg.internal", Port: 22, Env: "dev",
				Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-db1"})
		}, http.StatusConflict},
		{"node_client changed", func(t *testing.T, f *provFixture, sv api.ServerCreateResponse) {
			f.kc.Add("sshtrust-node-db1c", nil)
			f.putServer(t, sv.ID, api.ServerRequest{Name: "db1", Hostname: "db1.evg.internal", Port: 22, Env: "dev",
				Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-db1c"})
		}, http.StatusConflict},
		{"secret rotated", func(t *testing.T, f *provFixture, sv api.ServerCreateResponse) {
			f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil)
		}, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHostRegFixture(t)
			sv := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
				provReq("db1", "sshtrust-node-db1")))
			// iat 0 predates any rotation mark: the rotation case must be caught.
			f.nodeToken("db1", "sshtrust-node-db1", f.kc.ByClientID("sshtrust-node-db1").ServiceAccountUserID)
			f.srv.Store = &beforeHostRecord{Store: f.store, hook: func() { tc.hook(t, f, sv) }}
			f.h = f.srv.Handler()

			rec := f.mustDo(t, tc.want, "POST", "/v1/hosts/sign", "db1", hostReq(t, signer(t), []string{"db1.evg.internal"}, f.now.Unix()))
			certs := f.store.HostCerts()
			if len(certs) != 1 {
				t.Fatalf("recorded host certs: %d", len(certs))
			}
			if tc.want == http.StatusOK {
				if certs[0].Revoked {
					t.Fatal("cert revoked by an unrelated change")
				}
				f.lastAudit(t, api.ActionHostCertIssue)
				return
			}
			if !certs[0].Revoked {
				t.Fatal("the cert recorded before the change was not revoked")
			}
			got, _ := f.store.RevokedHostSerials(context.Background(), f.now)
			if !slices.Contains(got, certs[0].Serial) {
				t.Fatalf("serial %d missing from the KRL input %v", certs[0].Serial, got)
			}
			if strings.Contains(rec.Body.String(), "BEGIN") || strings.Contains(rec.Body.String(), "ecdsa-sha2-nistp256-cert") {
				t.Fatalf("certificate leaked in the 409: %s", rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "vừa thay đổi") {
				t.Errorf("409 message: %s", rec.Body)
			}
			deny := f.lastAudit(t, api.ActionHostCertDeny)
			if deny.Detail["serial"] != strconv.FormatUint(certs[0].Serial, 10) {
				t.Fatalf("deny audit %+v", deny.Detail)
			}
			evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionHostCertIssue}, Limit: 10})
			if len(evs) != 0 {
				t.Fatalf("host_cert.issue audited for a revoked cert: %+v", evs)
			}
		})
	}
}

// A failing re-check read revokes the cert and answers 500 (fail closed).
type failingServerRecheck struct{ registry.Store }

func (failingServerRecheck) GetServerForRecheck(context.Context, string) (*registry.Server, error) {
	return nil, context.DeadlineExceeded
}

func TestHostSignRecheckFailureFailsClosed(t *testing.T) {
	f := newHostRegFixture(t)
	decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1")))
	f.nodeToken("db1", "sshtrust-node-db1", f.kc.ByClientID("sshtrust-node-db1").ServiceAccountUserID)
	f.srv.Store = failingServerRecheck{f.store}
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusInternalServerError, "POST", "/v1/hosts/sign", "db1", hostReq(t, signer(t), []string{"db1.evg.internal"}, f.now.Unix()))
	certs := f.store.HostCerts()
	if len(certs) != 1 || !certs[0].Revoked {
		t.Fatalf("certs %+v", certs)
	}
}
