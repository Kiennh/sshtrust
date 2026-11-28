package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// statusFailStore fails SetDeviceStatus for the devices in fail (other error)
// or in gone (ErrNotFound, deleted meanwhile).
type statusFailStore struct {
	registry.Store
	fail, gone map[string]bool
}

func (s statusFailStore) SetDeviceStatus(ctx context.Context, id string, st registry.DeviceStatus) error {
	if s.fail[id] {
		return errors.New("db timeout")
	}
	if s.gone[id] {
		return registry.ErrNotFound
	}
	return s.Store.SetDeviceStatus(ctx, id, st)
}

func (f *accessFixture) status(t *testing.T, id string) registry.DeviceStatus {
	t.Helper()
	d, err := f.store.GetDevice(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d.Status
}

// Security review L1: revokeUser no longer ignores SetDeviceStatus errors.
// A failure is a 500 and an audit with the failed count, but the user's
// certificates are still revoked (access is cut with every available means).
func TestRevokeUserReportsDeviceFailures(t *testing.T) {
	f := newAccessFixture(t)
	dev1, id1 := f.enrollActive(t, "kien", registry.KeyTPM)
	dev2, id2 := f.enrollActive(t, "kien", registry.KeyTPM)
	_, id3 := f.enrollActive(t, "kien", registry.KeyTPM)
	rec := f.sign(t, "kien", dev1, id1, []string{"dev-team"})
	if rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	serial := decode[api.SignResponse](t, rec).Serial
	_ = dev2

	f.srv.Store = statusFailStore{Store: f.store, fail: map[string]bool{id2: true}, gone: map[string]bool{id3: true}}
	f.h = f.srv.Handler()
	rec = f.mustDo(t, http.StatusInternalServerError, "POST", "/v1/admin/users/u1/revoke", "admin", nil)
	if strings.Contains(rec.Body.String(), "db timeout") {
		t.Fatalf("internal error leaked: %s", rec.Body)
	}
	if f.status(t, id1) != registry.StatusRevoked || f.status(t, id2) != registry.StatusActive {
		t.Fatalf("statuses: %s %s", f.status(t, id1), f.status(t, id2))
	}
	serials, _ := f.store.RevokedSerials(context.Background(), f.now)
	if len(serials) != 1 || serials[0] != serial {
		t.Fatalf("certs of the user must be revoked even when a device failed: %v", serials)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionUserRevoke}, Limit: 10})
	if len(evs) != 1 || evs[0].Result != registry.ResultError || evs[0].Detail["failed_devices"] != 1 || evs[0].Detail["devices"] != 3 {
		t.Fatalf("audit = %+v", evs)
	}
}

// A device that vanished (ErrNotFound) is not a failure, and the audit says
// zero devices failed.
func TestRevokeUserSucceeds(t *testing.T) {
	f := newAccessFixture(t)
	_, id1 := f.enrollActive(t, "kien", registry.KeyTPM)
	_, id2 := f.enrollActive(t, "kien", registry.KeyTPM)
	f.srv.Store = statusFailStore{Store: f.store, gone: map[string]bool{id2: true}}
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/users/u1/revoke", "admin", nil)
	if f.status(t, id1) != registry.StatusRevoked {
		t.Fatal("device not revoked")
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionUserRevoke}, Limit: 10})
	if len(evs) != 1 || evs[0].Result != registry.ResultOK || evs[0].Detail["failed_devices"] != 0 {
		t.Fatalf("audit = %+v", evs)
	}
}

// Security review L4: a certificate carrying a sensitive principal has no
// permit-agent-forwarding; one without keeps the default extensions.
func TestSensitiveCertHasNoAgentForwarding(t *testing.T) {
	f := newAccessFixture(t)
	prod := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	dev := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"app", "root"}})
	f.createGrant(t, api.GrantRequest{ServerID: prod.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	f.createGrant(t, api.GrantRequest{ServerID: dev.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	f.createGrant(t, api.GrantRequest{ServerID: dev.ID, Account: "root", SubjectType: "user", Subject: "kien"})
	hw, hwID := f.enrollAttested(t, "kien", registry.KeyTPM)

	exts := func(principals ...string) map[string]string {
		t.Helper()
		rec := f.signKey(t, "kien", hw, hwID, hw.PublicKey(), principals)
		if rec.Code != http.StatusOK {
			t.Fatalf("sign %v: %d %s", principals, rec.Code, rec.Body)
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(decode[api.SignResponse](t, rec).Certificate))
		if err != nil {
			t.Fatal(err)
		}
		return pk.(*ssh.Certificate).Extensions
	}
	const agent = "permit-agent-forwarding"
	if e := exts("dev-team"); e[agent] != "" || len(e) != 3 {
		t.Fatalf("plain cert extensions = %v, want pty + agent + port forwarding", e)
	}
	if _, ok := exts("web1:app")["permit-pty"]; !ok {
		t.Fatal("web1:app lost permit-pty")
	}
	if _, ok := exts("web1:app")[agent]; !ok {
		t.Fatal("non-sensitive principal lost agent forwarding")
	}
	for _, p := range [][]string{{"db1:app"}, {"web1:root"}, {"dev-team", "db1:app"}} {
		e := exts(p...)
		if _, ok := e[agent]; ok {
			t.Fatalf("%v: sensitive cert allows agent forwarding: %v", p, e)
		}
		if _, ok := e["permit-pty"]; !ok {
			t.Fatalf("%v: lost permit-pty", p)
		}
	}
}
