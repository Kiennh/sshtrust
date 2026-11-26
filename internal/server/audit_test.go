package server

import (
	"context"
	"encoding/csv"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func (f *accessFixture) audit(t *testing.T, token, query string) api.AuditPage {
	t.Helper()
	path := "/v1/admin/audit"
	if token != "admin" {
		path = "/v1/audit/me"
	}
	if query != "" {
		path += "?" + query
	}
	return decode[api.AuditPage](t, f.mustDo(t, http.StatusOK, "GET", path, token, nil))
}

func actions(p api.AuditPage) []string {
	var out []string
	for _, e := range p.Events {
		out = append(out, e.Action)
	}
	return out
}

func TestAuditRecordsActions(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+kID+"/approve", "admin", nil)
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/ssh/sign", "kien", nil) // malformed: not audited
	if rec := f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}); rec.Code != http.StatusOK {
		t.Fatalf("sign %d", rec.Code)
	}
	if rec := f.sign(t, "kien", kd, kID, []string{"nope"}); rec.Code != http.StatusForbidden {
		t.Fatalf("deny %d", rec.Code)
	}
	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+g.ID, "admin", nil)
	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+sv.ID, "admin", nil)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/devices/"+kID+"/revoke", "kien", nil)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/users/u1/revoke", "admin", nil)

	p := f.audit(t, "admin", "limit=500")
	want := []string{"user.revoke", "device.revoke", "server.delete", "grant.delete", "cert.deny", "cert.issue",
		"device.approve", "grant.create", "server.create"}
	if strings.Join(actions(p), ",") != strings.Join(want, ",") {
		t.Fatalf("got %v\nwant %v", actions(p), want)
	}
	byAction := map[string]api.AuditEvent{}
	for _, e := range p.Events {
		byAction[e.Action] = e
	}
	if e := byAction["cert.issue"]; e.Serial == nil || e.User != "kien" || e.UserSub != "u1" || e.DeviceID != kID || e.Source != "ca" || e.Result != "ok" {
		t.Fatalf("cert.issue %+v", e)
	}
	if e := byAction["cert.deny"]; e.Result != "denied" || e.Detail["reason"] == nil {
		t.Fatalf("cert.deny %+v", e)
	}
	if e := byAction["grant.create"]; e.ActorUsername != "admin" || e.User != "kien" || e.Server != "sshd-1" || e.Account != "deploy" {
		t.Fatalf("grant.create %+v", e)
	}
	if e := byAction["device.approve"]; e.UserSub != "u1" || e.ActorSub != "a1" {
		t.Fatalf("device.approve %+v", e)
	}
	// Filters.
	if p := f.audit(t, "admin", "action=grant.&action=server.create"); len(p.Events) != 3 {
		t.Fatalf("action filter: %v", actions(p))
	}
	if p := f.audit(t, "admin", "actor=admin&result=ok"); len(p.Events) != 6 {
		t.Fatalf("actor filter: %v", actions(p))
	}
	if p := f.audit(t, "admin", "serial="+strconv.FormatUint(*byAction["cert.issue"].Serial, 10)); len(p.Events) != 1 {
		t.Fatalf("serial filter: %v", actions(p))
	}
	for _, q := range []string{"limit=0", "limit=501", "from=yesterday", "result=maybe", "action=GRANT", "cursor=@@",
		"serial=-1", "bogus=1", "format=xml", "from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z"} {
		f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/audit?"+q, "admin", nil)
	}
}

func TestAuditPermissionsAndMe(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	ld, lID := f.enrollActive(t, "lan", registry.KeyTPM)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+kID+"/approve", "admin", nil)
	f.sign(t, "kien", kd, kID, nil)
	f.sign(t, "lan", ld, lID, nil)

	for _, tok := range []string{"kien", "node"} {
		f.mustDo(t, http.StatusForbidden, "GET", "/v1/admin/audit", tok, nil)
		f.mustDo(t, http.StatusForbidden, "GET", "/v1/admin/certs", tok, nil)
	}
	f.mustDo(t, http.StatusUnauthorized, "GET", "/v1/audit/me", "", nil)

	me := f.audit(t, "kien", "")
	if got := strings.Join(actions(me), ","); got != "cert.issue,device.approve" {
		t.Fatalf("kien sees %s", got)
	}
	for _, e := range me.Events {
		if e.UserSub != "u1" {
			t.Fatalf("foreign event: %+v", e)
		}
		if e.Action == "device.approve" && (e.ActorSub != "" || e.ActorUsername != "" || e.RemoteAddr != "") {
			t.Fatalf("admin identity leaked: %+v", e)
		}
	}
	// A user cannot widen the query to others or to admin actions.
	for _, q := range []string{"user=lan", "actor=admin", "source=ca", "action=grant.create", "action=server.", "format=csv"} {
		f.mustDo(t, http.StatusBadRequest, "GET", "/v1/audit/me?"+q, "kien", nil)
	}
	// The "." prefix of a visible action expands only within the visible set.
	if p := f.audit(t, "kien", "action=cert."); len(p.Events) != 1 {
		t.Fatalf("cert. prefix: %v", actions(p))
	}
	lan := f.audit(t, "lan", "")
	if got := strings.Join(actions(lan), ","); got != "cert.issue" {
		t.Fatalf("lan sees %s", got)
	}
}

func TestAuditPaginationAndCSV(t *testing.T) {
	f := newAccessFixture(t)
	base := f.now
	for i := 0; i < 7; i++ {
		f.now = base.Add(time.Duration(i) * time.Second)
		f.createServer(t, api.ServerRequest{Name: "s" + strconv.Itoa(i), Hostname: "h", Env: "dev", Description: "=cmd|' /C calc'!A0"})
	}
	var seen []int64
	q := "limit=3&action=server.create"
	for {
		p := f.audit(t, "admin", q)
		for _, e := range p.Events {
			seen = append(seen, e.ID)
		}
		if p.NextCursor == "" {
			break
		}
		q = "limit=3&action=server.create&cursor=" + url.QueryEscape(p.NextCursor)
	}
	if len(seen) != 7 || seen[0] < seen[6] {
		t.Fatalf("pages: %v", seen)
	}

	rec := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/audit?format=csv&limit=2", "admin", nil)
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv") || rec.Header().Get("X-SSHTrust-Truncated") != "" {
		t.Fatalf("csv headers %v", rec.Header())
	}
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil || len(rows) != 8 || rows[0][0] != "id" {
		t.Fatalf("csv rows %d %v", len(rows), err)
	}
	for _, row := range rows[1:] {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Fatalf("formula not neutralised: %q", cell)
			}
		}
	}
}

func TestAuditCSVTruncated(t *testing.T) {
	f := newAccessFixture(t)
	for i := 0; i < api.AuditCSVMaxRows+5; i++ {
		_, _ = f.store.AppendAudit(context.Background(), &registry.AuditEvent{At: f.now, Source: "ca", Action: "cert.deny", Result: "denied"})
	}
	rec := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/audit?format=csv", "admin", nil)
	if rec.Header().Get("X-SSHTrust-Truncated") != "true" || rec.Header().Get("X-SSHTrust-Next-Cursor") == "" {
		t.Fatalf("headers %v", rec.Header())
	}
	rows, _ := csv.NewReader(rec.Body).ReadAll()
	if len(rows) != api.AuditCSVMaxRows+1 {
		t.Fatalf("rows %d", len(rows))
	}
}

func nodeEvent(f *accessFixture, kind, account, keyID, serial string, at time.Time) api.NodeEvent {
	return api.NodeEvent{At: at, Kind: kind, Account: account, RemoteAddr: "10.0.0.5", KeyID: keyID, Serial: serial}
}

func TestNodeEvents(t *testing.T) {
	f := newAccessFixture(t)
	f.srv.AuditRetention = 90 * 24 * time.Hour
	sv := f.createServer(t, sshd1)
	f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}, NodeClient: "sshtrust-node-db1"})
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	sr := decode[api.SignResponse](t, f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}))
	serial := strconv.FormatUint(sr.Serial, 10)
	keyID := "kien@" + kID

	post := func(tok string, evs ...api.NodeEvent) (int, api.NodeEventsResponse) {
		rec := do(t, f.h, "POST", "/v1/node/events", tok, api.NodeEventsRequest{Events: evs})
		var r api.NodeEventsResponse
		if rec.Code == http.StatusOK {
			r = decode[api.NodeEventsResponse](t, rec)
		}
		return rec.Code, r
	}
	at := f.now.Add(-time.Minute)
	good := nodeEvent(f, "login", "deploy", keyID, serial, at)
	forged := nodeEvent(f, "login", "deploy", "lan@"+kID, serial, at)                       // key_id mismatch
	unknown := nodeEvent(f, "login", "deploy", keyID, "12345", at)                          // no such serial
	failed := nodeEvent(f, "login_failed", "admin", "", "", at)                             // password spray
	future := nodeEvent(f, "login", "deploy", keyID, serial, f.now.Add(10*time.Minute))     // rejected
	ancient := nodeEvent(f, "login", "deploy", keyID, serial, f.now.Add(-100*24*time.Hour)) // dropped
	badKind := nodeEvent(f, "logout", "deploy", keyID, serial, at)
	otherServer := good
	otherServer.Server = "db1"

	code, r := post("node", good, forged, unknown, failed, future, ancient, badKind, otherServer)
	if code != http.StatusOK || r.Accepted != 4 || r.Dropped != 1 || len(r.Rejected) != 3 {
		t.Fatalf("%d %+v", code, r)
	}
	// Idempotent resend.
	if _, r := post("node", good, forged); r.Accepted != 0 || r.Duplicates != 2 {
		t.Fatalf("resend %+v", r)
	}
	// Only service accounts, only nodes that serve a server.
	for _, tok := range []string{"kien", "admin", "spoof", "posing"} {
		if code, _ := post(tok, good); code != http.StatusForbidden {
			t.Fatalf("%s: %d", tok, code)
		}
	}
	if code, _ := post("nodeX", good); code != http.StatusForbidden {
		t.Fatalf("node without server: %d", code)
	}
	many := make([]api.NodeEvent, api.NodeEventsMaxBatch+1)
	if code, _ := post("node", many...); code != http.StatusBadRequest {
		t.Fatalf("batch limit: %d", code)
	}

	p := f.audit(t, "admin", "action=ssh.&server=sshd-1")
	if len(p.Events) != 4 {
		t.Fatalf("events %+v", p.Events)
	}
	var verified, unverified int
	for _, e := range p.Events {
		if e.Source != "node:sshtrust-node-dev" || e.Verified == nil {
			t.Fatalf("source/verified %+v", e)
		}
		if *e.Verified {
			verified++
			if e.Detail["key_id"] != keyID || e.UserSub != "u1" || e.Detail["principal_ok"] != true || e.User != "kien" {
				t.Fatalf("verified event %+v", e)
			}
		} else {
			unverified++
			if e.UserSub != "" {
				t.Fatalf("unverified event attributed to a sub: %+v", e)
			}
		}
	}
	if verified != 1 || unverified != 3 {
		t.Fatalf("verified %d unverified %d", verified, unverified)
	}
	// The user sees only the verified login with their cert, not the forged one.
	me := f.audit(t, "kien", "action=ssh.login")
	if len(me.Events) != 1 || me.Events[0].Verified == nil || !*me.Events[0].Verified {
		t.Fatalf("me %+v", me.Events)
	}
	// By user (claimed) for admins, forged one included and flagged.
	if p := f.audit(t, "admin", "user=lan&action=ssh.login"); len(p.Events) != 1 || *p.Events[0].Verified {
		t.Fatalf("forged %+v", p.Events)
	}
}

func TestAdminCerts(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	ld, lID := f.enrollActive(t, "lan", registry.KeyTPM)
	f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"})
	f.now = f.now.Add(time.Second)
	f.sign(t, "kien", kd, kID, []string{"dev-team"})
	f.now = f.now.Add(time.Second)
	f.sign(t, "lan", ld, lID, nil) // principal "ops" from the Keycloak group

	p := decode[api.CertPage](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/certs?user=kien", "admin", nil))
	if len(p.Certs) != 2 || p.Certs[0].User != "kien" || p.Certs[0].CreatedAt == nil || p.Certs[0].OwnerSub != "u1" {
		t.Fatalf("certs %+v", p)
	}
	p = decode[api.CertPage](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/certs?server=sshd-1&active=true", "admin", nil))
	if len(p.Certs) != 1 || p.Certs[0].Principals[0] != "sshd-1:deploy" {
		t.Fatalf("server filter %+v", p)
	}
	p = decode[api.CertPage](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/certs?limit=2", "admin", nil))
	if len(p.Certs) != 2 || p.NextCursor == "" || p.Certs[0].User != "lan" {
		t.Fatalf("page %+v", p)
	}
	p2 := decode[api.CertPage](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/certs?limit=2&cursor="+url.QueryEscape(p.NextCursor), "admin", nil))
	if len(p2.Certs) != 1 || p2.Certs[0].Serial == p.Certs[1].Serial || p2.NextCursor != "" {
		t.Fatalf("page2 %+v", p2)
	}
	for _, q := range []string{"active=yes", "user=A*", "server=a:b", "x=1"} {
		f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/certs?"+q, "admin", nil)
	}
}

// failingAudit makes AppendAudit fail, to check fail-closed issuance.
type failingAudit struct{ *registry.MemoryStore }

func (failingAudit) AppendAudit(context.Context, *registry.AuditEvent) (bool, error) {
	return false, errors.New("db down")
}

func TestCertIssueFailsClosedWithoutAudit(t *testing.T) {
	f := newAccessFixture(t)
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	f.srv.Store = failingAudit{f.store}
	rec := f.sign(t, "kien", kd, kID, nil)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "cert-v01") {
		t.Fatalf("sign without audit: %d %s", rec.Code, rec.Body)
	}
	if got := f.revoked(t); len(got) != 1 {
		t.Fatalf("unaudited cert not revoked: %v", got)
	}
	// Admin mutations are best-effort: they succeed and the failure is logged.
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", sshd1)
	// Node events fail closed so the node retries.
	f.srv.Store = failingAudit{f.store}
	if rec := do(t, f.h, "POST", "/v1/node/events", "node", api.NodeEventsRequest{Events: []api.NodeEvent{
		nodeEvent(f, "login_failed", "root", "", "", f.now)}}); rec.Code != http.StatusInternalServerError {
		t.Fatalf("node events: %d", rec.Code)
	}
}

// grantDeletedDuringSign deletes a grant right after the cert is recorded,
// i.e. after the deletion's revocation would have run without seeing it.
type grantDeletedDuringSign struct {
	*registry.MemoryStore
	grantID string
}

func (s grantDeletedDuringSign) RecordCert(ctx context.Context, c *registry.IssuedCert) error {
	if err := s.MemoryStore.RecordCert(ctx, c); err != nil {
		return err
	}
	_, err := s.MemoryStore.DeleteGrant(ctx, s.grantID)
	return err
}

func TestSignRaceWithGrantDeletion(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	f.srv.Store = grantDeletedDuringSign{f.store, g.ID}
	rec := f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if got := f.revoked(t); len(got) != 1 {
		t.Fatalf("cert with stale principal not revoked: %v", got)
	}
}

type stdLog struct{ t *testing.T }

func (l stdLog) Info(msg string, a ...any)  { l.t.Log(append([]any{msg}, a...)...) }
func (l stdLog) Error(msg string, a ...any) { l.t.Log(append([]any{"ERROR", msg}, a...)...) }

func TestRunAuditRetention(t *testing.T) {
	store := registry.NewMemoryStore()
	now := time.Now()
	_, _ = store.AppendAudit(context.Background(), &registry.AuditEvent{At: now.Add(-100 * 24 * time.Hour), Source: "ca", Action: "grant.create", Result: "ok"})
	_, _ = store.AppendAudit(context.Background(), &registry.AuditEvent{At: now, Source: "ca", Action: "grant.create", Result: "ok"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RunAuditRetention(ctx, store, 90*24*time.Hour, 10*time.Millisecond, stdLog{t}); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		evs, _ := store.QueryAudit(context.Background(), registry.AuditFilter{Limit: 10})
		if len(evs) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not purged: %d events", len(evs))
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	// retention 0 = disabled, returns immediately.
	RunAuditRetention(context.Background(), store, 0, time.Hour, stdLog{t})
}
