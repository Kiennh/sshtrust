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

	"golang.org/x/crypto/ssh"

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
	_ = f.store.SetDeviceStatus(context.Background(), kID, registry.StatusPending) // approve: pending -> active only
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
	_ = f.store.SetDeviceStatus(context.Background(), kID, registry.StatusPending) // approve: pending -> active only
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
	// The last written row is the cursor; continuing from it covers the
	// rest exactly once (no gap, no overlap).
	seen := map[string]bool{}
	for _, row := range rows[1:] {
		seen[row[0]] = true
	}
	last := rows[len(rows)-1][0]
	cur, _ := registry.ParseCursor(rec.Header().Get("X-SSHTrust-Next-Cursor"))
	if strconv.FormatUint(cur.ID, 10) != last {
		t.Fatalf("next cursor %d is not the last written row %s", cur.ID, last)
	}
	p := f.audit(t, "admin", "limit=500&cursor="+url.QueryEscape(rec.Header().Get("X-SSHTrust-Next-Cursor")))
	for _, e := range p.Events {
		id := strconv.FormatInt(e.ID, 10)
		if seen[id] {
			t.Fatalf("row %s exported twice", id)
		}
		seen[id] = true
	}
	if len(seen) != api.AuditCSVMaxRows+5 {
		t.Fatalf("covered %d rows", len(seen))
	}
}

// insertDuringExport appends a newer event when the export's first page is
// read, to check the upper bound is pinned.
type insertDuringExport struct {
	*registry.MemoryStore
	done *bool
	at   time.Time
}

func (s insertDuringExport) QueryAudit(ctx context.Context, f registry.AuditFilter) ([]*registry.AuditEvent, error) {
	if !*s.done {
		*s.done = true
		_, _ = s.MemoryStore.AppendAudit(ctx, &registry.AuditEvent{At: s.at, Source: "ca", Action: "server.create", Result: "ok", Server: "late"})
	}
	return s.MemoryStore.QueryAudit(ctx, f)
}

func TestAuditCSVPinnedUpperBound(t *testing.T) {
	f := newAccessFixture(t)
	for i := 0; i < 3; i++ {
		_, _ = f.store.AppendAudit(context.Background(), &registry.AuditEvent{At: f.now, Source: "ca", Action: "cert.deny", Result: "denied"})
	}
	done := false
	f.srv.Store = insertDuringExport{f.store, &done, f.now.Add(time.Second)}
	rec := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/audit?format=csv", "admin", nil)
	rows, _ := csv.NewReader(rec.Body).ReadAll()
	if !done || len(rows) != 4 || strings.Contains(rec.Body.String(), "late") {
		t.Fatalf("rows %v", rows)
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
	// LocalIssuer reads the real clock when it signs, while f.now was read
	// when the fixture was built. Under load the two can differ by more than
	// a second, which puts events at f.now-1min before the cert's ValidAfter.
	// Move the server clock to the issuance instant the cert records.
	f.now = issuedAt(t, sr.Certificate)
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
	goodCA := good
	goodCA.RemoteAddr, goodCA.CAFingerprint = "10.0.0.6", ssh.FingerprintSHA256(f.srv.Issuer.UserCAPublicKey())
	wrongCA := good
	wrongCA.RemoteAddr, wrongCA.CAFingerprint = "10.0.0.7", "SHA256:not-our-ca"
	early := nodeEvent(f, "login", "deploy", keyID, serial, f.now.Add(-2*time.Hour)) // before the cert was valid
	forged := nodeEvent(f, "login", "deploy", "lan@"+kID, serial, at)                // key_id mismatch
	unknown := nodeEvent(f, "login", "deploy", keyID, "12345", at)                   // no such serial
	failed := nodeEvent(f, "login_failed", "admin", "", "", at)                      // password spray
	future := nodeEvent(f, "login", "deploy", keyID, serial, f.now.Add(10*time.Minute))
	ancient := nodeEvent(f, "login", "deploy", keyID, serial, f.now.Add(-100*24*time.Hour))
	badKind := nodeEvent(f, "logout", "deploy", keyID, serial, at)
	otherServer := good
	otherServer.Server = "db1"
	// Our cert, right CA, but it does not carry sshd-1:ubuntu-dev: a
	// successful login with it is not verified; a failed one is.
	noPrincipal := goodCA
	noPrincipal.Account, noPrincipal.RemoteAddr = "ubuntu-dev", "10.0.0.8"
	noPrincipalFailed := noPrincipal
	noPrincipalFailed.Kind = "login_failed"

	code, r := post("node", good, goodCA, wrongCA, early, forged, unknown, failed, future, ancient, badKind, otherServer, noPrincipal, noPrincipalFailed)
	if code != http.StatusOK || r.Accepted != 9 || r.Dropped != 1 || len(r.Rejected) != 3 {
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
	if len(p.Events) != 9 {
		t.Fatalf("events %+v", p.Events)
	}
	var verified, unverified int
	for _, e := range p.Events {
		if e.Source != "node:sshtrust-node-dev" || e.Verified == nil {
			t.Fatalf("source/verified %+v", e)
		}
		if *e.Verified {
			verified++
			okPrincipal := e.Detail["principal_ok"] == true || e.Action == "ssh.login_failed"
			if e.Detail["key_id"] != keyID || e.UserSub != "u1" || !okPrincipal || e.User != "kien" || e.DeviceID != kID {
				t.Fatalf("verified event %+v", e)
			}
		} else {
			unverified++
			if e.UserSub != "" || e.User != "" || e.DeviceID != "" {
				t.Fatalf("unverified event names a user/device: %+v", e)
			}
		}
	}
	// Verified: goodCA (login) and noPrincipalFailed. Not: good (no CA
	// fingerprint), wrongCA, early, forged, unknown, failed, noPrincipal.
	if verified != 2 || unverified != 7 {
		t.Fatalf("verified %d unverified %d", verified, unverified)
	}
	// The user sees only verified logins with their certs.
	me := f.audit(t, "kien", "action=ssh.")
	if len(me.Events) != 2 {
		t.Fatalf("me %+v", me.Events)
	}
	for _, e := range me.Events {
		if e.Verified == nil || !*e.Verified {
			t.Fatalf("unverified event shown to user: %+v", e)
		}
	}
	// Claims stay in detail, never in the user column.
	if p := f.audit(t, "admin", "user=lan&action=ssh.login"); len(p.Events) != 0 {
		t.Fatalf("forged claim reached user column %+v", p.Events)
	}
}

// countingStore counts GetCert calls, to check dropped events cost no query.
type countingStore struct {
	*registry.MemoryStore
	getCert *int
}

func (c countingStore) GetCert(ctx context.Context, serial uint64) (*registry.IssuedCert, error) {
	*c.getCert++
	return c.MemoryStore.GetCert(ctx, serial)
}

func TestNodeEventsQuota(t *testing.T) {
	f := newAccessFixture(t)
	withLimits(f, Limits{NodeEventsPerMinute: 3, NodeEventsPerHour: 3, NodeFailedPerMinute: 2, NodeFailedPerHour: 100})
	f.createServer(t, sshd1)
	calls := 0
	f.srv.Store = countingStore{f.store, &calls}
	post := func(evs ...api.NodeEvent) api.NodeEventsResponse {
		t.Helper()
		return decode[api.NodeEventsResponse](t, f.mustDo(t, http.StatusOK, "POST", "/v1/node/events", "node", api.NodeEventsRequest{Events: evs}))
	}
	ev := func(kind string, i int) api.NodeEvent {
		e := nodeEvent(f, kind, "u"+strconv.Itoa(i), "kien@"+strings.Repeat("0", 32), "42", f.now)
		e.CAFingerprint = "SHA256:attacker-ca" // self-signed cert: costs a GetCert when not dropped
		return e
	}
	// An attacker floods failed logins: only the failed budget is used up.
	var flood []api.NodeEvent
	for i := 0; i < 10; i++ {
		flood = append(flood, ev("login_failed", i))
	}
	if r := post(flood...); r.Accepted != 2 || r.Dropped != 8 {
		t.Fatalf("failed flood %+v", r)
	}
	if calls != 2 {
		t.Fatalf("dropped events queried the DB: %d GetCert calls", calls)
	}
	// Successful logins still go through.
	if r := post(ev("login", 100), ev("login", 101)); r.Accepted != 2 || r.Dropped != 0 {
		t.Fatalf("logins after flood %+v", r)
	}
	// Duplicates are free: resending does not consume budget.
	for i := 0; i < 3; i++ {
		if r := post(ev("login", 100), ev("login", 101)); r.Duplicates != 2 {
			t.Fatalf("resend %+v", r)
		}
	}
	if r := post(ev("login", 102), ev("login", 103)); r.Accepted != 1 || r.Dropped != 1 {
		t.Fatalf("login minute budget %+v", r)
	}
	// Hour budget (3) is now exhausted too: a new minute does not help.
	f.now = f.now.Add(61 * time.Second)
	if r := post(ev("login", 104)); r.Accepted != 0 || r.Dropped != 1 {
		t.Fatalf("login hour budget %+v", r)
	}
	if r := post(ev("login_failed", 200)); r.Accepted != 1 {
		t.Fatalf("failed budget resets per minute %+v", r)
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

// grantVanishesAfterRecord simulates a grant deleted between AccessFor and
// RecordCert whose revocation ran before the cert was recorded: the second
// AccessFor (the post-record re-check) sees no grants.
type grantVanishesAfterRecord struct {
	*registry.MemoryStore
	recorded *bool
}

func (s grantVanishesAfterRecord) RecordCert(ctx context.Context, c *registry.IssuedCert) error {
	*s.recorded = true
	return s.MemoryStore.RecordCert(ctx, c)
}

func (s grantVanishesAfterRecord) AccessForRecheck(ctx context.Context, subj registry.AccessSubjects, now time.Time, lock []string) ([]registry.Access, error) {
	if !*s.recorded {
		panic("re-check before RecordCert")
	}
	if len(lock) != 1 {
		panic("re-check must lock the server of the issued principal")
	}
	return nil, nil
}

func TestSignRaceWithGrantDeletion(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	other := decode[api.SignResponse](t, f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}))
	recorded := false
	f.srv.Store = grantVanishesAfterRecord{f.store, &recorded}
	rec := f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	// Exactly the new cert is revoked (RevokeSerial), not other certs.
	got := f.revoked(t)
	if len(got) != 1 || got[0] == other.Serial {
		t.Fatalf("revoked %v (earlier cert %d)", got, other.Serial)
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
