package server

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// A device grant reaches certificates of that very device only (proven by
// the sign proof), never another device of the same owner nor another user.
func TestDeviceGrantSignOnlyThatDevice(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	kA, idA := f.enrollActive(t, "kien", registry.KeyTPM)
	kB, idB := f.enrollActive(t, "kien", registry.KeyTPM)
	_, lanID := f.enrollActive(t, "lan", registry.KeyTPM)

	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectDevice, Subject: idA, Reason: "laptop"})
	if g.SubjectType != "device" || g.Subject != idA || g.DeviceOwner != "kien" || g.DeviceName != "laptop" ||
		g.DeviceStatus != "active" || g.Principal != "sshd-1:deploy" {
		t.Fatalf("grant response: %+v", g)
	}

	rec := f.sign(t, "kien", kA, idA, []string{"sshd-1:deploy"})
	if rec.Code != http.StatusOK {
		t.Fatalf("own device: %d %s", rec.Code, rec.Body)
	}
	if r := decode[api.SignResponse](t, rec); !slices.Equal(r.Principals, []string{"sshd-1:deploy"}) {
		t.Fatalf("principals %v", r.Principals)
	}
	if rec := f.sign(t, "kien", kB, idB, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("other device of the same owner: %d %s", rec.Code, rec.Body)
	}
	// Device B without a request gets its other principals, not A's grant.
	rec = f.sign(t, "kien", kB, idB, nil)
	if r := decode[api.SignResponse](t, rec); rec.Code != http.StatusOK || slices.Contains(r.Principals, "sshd-1:deploy") {
		t.Fatalf("device B: %d %v", rec.Code, r.Principals)
	}
	// Another user presenting A's key (and a valid proof) is refused.
	if rec := f.sign(t, "lan", kA, idA, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("other user on A: %d %s", rec.Code, rec.Body)
	}

	// GET /v1/servers lists device grants only with ?device_id= of the
	// caller's own device.
	servers := func(q string) []api.MyServer {
		return decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers"+q, "kien", nil))
	}
	if got := servers(""); len(got) != 0 {
		t.Fatalf("without device: %+v", got)
	}
	got := servers("?device_id=" + idA)
	if len(got) != 1 || len(got[0].Accounts) != 1 || got[0].Accounts[0].Principal != "sshd-1:deploy" || got[0].Accounts[0].Via != "device" {
		t.Fatalf("device A: %+v", got)
	}
	if got := servers("?device_id=" + idB); len(got) != 0 {
		t.Fatalf("device B: %+v", got)
	}
	for _, q := range []string{"?device_id=" + lanID, "?device_id=0123456789abcdef0123456789abcdef", "?device_id=ABC", "?device_id="} {
		f.mustDo(t, http.StatusNotFound, "GET", "/v1/servers"+q, "kien", nil)
	}

	// Revoked device: refused although the grant still exists.
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/devices/"+idA+"/revoke", "kien", nil)
	if rec := f.sign(t, "kien", kA, idA, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("revoked device: %d %s", rec.Code, rec.Body)
	}
	if got := servers("?device_id=" + idA); len(got) != 0 {
		t.Fatalf("revoked device listed: %+v", got)
	}
}

// Pending device: the grant may be created, but nothing is issued until
// the device is approved.
func TestDeviceGrantPendingDevice(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	k, id := f.enrollActive(t, "kien", registry.KeyTPM)
	if err := f.store.SetDeviceStatus(context.Background(), id, registry.StatusPending); err != nil {
		t.Fatal(err)
	}
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectDevice, Subject: id})
	if g.DeviceStatus != "pending" {
		t.Fatalf("%+v", g)
	}
	if rec := f.sign(t, "kien", k, id, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("pending device: %d %s", rec.Code, rec.Body)
	}
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+id+"/approve", "admin", nil)
	if rec := f.sign(t, "kien", k, id, []string{"sshd-1:deploy"}); rec.Code != http.StatusOK {
		t.Fatalf("approved device: %d %s", rec.Code, rec.Body)
	}
}

// Deleting a device grant revokes live certs of that device carrying the
// principal, not those of the owner's other devices; audit names the
// device and its owner.
func TestDeleteDeviceGrantRevokesOnlyThatDevice(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	kA, idA := f.enrollActive(t, "kien", registry.KeyTPM)
	kB, idB := f.enrollActive(t, "kien", registry.KeyTPM)
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectDevice, Subject: idA})
	// Device B (and A) also get the principal through the group.
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectGroup, Subject: "dev-team"})
	sA := decode[api.SignResponse](t, f.sign(t, "kien", kA, idA, []string{"sshd-1:deploy"})).Serial
	sB := decode[api.SignResponse](t, f.sign(t, "kien", kB, idB, []string{"sshd-1:deploy"})).Serial
	if sA == 0 || sB == 0 {
		t.Fatal("sign failed")
	}
	res := decode[api.RevocationResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+g.ID, "admin", nil))
	if res.RevokedCerts != 1 || !slices.Equal(f.revoked(t), []uint64{sA}) {
		t.Fatalf("revoked %d %v (A=%d B=%d)", res.RevokedCerts, f.revoked(t), sA, sB)
	}
	for _, action := range []string{api.ActionGrantCreate, api.ActionGrantDelete} {
		evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{action}, Limit: 10})
		var ev *registry.AuditEvent
		for _, e := range evs {
			if e.TargetID == g.ID {
				ev = e
			}
		}
		if ev == nil || ev.DeviceID != idA || ev.User != "kien" || ev.UserSub != "u1" ||
			ev.Detail["subject_type"] != registry.SubjectDevice || ev.Detail["subject"] != idA || ev.Detail["owner_username"] != "kien" {
			t.Fatalf("%s audit: %+v", action, ev)
		}
	}
}

func TestCreateDeviceGrantValidation(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	_, id := f.enrollActive(t, "kien", registry.KeyTPM)
	_, revoked := f.enrollActive(t, "lan", registry.KeyTPM)
	if err := f.store.SetDeviceStatus(context.Background(), revoked, registry.StatusRevoked); err != nil {
		t.Fatal(err)
	}
	req := func(subject string) api.GrantRequest {
		return api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectDevice, Subject: subject}
	}
	for _, bad := range []string{"kien", "ABCDEF0123456789ABCDEF0123456789", id + "0", ""} {
		f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin", req(bad))
	}
	e := decode[api.ErrorResponse](t, f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin", req("0123456789abcdef0123456789abcdef")))
	if e.Code != api.ErrCodeDeviceNotFound {
		t.Fatalf("unknown device: %+v", e)
	}
	e = decode[api.ErrorResponse](t, f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/grants", "admin", req(revoked)))
	if e.Code != api.ErrCodeDeviceRevoked {
		t.Fatalf("revoked device: %+v", e)
	}
	// Dangerous operation like every grant: stale login refused before any write.
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = f.now.Add(-time.Hour).Unix()
	e = decode[api.ErrorResponse](t, f.mustDo(t, http.StatusUnauthorized, "POST", "/v1/admin/grants", "admin", req(id)))
	if e.Code != api.ErrCodeReauthRequired {
		t.Fatalf("stale login: %+v", e)
	}
	if gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{}); len(gs) != 0 {
		t.Fatalf("grants created: %+v", gs)
	}
	f.relogin("admin")
	f.createGrant(t, req(id))
	if e := decode[api.ErrorResponse](t, f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/grants", "admin", req(id))); e.Code != api.ErrCodeGrantExists {
		t.Fatalf("duplicate: %+v", e)
	}

	// The per-user view lists the device grant under its owner.
	ua := decode[api.UserAccessResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/users/kien/access", "admin", nil))
	if len(ua.Grants) != 1 || ua.Grants[0].Via != "device" || ua.Grants[0].DeviceID != id || ua.Grants[0].Principal != "sshd-1:deploy" {
		t.Fatalf("user access: %+v", ua.Grants)
	}
	if ua := decode[api.UserAccessResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/users/lan/access", "admin", nil)); len(ua.Grants) != 0 {
		t.Fatalf("lan: %+v", ua.Grants)
	}
}

func TestSeedRefusesDeviceGrant(t *testing.T) {
	f := newAccessFixture(t)
	f.createServer(t, sshd1)
	_, id := f.enrollActive(t, "kien", registry.KeyTPM)
	seed := config.Seed{Enabled: true, Grants: []config.SeedGrant{{Server: "sshd-1", Account: "deploy", SubjectType: "device", Subject: id}}}
	if err := f.srv.ApplySeed(context.Background(), seed); err == nil {
		t.Fatal("seed device grant accepted")
	}
}

func TestAdminListGrantsPaged(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, api.ServerRequest{Name: "web", Hostname: "web.example", Env: "dev", Accounts: []string{"a", "b", "c", "d", "e"}})
	_, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	for i, acc := range []string{"a", "b", "c", "d", "e"} {
		req := api.GrantRequest{ServerID: sv.ID, Account: acc, SubjectType: api.SubjectUser, Subject: "kien"}
		if i%2 == 1 {
			req.SubjectType, req.Subject = api.SubjectDevice, devID
		}
		f.createGrant(t, req)
		if i != 2 { // two grants share a created_at: order falls back to id
			f.now = f.now.Add(time.Second)
			f.relogin("admin")
		}
	}
	list := func(q url.Values, want int) ([]api.GrantResponse, http.Header) {
		t.Helper()
		rec := f.mustDo(t, want, "GET", "/v1/admin/grants?"+q.Encode(), "admin", nil)
		if want != http.StatusOK {
			return nil, rec.Header()
		}
		return decode[[]api.GrantResponse](t, rec), rec.Header()
	}
	all, h := list(url.Values{}, http.StatusOK)
	if len(all) != 5 || h.Get(api.HeaderTotalCount) != "5" || h.Get(api.HeaderNextCursor) != "" {
		t.Fatalf("no limit: %d %v", len(all), h)
	}
	for i := 1; i < len(all); i++ {
		a, b := all[i-1], all[i]
		if a.CreatedAt.After(b.CreatedAt) || (a.CreatedAt.Equal(b.CreatedAt) && a.ID > b.ID) {
			t.Fatalf("order at %d: %+v %+v", i, a, b)
		}
	}
	var ids []string
	for _, g := range all {
		ids = append(ids, g.ID)
		if g.SubjectType == "device" && g.DeviceOwner != "kien" {
			t.Fatalf("device grant without owner: %+v", g)
		}
		if g.SubjectType == "user" && (g.DeviceOwner != "" || g.DeviceName != "" || g.DeviceStatus != "") {
			t.Fatalf("user grant with device fields: %+v", g)
		}
	}
	pageAll := func(q url.Values, limit int) (got []string, pages int) {
		t.Helper()
		q.Set("limit", strconv.Itoa(limit))
		for pages = 1; pages < 20; pages++ {
			gs, h := list(q, http.StatusOK)
			if h.Get(api.HeaderTotalCount) == "" {
				t.Fatal("missing total")
			}
			for _, g := range gs {
				got = append(got, g.ID)
			}
			next := h.Get(api.HeaderNextCursor)
			if next == "" {
				return got, pages
			}
			if len(gs) != limit {
				t.Fatalf("short page %d with a next cursor", len(gs))
			}
			q.Set("cursor", next)
		}
		t.Fatal("pagination does not terminate")
		return nil, 0
	}
	if got, pages := pageAll(url.Values{}, 2); !slices.Equal(got, ids) || pages != 3 {
		t.Fatalf("limit 2: %d pages %v want %v", pages, got, ids)
	}
	if got, pages := pageAll(url.Values{}, 5); !slices.Equal(got, ids) || pages != 1 {
		t.Fatalf("limit 5: %d pages", pages)
	}
	if got, _ := pageAll(url.Values{}, 500); !slices.Equal(got, ids) {
		t.Fatalf("limit 500: %v", got)
	}
	// Filter + pagination: total is per filter.
	q := url.Values{"subject_type": {"device"}, "limit": {"1"}}
	gs, h := list(q, http.StatusOK)
	if len(gs) != 1 || h.Get(api.HeaderTotalCount) != "2" || h.Get(api.HeaderNextCursor) == "" || gs[0].Subject != devID {
		t.Fatalf("filtered page 1: %+v %v", gs, h)
	}
	q.Set("cursor", h.Get(api.HeaderNextCursor))
	gs2, h := list(q, http.StatusOK)
	if len(gs2) != 1 || gs2[0].ID == gs[0].ID || h.Get(api.HeaderNextCursor) != "" {
		t.Fatalf("filtered page 2: %+v %v", gs2, h)
	}
	if gs, h := list(url.Values{"subject_type": {"device"}, "subject": {devID}}, http.StatusOK); len(gs) != 2 || h.Get(api.HeaderTotalCount) != "2" {
		t.Fatalf("by device: %+v", gs)
	}

	for _, bad := range []url.Values{
		{"limit": {"0"}}, {"limit": {"501"}}, {"limit": {"-1"}}, {"limit": {"abc"}}, {"limit": {""}}, {"limit": {"1.5"}},
		{"limit": {"2"}, "cursor": {"xyz"}}, {"limit": {"2"}, "cursor": {""}},
		{"limit": {"2"}, "cursor": {registry.GrantCursor{CreatedAt: f.now, ID: "nothex"}.Encode()}},
		{"cursor": {registry.GrantCursor{CreatedAt: f.now, ID: all[0].ID}.Encode()}}, // cursor without limit
		{"subject_type": {"robot"}},
	} {
		list(bad, http.StatusBadRequest)
	}
}

// The device-grant and grant-pagination contract the admin portal relies on
// is documented in api/openapi.yaml.
func TestOpenAPIDocumentsDeviceGrantsContract(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type prop struct {
		Enum []string `yaml:"enum"`
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]prop `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Parameters []struct {
			Name   string `yaml:"name"`
			Schema prop   `yaml:"schema"`
		} `yaml:"parameters"`
		Responses map[string]struct {
			Headers map[string]any `yaml:"headers"`
		} `yaml:"responses"`
	}
	n := doc.Paths["/v1/admin/grants"]["get"]
	if err := n.Decode(&list); err != nil {
		t.Fatal(err)
	}
	sc := doc.Components.Schemas
	for _, c := range []string{api.ErrCodeDeviceNotFound, api.ErrCodeDeviceRevoked} {
		if !slices.Contains(sc["Error"].Properties["code"].Enum, c) {
			t.Errorf("Error.code lacks %s", c)
		}
	}
	for _, s := range []string{"Grant", "GrantRequest"} {
		if !slices.Contains(sc[s].Properties["subject_type"].Enum, api.SubjectDevice) {
			t.Errorf("%s.subject_type lacks device", s)
		}
	}
	for _, f := range []string{"device_owner", "device_name", "device_status"} {
		if _, ok := sc["Grant"].Properties[f]; !ok {
			t.Errorf("Grant.%s missing", f)
		}
	}
	var params []string
	for _, p := range list.Parameters {
		params = append(params, p.Name)
		if p.Name == "subject_type" && !slices.Contains(p.Schema.Enum, api.SubjectDevice) {
			t.Error("subject_type filter lacks device")
		}
	}
	for _, p := range []string{"limit", "cursor", "subject_type"} {
		if !slices.Contains(params, p) {
			t.Errorf("GET /v1/admin/grants lacks ?%s", p)
		}
	}
	for _, h := range []string{api.HeaderNextCursor, api.HeaderTotalCount} {
		if _, ok := list.Responses["200"].Headers[h]; !ok {
			t.Errorf("GET /v1/admin/grants 200 lacks header %s", h)
		}
	}
}

// L1 of the security review: approving a device records in the audit which
// device grants become effective (count + sorted principals), also when zero;
// grants that expired before the approval do not count.
func TestApproveDeviceAuditsDeviceGrants(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	pending := func(user string) string {
		_, id := f.enrollActive(t, user, registry.KeyTPM)
		if err := f.store.SetDeviceStatus(context.Background(), id, registry.StatusPending); err != nil {
			t.Fatal(err)
		}
		return id
	}
	approveDetail := func(id string) map[string]any {
		t.Helper()
		f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+id+"/approve", "admin", nil)
		evs, err := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionDeviceApprove}, DeviceID: id, Limit: 10})
		if err != nil || len(evs) != 1 {
			t.Fatalf("audit events %d err %v", len(evs), err)
		}
		return evs[0].Detail
	}

	// No device grant: still recorded, so the audit shows the check happened.
	d0 := approveDetail(pending("kien"))
	if n, ok := d0["device_grants"].(int); !ok || n != 0 {
		t.Fatalf("zero grants: %+v", d0)
	}
	if ps, ok := d0["device_grant_principals"].([]string); !ok || len(ps) != 0 || d0["device_grant_principals_truncated"] != false {
		t.Fatalf("zero grants principals: %+v", d0)
	}
	if _, bad := d0["device_grants_error"]; bad {
		t.Fatalf("unexpected lookup error: %+v", d0)
	}

	// Two live grants and one that expires before the approval.
	id := pending("lan")
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: api.SubjectDevice, Subject: id})
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectDevice, Subject: id})
	// A user grant of the same owner must not be counted.
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectUser, Subject: "lan"})
	d2 := approveDetail(id)
	if n, _ := d2["device_grants"].(int); n != 2 {
		t.Fatalf("two grants: %+v", d2)
	}
	if ps, _ := d2["device_grant_principals"].([]string); !slices.Equal(ps, []string{"sshd-1:deploy", "sshd-1:ubuntu-dev"}) {
		t.Fatalf("principals: %+v", d2)
	}
	for _, leak := range []string{"reason", "created_by", "grant_ids"} {
		if _, ok := d2[leak]; ok {
			t.Fatalf("audit leaks %q: %+v", leak, d2)
		}
	}

	// Expired before the approval: not counted (written straight to the store,
	// the API refuses a past expiry).
	id3 := pending("kien")
	past := f.now.Add(-time.Hour)
	if err := f.store.CreateGrant(context.Background(), &registry.Grant{
		ID: "0123456789abcdef0123456789abcdef", ServerID: sv.ID, Account: "deploy", SubjectType: registry.SubjectDevice,
		Subject: id3, ExpiresAt: &past, CreatedBy: "admin", CreatedAt: f.now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if d3 := approveDetail(id3); d3["device_grants"] != 0 {
		t.Fatalf("expired grant counted: %+v", d3)
	}
}
