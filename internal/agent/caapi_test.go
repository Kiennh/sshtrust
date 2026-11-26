package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

// fakeCA records the last request and answers with a canned status/body.
type fakeCA struct {
	*httptest.Server
	method, path string
	query        url.Values
	auth, body   string
	status       int
	reply        string
	header       http.Header
}

func newFakeCA(t *testing.T) *fakeCA {
	f := &fakeCA{status: 200, reply: "null"}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.method, f.path, f.query, f.auth = r.Method, r.URL.EscapedPath(), r.URL.Query(), r.Header.Get("Authorization")
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		f.body = b.String()
		for k, v := range f.header {
			w.Header()[k] = v
		}
		w.WriteHeader(f.status)
		w.Write([]byte(f.reply))
	}))
	t.Cleanup(f.Close)
	return f
}

func TestServersEndpoint(t *testing.T) {
	f := newFakeCA(t)
	f.reply = `[{"id":"a","name":"sshd-1","hostname":"h","port":22,"env":"dev","description":"d","accounts":[{"account":"ubuntu","principal":"sshd-1:ubuntu","via":"user","sensitive":true,"hardware_key_required":false,"expires_at":"2026-05-01T12:00:00Z"}]}]`
	c := &CAClient{BaseURL: f.URL}
	got, err := c.Servers(context.Background(), "tok", "")
	if err != nil || len(got) != 1 || !got[0].Accounts[0].Sensitive || got[0].Accounts[0].ExpiresAt == nil {
		t.Fatalf("%+v %v", got, err)
	}
	if f.method != "GET" || f.path != "/v1/servers" || f.auth != "Bearer tok" || len(f.query) != 0 {
		t.Fatalf("request: %s %s %q %v", f.method, f.path, f.auth, f.query)
	}
	if _, err := c.Servers(context.Background(), "tok", "a b&c=d"); err != nil || f.query.Get("q") != "a b&c=d" {
		t.Fatalf("q must be URL-encoded: %v %v", f.query, err)
	}
}

func TestAuditQueryValues(t *testing.T) {
	q := AuditQuery{User: "u", Actor: "a", Source: "ca", Actions: []string{"cert.issue", "grant."}, Server: "s", Account: "acc",
		DeviceID: "d", Serial: "7", Result: "ok", From: time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 7*3600)), Limit: 10, Cursor: "c"}
	me := q.Values(false)
	for _, k := range []string{"user", "actor", "source"} {
		if me.Has(k) {
			t.Errorf("/audit/me answers 400 to %q", k)
		}
	}
	if got := me["action"]; len(got) != 2 || me.Get("from") != "2026-01-01T20:04:05Z" || me.Get("limit") != "10" || me.Get("server") != "s" {
		t.Fatalf("me: %v", me)
	}
	if adm := q.Values(true); adm.Get("user") != "u" || adm.Get("actor") != "a" || adm.Get("source") != "ca" {
		t.Fatalf("admin: %v", adm)
	}
	if v := (AuditQuery{}).Values(true); len(v) != 0 {
		t.Fatalf("empty query sends nothing: %v", v)
	}
}

func TestAuditMeAndAdminAudit(t *testing.T) {
	f := newFakeCA(t)
	f.reply = `{"events":[{"id":1,"at":"2026-05-01T12:00:00Z","action":"cert.issue","result":"ok","server":"s","account":"a","detail":{"principals":["s:a"]}}],"next_cursor":"n"}`
	c := &CAClient{BaseURL: f.URL}
	p, err := c.AuditMe(context.Background(), "t", AuditQuery{Limit: 5, User: "ignored"})
	if err != nil || len(p.Events) != 1 || p.NextCursor != "n" || f.path != "/v1/audit/me" || f.query.Has("user") || f.query.Get("limit") != "5" {
		t.Fatalf("%+v %v %s %v", p, err, f.path, f.query)
	}
	if _, err := c.AdminAudit(context.Background(), "t", AuditQuery{User: "kien"}); err != nil || f.path != "/v1/admin/audit" || f.query.Get("user") != "kien" {
		t.Fatalf("%s %v %v", f.path, f.query, err)
	}
}

func TestAdminAuditCSV(t *testing.T) {
	f := newFakeCA(t)
	f.reply = "id,at\n1,x\n"
	f.header = http.Header{"X-Sshtrust-Truncated": {"true"}}
	c := &CAClient{BaseURL: f.URL}
	var buf bytes.Buffer
	trunc, err := c.AdminAuditCSV(context.Background(), "t", AuditQuery{Limit: 50, Server: "s"}, &buf)
	if err != nil || !trunc || buf.String() != f.reply {
		t.Fatalf("%v %v %q", trunc, err, buf.String())
	}
	if f.query.Get("format") != "csv" || f.query.Has("limit") || f.query.Get("server") != "s" {
		t.Fatalf("csv query: %v", f.query)
	}
	f.header = nil
	if trunc, _ := c.AdminAuditCSV(context.Background(), "t", AuditQuery{}, &buf); trunc {
		t.Fatal("not truncated")
	}
}

func TestAdminEndpointsPathsAndBodies(t *testing.T) {
	f := newFakeCA(t)
	c := &CAClient{BaseURL: f.URL}
	ctx := context.Background()
	check := func(what, method, path string) {
		t.Helper()
		if f.method != method || f.path != path {
			t.Errorf("%s: %s %s, want %s %s", what, f.method, f.path, method, path)
		}
	}
	f.status, f.reply = 204, ""
	if err := c.ApproveDevice(ctx, "t", "abc"); err != nil {
		t.Fatal(err)
	}
	check("approve", "POST", "/v1/admin/devices/abc/approve")
	if err := c.RevokeDevice(ctx, "t", "abc"); err != nil {
		t.Fatal(err)
	}
	check("revoke", "POST", "/v1/devices/abc/revoke")

	f.status, f.reply = 200, `[]`
	_, _ = c.AdminDevices(ctx, "t", "pending", "kien")
	check("devices", "GET", "/v1/admin/devices")
	if f.query.Get("status") != "pending" || f.query.Get("owner") != "kien" {
		t.Errorf("devices filters: %v", f.query)
	}
	_, _ = c.AdminGrants(ctx, "t", "sid", "user", "kien")
	if f.query.Get("server_id") != "sid" || f.query.Get("subject_type") != "user" || f.query.Get("subject") != "kien" {
		t.Errorf("grants filters: %v", f.query)
	}
	_, _ = c.AdminServers(ctx, "t")
	check("servers", "GET", "/v1/admin/servers")
	_, _ = c.AdminUsers(ctx, "t")
	check("users", "GET", "/v1/admin/users")

	f.reply = `{"revoked_certs":3}`
	r, err := c.DeleteServer(ctx, "t", "sid")
	if err != nil || r.RevokedCerts != 3 {
		t.Fatal(err)
	}
	check("delete server", "DELETE", "/v1/admin/servers/sid")
	if _, err := c.DeleteGrant(ctx, "t", "gid"); err != nil {
		t.Fatal(err)
	}
	check("delete grant", "DELETE", "/v1/admin/grants/gid")

	f.reply = `{"server":{"name":"x"},"removed_accounts":["a"],"revoked_certs":1}`
	u, err := c.UpdateServer(ctx, "t", "sid", api.ServerRequest{Name: "x", Accounts: []string{"b"}})
	if err != nil || u.RemovedAccounts[0] != "a" {
		t.Fatal(err)
	}
	check("update server", "PUT", "/v1/admin/servers/sid")
	var sent api.ServerRequest
	if err := json.Unmarshal([]byte(f.body), &sent); err != nil || sent.Name != "x" || sent.Accounts[0] != "b" {
		t.Errorf("PUT body: %s", f.body)
	}

	f.reply = `{"username":"a/b","grants":[],"live_certs":[]}`
	if _, err := c.UserAccess(ctx, "t", "a/b"); err != nil {
		t.Fatal(err)
	}
	if f.path != "/v1/admin/users/a%2Fb/access" {
		t.Errorf("username must be path-escaped: %s", f.path)
	}
}

func TestHTTPErrorMappingAndExplain(t *testing.T) {
	f := newFakeCA(t)
	c := &CAClient{BaseURL: f.URL}
	call := func(path string) error {
		return c.do(context.Background(), "POST", path, "t", nil, nil)
	}
	cases := []struct {
		status  int
		path    string
		msg     string
		want    []string
		isLogin bool
	}{
		{401, "/v1/servers", "bad token", []string{"sshtrust login", "bad token"}, true},
		{403, "/v1/admin/servers", "forbidden", []string{"cần quyền quản trị"}, false},
		{403, "/v1/ssh/sign", "policy: device is not active", []string{"chưa được duyệt", "sshtrust status"}, false},
		{403, "/v1/ssh/sign", "policy: step-up MFA required for requested principals", []string{"MFA", "sshtrust login"}, false},
		{403, "/v1/ssh/sign", "unknown device", []string{"sshtrust enroll"}, false},
		{403, "/v1/ssh/sign", "policy: user has no SSH principals", []string{"sshtrust servers", "prod"}, false},
		{403, "/v1/ssh/sign", "weird", []string{"CA từ chối", "weird"}, false},
		{409, "/v1/ssh/sign", "quyền truy cập vừa thay đổi", []string{"thử lại"}, false},
		{409, "/v1/admin/grants", "grant này đã tồn tại", []string{"xung đột", "đã tồn tại"}, false},
		{404, "/v1/admin/servers/x", "không tìm thấy", []string{"không tìm thấy"}, false},
		{500, "/v1/ssh/sign", "boom", []string{"CA đang gặp lỗi"}, false},
	}
	for _, tc := range cases {
		f.status, f.reply = tc.status, `{"error":"`+tc.msg+`"}`
		err := call(tc.path)
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != tc.status || he.Message != tc.msg {
			t.Fatalf("%d %s: %v", tc.status, tc.path, err)
		}
		// The raw error keeps the status code text (callers and tests match on it).
		if !strings.Contains(err.Error(), http.StatusText(tc.status)) {
			t.Errorf("Error() = %q", err)
		}
		got := Explain(err)
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%d %s %q: Explain = %q, missing %q", tc.status, tc.path, tc.msg, got, w)
			}
		}
		if errors.Is(err, ErrLoginRequired) != tc.isLogin {
			t.Errorf("%d: errors.Is(ErrLoginRequired) = %v", tc.status, !tc.isLogin)
		}
	}
	// Non-JSON error bodies do not break parsing.
	f.status, f.reply = 502, "<html>bad gateway</html>"
	if err := call("/v1/servers"); err == nil || !strings.Contains(Explain(err), "CA đang gặp lỗi") {
		t.Fatalf("%v", err)
	}
}

func TestNetworkErrorExplain(t *testing.T) {
	c := &CAClient{BaseURL: "http://127.0.0.1:1", HTTP: &http.Client{Timeout: 500 * time.Millisecond}}
	err := c.do(context.Background(), "GET", "/v1/servers", "t", nil, nil)
	var ne *NetworkError
	if !errors.As(err, &ne) {
		t.Fatalf("%T %v", err, err)
	}
	if msg := Explain(err); !strings.Contains(msg, "không kết nối được CA") || !strings.Contains(msg, "ca_url") {
		t.Fatal(msg)
	}
	if Explain(errors.New("plain")) != "plain" || Explain(nil) != "" {
		t.Fatal("unknown errors pass through")
	}
}

func TestLoginErrorsMatchErrLoginRequired(t *testing.T) {
	l := &Login{Store: &memStore{}}
	if _, err := l.Token(context.Background()); !errors.Is(err, ErrLoginRequired) || !strings.Contains(err.Error(), "sshtrust login") {
		t.Fatalf("no token: %v", err)
	}
	if _, err := l.CachedToken(); err == nil {
		t.Fatal("CachedToken without a token")
	}
}
