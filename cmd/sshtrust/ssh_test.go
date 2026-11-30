package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func (e *testEnv) readServerCert(server, account string) *ssh.Certificate {
	e.t.Helper()
	c, err := agent.ReadCert(agent.ServerCertPath(e.a.dir, server, account))
	if err != nil {
		e.t.Fatalf("cert for %s:%s: %v", server, account, err)
	}
	return c
}

func TestSSHPrintIssuesCertForExactPrincipal(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()

	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	// The certificate carries ONLY the requested principal, not deploy/other servers.
	c := e.readServerCert("sshd-1", "ubuntu")
	if !reflect.DeepEqual(c.ValidPrincipals, []string{"sshd-1:ubuntu"}) {
		t.Fatalf("principals = %v", c.ValidPrincipals)
	}
	if c.KeyId[:5] != "kien@" {
		t.Fatalf("KeyId = %q", c.KeyId)
	}
	if e.execed {
		t.Fatal("--print must not run ssh")
	}
	line := strings.TrimSpace(e.out.String())
	for _, want := range []string{"ssh -p 2222 -l ubuntu", "IdentitiesOnly=yes", "IdentityFile=", "CertificateFile=", "sshd-1__ubuntu-cert.pub", "-- 10.0.0.5"} {
		if !strings.Contains(line, want) {
			t.Errorf("--print output lacks %q: %s", want, line)
		}
	}
	// The server list was fetched once and cached 0600.
	if st, err := os.Stat(filepath.Join(e.a.dir, "servers.json")); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode %v", st.Mode().Perm())
	}
	// known_hosts (host CA) is stored so ssh verifies the server by its host certificate.
	if _, err := os.Stat(filepath.Join(e.a.dir, "known_hosts")); err != nil {
		t.Fatalf("known_hosts: %v", err)
	}
	// sshd-1 (10.0.0.5) is certified: only sshtrust's known_hosts, no system file.
	if !strings.Contains(line, "GlobalKnownHostsFile=none") || strings.Contains(line, "~/.ssh/known_hosts") {
		t.Errorf("certified host must read sshtrust's known_hosts alone: %s", line)
	}
}

func TestSSHExecArgvHasNoShell(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("ssh", "deploy@web.eu", "--", "-L", "8080:localhost:80", "ls", "-la; rm -rf ~"); code != 0 {
		t.Fatalf("exit %d: %s", code, e.errw)
	}
	if !e.execed || e.execPath != "/usr/bin/ssh" {
		t.Fatalf("ssh not executed: %v %q", e.execed, e.execPath)
	}
	args := e.execArgs
	i := indexOf(args, "--")
	if i < 0 || args[i+1] != "web-eu.example.com" {
		t.Fatalf("destination: %q", args)
	}
	// Options before the destination, the user's remote command verbatim after it:
	// the `;` stays one argument, never interpreted by anything.
	if !reflect.DeepEqual(args[i+2:], []string{"ls", "-la; rm -rf ~"}) {
		t.Fatalf("remote command: %q", args[i+2:])
	}
	if !contains(args[:i], "-L") || !contains(args[:i], "8080:localhost:80") {
		t.Fatalf("ssh options: %q", args)
	}
	if args[0] != "-p" || args[1] != "22" || args[2] != "-l" || args[3] != "deploy" {
		t.Fatalf("leading options: %q", args[:4])
	}
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
func contains(s []string, v string) bool { return indexOf(s, v) >= 0 }

func TestSSHReusesValidCertAndRenewsNearExpiry(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.exec("ssh", "ubuntu@sshd-2", "--print")
	if e.signs != 1 {
		t.Fatalf("first call signs once, got %d", e.signs)
	}
	e.reset()
	if code := e.exec("ssh", "sshd-2", "--print"); code != 0 { // single account: chosen automatically
		t.Fatalf("exit %d: %s", code, e.errw)
	}
	if e.signs != 1 {
		t.Fatalf("a valid certificate must be reused (signs=%d)", e.signs)
	}
	// Pretend the certificate is about to expire: a new one is requested.
	e.a.now = func() time.Time { return time.Now().Add(58 * time.Minute) }
	e.reset()
	if code := e.exec("ssh", "sshd-2", "--print"); code != 0 {
		t.Fatalf("exit %d: %s", code, e.errw)
	}
	if e.signs != 2 {
		t.Fatalf("near-expiry certificate must be renewed (signs=%d)", e.signs)
	}
	// A cert for another principal (same key) is not reused.
	e.reset()
	e.exec("ssh", "ubuntu@sshd-1", "--print")
	if e.signs != 3 {
		t.Fatalf("different principal needs its own cert (signs=%d)", e.signs)
	}
}

func TestSSHMatchingAndAmbiguity(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()

	// Prefix match: "web" -> web.eu.
	if code := e.exec("ssh", "web", "--print"); code != 0 || !strings.Contains(e.out.String(), "web-eu.example.com") {
		t.Fatalf("prefix: %d %s %s", code, e.out, e.errw)
	}
	// Ambiguous, no terminal: list the candidates and fail (never hang).
	e.reset()
	code := e.exec("ssh", "sshd", "--print")
	if code != 1 || !strings.Contains(e.errw.String(), "sshd-1") || !strings.Contains(e.errw.String(), "sshd-2") || len(e.picks) != 0 {
		t.Fatalf("ambiguous non-tty: %d %q picks=%d", code, e.errw, len(e.picks))
	}
	// Ambiguous on a terminal: ask, and use the answer.
	e.reset()
	e.a.interactive = func() bool { return true }
	e.pickAns = []int{1}
	if code := e.exec("ssh", "ubuntu@sshd", "--print"); code != 0 {
		t.Fatalf("ambiguous tty: %d %s", code, e.errw)
	}
	if len(e.picks) != 1 || len(e.picks[0].items) != 2 || !strings.Contains(e.out.String(), "10.0.0.6") {
		t.Fatalf("picker over the 2 candidates, then sshd-2: %+v / %s", e.picks, e.out)
	}
	// Unknown server.
	e.reset()
	if code := e.exec("ssh", "nope", "--print"); code != 1 || !strings.Contains(e.errw.String(), "không tìm thấy") {
		t.Fatalf("unknown: %d %s", code, e.errw)
	}
	// Account without a grant.
	e.reset()
	if code := e.exec("ssh", "root@sshd-1", "--print"); code != 1 || !strings.Contains(e.errw.String(), "ubuntu") {
		t.Fatalf("no such account lists the usable ones: %d %s", code, e.errw)
	}
	// Bad syntax is a usage error.
	e.reset()
	if code := e.exec("ssh", "a@b@c", "--print"); code != 2 {
		t.Fatalf("usage error exit code: %d", code)
	}
}

func TestSSHMultipleAccounts(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	// No terminal: explain how to choose.
	if code := e.exec("ssh", "sshd-1", "--print"); code != 1 || !strings.Contains(e.errw.String(), "<account>@sshd-1") || !strings.Contains(e.errw.String(), "deploy, ubuntu") {
		t.Fatalf("%d %s", code, e.errw)
	}
	// Terminal: ask for the account (sorted: deploy, ubuntu).
	e.reset()
	e.a.interactive = func() bool { return true }
	e.pickAns = []int{1}
	if code := e.exec("ssh", "sshd-1", "--print"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if len(e.picks) != 1 || e.picks[0].items[0].Label != "deploy" || !strings.Contains(e.out.String(), "-l ubuntu") {
		t.Fatalf("%+v %s", e.picks, e.out)
	}
}

func TestSSHWithoutArgsNeedsTerminal(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	for _, cmd := range []string{"ssh", "connect"} {
		e.reset()
		code := e.exec(cmd)
		if code != 2 || !strings.Contains(e.errw.String(), "terminal") || !strings.Contains(e.errw.String(), "sshtrust ssh [account@]server") {
			t.Fatalf("%s: %d %q", cmd, code, e.errw)
		}
		if len(e.picks) != 0 || e.execed {
			t.Fatal("no picker or ssh without a terminal")
		}
	}
}

func TestConnectPicksServerThenAccount(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.a.interactive = func() bool { return true }
	// Probe the list first, then pick sshd-1 by label rather than by position.
	e.pickAns = nil
	e.exec("connect")
	if len(e.picks) == 0 {
		t.Fatal("picker not shown")
	}
	idx := -1
	for i, it := range e.picks[0].items {
		if it.Label == "sshd-1" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatalf("sshd-1 missing: %+v", e.picks[0].items)
	}
	e.reset()
	e.pickAns = []int{idx, 0} // sshd-1 -> first account
	if code := e.exec("connect", "--print"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if len(e.picks) != 2 {
		t.Fatalf("two steps expected, got %d", len(e.picks))
	}
	items := e.picks[0].items
	if len(items) != 4 {
		t.Fatalf("server items: %d", len(items))
	}
	byLabel := map[string]agent.PickItem{}
	for _, it := range items {
		byLabel[it.Label] = it
	}
	// Prod stays listed (tagged, MFA warning) but TestSSHProdDeniedForSoftwareKey
	// shows the CA refuses to issue it to a software-key device.
	if byLabel["db-prod"].Env != "prod" || byLabel["sshd-1"].Env != "dev" {
		t.Fatalf("env tags: %+v", byLabel)
	}
	if !strings.Contains(byLabel["sshd-1"].Detail, "10.0.0.5:2222") || !strings.Contains(byLabel["sshd-1"].Detail, "mô tả sshd-1") {
		t.Fatalf("detail: %q", byLabel["sshd-1"].Detail)
	}
	if !strings.Contains(byLabel["sshd-1"].Search, "deploy") {
		t.Fatalf("accounts must be searchable: %q", byLabel["sshd-1"].Search)
	}
	if !strings.Contains(e.out.String(), "-l deploy") || !strings.Contains(e.out.String(), "10.0.0.5") {
		t.Fatalf("%s", e.out)
	}
	// Esc in the picker: clean cancel, exit 130, nothing run.
	e.reset()
	e.pickAns = nil
	if code := e.exec("connect"); code != 130 || !strings.Contains(e.errw.String(), "Đã hủy") || e.execed {
		t.Fatalf("cancel: %d %q execed=%v", code, e.errw, e.execed)
	}
}

func TestSSHRefusesHostileServerData(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	hostile := []api.MyServer{
		{ID: "1", Name: "evil", Hostname: "-oProxyCommand=touch${IFS}/tmp/pwned", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "u", Principal: "evil:u"}}},
		{ID: "2", Name: "evil2", Hostname: "h", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "u;id", Principal: "evil2:u;id"}}},
	}
	if err := agent.SaveServerCache(e.a.dir, &agent.ServerCache{CAURL: e.a.cfg.CAURL, FetchedAt: time.Now(), Servers: hostile}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"evil", "evil2"} {
		e.reset()
		if code := e.exec("ssh", target); code == 0 || e.execed {
			t.Fatalf("%s: hostile server data must be refused (code %d, execed %v)", target, code, e.execed)
		}
	}
	if e.signs != 0 {
		t.Fatal("no certificate may be requested for a server we refuse to connect to")
	}
}

func TestSSHSignRetriesConflictOnce(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	real := e.a.sign
	calls := 0
	e.a.sign = func(ctx context.Context, tok string, p []string) (*api.SignResponse, *ssh.Certificate, error) {
		calls++
		if calls == 1 {
			return nil, nil, &agent.HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: 409, StatusText: "409 Conflict", Message: "quyền truy cập vừa thay đổi"}
		}
		return real(ctx, tok, p)
	}
	if code := e.exec("ssh", "sshd-2", "--print"); code != 0 || calls != 2 {
		t.Fatalf("409 is retried once: code %d calls %d: %s", code, calls, e.errw)
	}
	// Two conflicts in a row: give up with an explanation.
	e.reset()
	calls = 0
	e.a.sign = func(context.Context, string, []string) (*api.SignResponse, *ssh.Certificate, error) {
		calls++
		return nil, nil, &agent.HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: 409, StatusText: "409 Conflict", Message: "quyền truy cập vừa thay đổi"}
	}
	os.RemoveAll(filepath.Join(e.a.dir, "certs"))
	if code := e.exec("ssh", "sshd-2", "--print"); code != 1 || calls != 2 || !strings.Contains(e.errw.String(), "thử lại") {
		t.Fatalf("persistent 409: code %d calls %d: %s", code, calls, e.errw)
	}
}

func TestSSHCertMissingPrincipalIsAnError(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	real := e.a.sign
	// CA answers with a cert for a different principal: never connect with it.
	e.a.sign = func(ctx context.Context, tok string, _ []string) (*api.SignResponse, *ssh.Certificate, error) {
		return real(ctx, tok, []string{"sshd-1:ubuntu"})
	}
	if code := e.exec("ssh", "sshd-2", "--print"); code != 1 || !strings.Contains(e.errw.String(), "không cấp principal sshd-2:ubuntu") {
		t.Fatalf("%d %s", code, e.errw)
	}
	if _, err := os.Stat(agent.ServerCertPath(e.a.dir, "sshd-2", "ubuntu")); err == nil {
		t.Fatal("a certificate without the requested principal must not be stored under that name")
	}
}

func TestSSHProdDeniedForSoftwareKey(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	code := e.exec("ssh", "db-prod", "--print")
	if code != 1 || !strings.Contains(e.errw.String(), "prod") || e.execed {
		t.Fatalf("%d %s", code, e.errw)
	}
}

func TestSSHLoginRequired(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	// Servers cached; the session is gone when a certificate is needed.
	e.exec("servers")
	e.reset()
	e.a.token = func(context.Context) (string, error) {
		return "", agent.ErrLoginRequiredForTest()
	}
	if code := e.exec("ssh", "sshd-2", "--print"); code != 1 || !strings.Contains(e.errw.String(), "sshtrust login") {
		t.Fatalf("%d %s", code, e.errw)
	}
	// On a terminal the user is asked; answering no leaves a clear error.
	e.reset()
	e.a.interactive = func() bool { return true }
	e.setInput("n\n")
	if code := e.exec("ssh", "sshd-2", "--print"); code != 1 || !strings.Contains(e.errw.String(), "Đăng nhập lại") {
		t.Fatalf("%d %s", code, e.errw)
	}
}

func TestSSHNeedsEnroll(t *testing.T) {
	e := newTestEnv(t)
	e.seed()
	if code := e.exec("ssh", "sshd-2", "--print"); code != 1 || !strings.Contains(e.errw.String(), "sshtrust enroll") {
		t.Fatalf("%d %s", code, e.errw)
	}
}

func TestSSHMissingBinary(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.a.findSSH = func() (string, error) { return "", errors.New("không tìm thấy lệnh `ssh` trong PATH") }
	if code := e.exec("ssh", "sshd-2"); code != 1 || !strings.Contains(e.errw.String(), "`ssh`") {
		t.Fatalf("%d %s", code, e.errw)
	}
	// --print does not need ssh.
	e.reset()
	if code := e.exec("ssh", "sshd-2", "--print"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
}

func TestServersCommand(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("servers"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	out := e.out.String()
	for _, want := range []string{"TÊN", "sshd-1", "10.0.0.5:2222", "deploy, ubuntu", "DB-PROD"[:0] + "PROD", "web.eu", "mô tả sshd-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	// Filter, JSON.
	e.reset()
	e.exec("servers", "prod")
	if strings.Contains(e.out.String(), "sshd-1") || !strings.Contains(e.out.String(), "db-prod") {
		t.Fatalf("filter:\n%s", e.out)
	}
	e.reset()
	if code := e.exec("servers", "--json", "web"); code != 0 {
		t.Fatal(e.errw)
	}
	var got []api.MyServer
	if err := json.Unmarshal(e.out.Bytes(), &got); err != nil || len(got) != 1 || got[0].Name != "web.eu" || got[0].Accounts[0].Principal != "web.eu:deploy" {
		t.Fatalf("json: %v %s", err, e.out)
	}
	e.reset()
	e.exec("servers", "--json", "zzz")
	if strings.TrimSpace(e.out.String()) != "[]" {
		t.Fatalf("no match is an empty JSON array: %q", e.out)
	}
	e.reset()
	e.exec("servers", "zzz")
	if !strings.Contains(e.out.String(), "Không có server nào khớp") {
		t.Fatal(e.out)
	}
}

func TestServersCacheBehaviour(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.exec("servers")
	// Fresh cache: no token, no network needed.
	e.a.token = func(context.Context) (string, error) {
		t.Fatal("token requested although the cache is fresh")
		return "", nil
	}
	e.api.Close()
	e.reset()
	if code := e.exec("servers", "sshd-1"); code != 0 || !strings.Contains(e.out.String(), "sshd-1") {
		t.Fatalf("%d %s", code, e.errw)
	}
	// --refresh with the CA down: falls back to the stale cache with a warning.
	e.a.token = func(context.Context) (string, error) { return "user", nil }
	e.reset()
	if code := e.exec("servers", "--refresh"); code != 0 || !strings.Contains(e.errw.String(), "cảnh báo") || !strings.Contains(e.out.String(), "sshd-1") {
		t.Fatalf("offline fallback: %d err=%q", code, e.errw)
	}
	// A cache older than the TTL is refreshed: with the CA down and no fallback to hide it, we still get the stale list + warning.
	e.a.now = func() time.Time { return time.Now().Add(agent.CacheTTL + time.Minute) }
	e.reset()
	if code := e.exec("servers"); code != 0 || !strings.Contains(e.errw.String(), "cảnh báo") {
		t.Fatalf("stale: %d %q", code, e.errw)
	}
}

func TestServersNoGrants(t *testing.T) {
	e := newTestEnv(t)
	e.tok = "nogrant"
	if code := e.exec("servers"); code != 0 || !strings.Contains(e.out.String(), "chưa được cấp quyền") {
		t.Fatalf("%d %s", code, e.out)
	}
	e.reset()
	if code := e.exec("servers", "--json"); code != 0 || strings.TrimSpace(e.out.String()) != "[]" {
		t.Fatalf("%q", e.out)
	}
}

func TestServersExpiringGrantAndMFAFlag(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	exp := time.Now().Add(5 * time.Hour)
	id := e.addServer("tmp", "tmp.example", 22, "dev", "root")
	e.addGrant(id, "root", "kien", &exp)
	e.exec("servers")
	if !strings.Contains(e.out.String(), "root[MFA]") || !strings.Contains(e.out.String(), "MFA") || !strings.Contains(e.out.String(), "còn 4 giờ") && !strings.Contains(e.out.String(), "còn 5 giờ") {
		t.Fatalf("root is sensitive (MFA) and the grant expiry is shown:\n%s", e.out)
	}
}

func TestStatusShowsServerCount(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("status"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if !strings.Contains(e.out.String(), "Server truy cập được: 4") || !strings.Contains(e.out.String(), "test-mac") {
		t.Fatalf("%s", e.out)
	}
	if _, err := agent.LoadServerCache(e.a.dir, e.a.cfg.CAURL); err != nil {
		t.Fatalf("status refreshes the cache: %v", err)
	}
}

func TestCertWithServerFlag(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("cert", "-s", "sshd-1:ubuntu", "-s", "web"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	c := e.readServerCert("sshd-1", "ubuntu")
	want := []string{"sshd-1:ubuntu", "web.eu:deploy"}
	got := append([]string(nil), c.ValidPrincipals...)
	if len(got) != 2 || !contains(got, want[0]) || !contains(got, want[1]) {
		t.Fatalf("principals = %v, want %v", got, want)
	}
	// One cert, copied per principal (for ssh_config).
	_ = e.readServerCert("web.eu", "deploy")
	if _, err := os.Stat(agent.ServerCertPath(e.a.dir, "sshd-1", "deploy")); err == nil {
		t.Fatal("sshd-1:deploy was not requested")
	}
	if !strings.Contains(e.out.String(), "Chứng chỉ") {
		t.Fatal(e.out)
	}
	// -s with only a server name expands to all its accounts.
	e.reset()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	c = e.readServerCert("sshd-1", "deploy")
	if !contains(c.ValidPrincipals, "sshd-1:ubuntu") || !contains(c.ValidPrincipals, "sshd-1:deploy") {
		t.Fatalf("%v", c.ValidPrincipals)
	}
	// Unknown server / account.
	e.reset()
	if code := e.exec("cert", "-s", "nope"); code != 1 || !strings.Contains(e.errw.String(), "không tìm thấy") {
		t.Fatalf("%d %s", code, e.errw)
	}
	e.reset()
	if code := e.exec("cert", "-s", "sshd-1:root"); code != 1 || !strings.Contains(e.errw.String(), "ubuntu") {
		t.Fatalf("%d %s", code, e.errw)
	}
	// -p still works (old behaviour); no flags = everything allowed.
	e.reset()
	if code := e.exec("cert", "-p", "web.eu:deploy"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	e.reset()
	if code := e.exec("cert"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
}

func TestPrincipalsForExpansion(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	servers := []api.MyServer{
		{Name: "a", Accounts: []api.MyAccount{{Account: "x"}, {Account: "y"}, {Account: "old", ExpiresAt: &past}}},
		{Name: "ab", Accounts: []api.MyAccount{{Account: "z"}}},
	}
	got, err := principalsFor(servers, []string{"a", "a:x", "ab"}, now)
	if err != nil || !reflect.DeepEqual(got, []string{"a:x", "a:y", "ab:z"}) { // exact "a", deduplicated
		t.Fatalf("%v %v", got, err)
	}
	if _, err := principalsFor(servers, []string{"zz"}, now); err == nil {
		t.Fatal("unknown")
	}
	two := []api.MyServer{{Name: "app-a", Accounts: []api.MyAccount{{Account: "x"}}}, {Name: "app-b", Accounts: []api.MyAccount{{Account: "x"}}}}
	if _, err := principalsFor(two, []string{"app"}, now); err == nil || !strings.Contains(err.Error(), "app-a, app-b") {
		t.Fatalf("ambiguous cert -s must fail listing candidates: %v", err)
	}
}

func TestLogCommand(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.exec("ssh", "sshd-2", "--print")
	e.reset()
	if code := e.exec("log"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	for _, want := range []string{"THỜI GIAN", "xin chứng chỉ", "sshd-2:ubuntu", "đăng ký thiết bị"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, e.out)
		}
	}
	e.reset()
	if code := e.exec("log", "--limit", "1", "--since", "24h"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if n := strings.Count(strings.TrimSpace(e.out.String()), "\n"); n < 1 || n > 2 {
		t.Fatalf("limit 1 shows header + one row (+ hint), got:\n%s", e.out)
	}
	// Someone else's events never show up.
	e.reset()
	e.tok = "other"
	e.exec("log")
	if strings.Contains(e.out.String(), "sshd-2") {
		t.Fatalf("log must show only my own events:\n%s", e.out)
	}
	for _, bad := range [][]string{{"log", "--since", "yesterday"}, {"log", "--limit", "0"}, {"log", "--limit", "abc"}} {
		e.reset()
		if code := e.exec(bad...); code != 2 {
			t.Errorf("%v: exit %d (%s)", bad, code, e.errw)
		}
	}
}

func TestLogoutClearsCaches(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.exec("servers")
	// A cache left by an older version (the removed `admin` completion).
	_ = os.WriteFile(filepath.Join(e.a.dir, "admin_cache.json"), []byte("{}"), 0o600)
	if err := e.a.login.Save(validToken("user")); err != nil {
		t.Fatal(err)
	}
	// The CA here publishes no issuer: the Keycloak session cannot be ended, so
	// logout falls back to a local one (warned on stderr), never opens a browser,
	// and local state is still wiped.
	// The harness caches a discovery answer; drop it so this CA really has none.
	_ = os.Remove(filepath.Join(e.a.dir, "discovery.json"))
	e.a.login.OpenURL = func(string) { t.Error("browser must not open when discovery fails") }
	if code := e.exec("logout"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if !strings.Contains(e.errw.String(), "chỉ đăng xuất cục bộ") || !strings.Contains(e.out.String(), "Đã đăng xuất.") {
		t.Errorf("logout output:\n%s\nstderr:\n%s", e.out, e.errw)
	}
	for _, f := range []string{"servers.json", "admin_cache.json", "token.json"} {
		if _, err := os.Stat(filepath.Join(e.a.dir, f)); err == nil {
			t.Errorf("%s must be removed on logout (it describes one user)", f)
		}
	}
}

func TestLogoutLocalSkipsKeycloak(t *testing.T) {
	e := newTestEnv(t)
	e.seed()
	if err := e.a.login.Save(validToken("user")); err != nil {
		t.Fatal(err)
	}
	e.a.login.OpenURL = func(string) { t.Error("--local must not open the browser") }
	if code := e.exec("logout", "--local"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if strings.Contains(e.out.String(), "Keycloak") {
		t.Errorf("--local must not mention Keycloak:\n%s", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.a.dir, "token.json")); err == nil {
		t.Error("token.json must be removed")
	}
}

// addDeviceGrant gives device id a grant on server (the admin portal does the
// same through POST /v1/admin/grants).
func (e *testEnv) addDeviceGrant(serverID, account, deviceID string) {
	e.t.Helper()
	g := &registry.Grant{ID: registry.NewID(), ServerID: serverID, Account: account, SubjectType: registry.SubjectDevice,
		Subject: deviceID, CreatedBy: "seed", CreatedAt: time.Now()}
	if err := e.store.CreateGrant(context.Background(), g); err != nil {
		e.t.Fatal(err)
	}
}

func TestServersIncludeDeviceGrant(t *testing.T) {
	e := newTestEnv(t)
	// Not enrolled: no device_id is sent, so no device-only servers.
	e.seed()
	solo := e.addServer("solo", "solo.example", 22, "dev", "deploy")
	if code := e.exec("servers", "--json"); code != 0 || strings.Contains(e.out.String(), "solo") {
		t.Fatalf("%d %s %s", code, e.out, e.errw)
	}
	e.enrollApproved()
	e.addDeviceGrant(solo, "deploy", e.a.cfg.DeviceID)
	e.reset()
	if code := e.exec("servers", "--refresh", "--json"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	var got []api.MyServer
	if err := json.Unmarshal(e.out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	var via string
	for _, s := range got {
		if s.Name == "solo" {
			via = s.Accounts[0].Via
		}
	}
	if via != api.SubjectDevice {
		t.Fatalf("solo must be listed with via=device: %q\n%s", via, e.out)
	}
	if e.errw.Len() != 0 {
		t.Fatalf("no warning expected: %s", e.errw)
	}
	// The cert for that principal is issued (sign path already honours it).
	e.reset()
	if code := e.exec("cert", "-s", "solo"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if c := e.readServerCert("solo", "deploy"); !contains(c.ValidPrincipals, "solo:deploy") {
		t.Fatalf("%v", c.ValidPrincipals)
	}
}

func TestServersUnknownDeviceFallsBack(t *testing.T) {
	e := newTestEnv(t)
	e.seed()
	e.a.cfg.DeviceID = "00000000-0000-4000-8000-000000000000" // deleted / not ours
	if code := e.exec("servers", "--json"); code != 0 {
		t.Fatalf("must still list the user's servers: %d %s", code, e.errw)
	}
	if !strings.Contains(e.out.String(), "sshd-1") {
		t.Fatalf("fallback list: %s", e.out)
	}
	if w := e.errw.String(); !strings.Contains(w, "cảnh báo") || !strings.Contains(w, "sshtrust enroll") {
		t.Fatalf("warning with enroll hint expected: %q", w)
	}
	// The quiet refresh (completion, login) falls back without printing.
	e.reset()
	e.a.refreshServersQuiet(context.Background())
	if e.errw.Len() != 0 || e.out.Len() != 0 {
		t.Fatalf("quiet refresh printed: %q %q", e.out, e.errw)
	}
	if c, err := agent.LoadServerCache(e.a.dir, e.a.cfg.CAURL); err != nil || len(c.Servers) == 0 {
		t.Fatalf("cache written by the fallback: %v", err)
	}
}

func TestEnrollRefreshesServerCache(t *testing.T) {
	e := newTestEnv(t)
	e.seed()
	t0 := time.Now()
	e.a.now = func() time.Time { return t0 }
	e.exec("servers") // cache fetched without a device
	t1 := t0.Add(time.Minute)
	e.a.now = func() time.Time { return t1 }
	if code := e.exec("enroll", "--name", "laptop"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	c, err := agent.LoadServerCache(e.a.dir, e.a.cfg.CAURL)
	if err != nil || !c.FetchedAt.Equal(t1) {
		t.Fatalf("enroll must refetch the list with the new device id: %v %+v", err, c)
	}
}

// A CA behind a proxy that answers 502 (CA down) must not hide the saved list:
// `servers --refresh` warns and still lists; a 4xx is not masked.
func TestServersFallbackOnCA5xx(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("servers"); code != 0 { // fills the cache
		t.Fatalf("servers: exit %d\nerr: %s", code, e.errw)
	}
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusInternalServerError} {
		down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":"down"}`, status)
		}))
		old := e.a.ca.BaseURL
		e.a.ca.BaseURL = down.URL
		e.reset()
		code := e.exec("servers", "--refresh")
		down.Close()
		e.a.ca.BaseURL = old
		if code != 0 || !strings.Contains(e.errw.String(), "dùng danh sách đã lưu") || !strings.Contains(e.out.String(), "sshd-1") {
			t.Fatalf("status %d: exit %d err=%q out=%q", status, code, e.errw, e.out)
		}
	}
}
