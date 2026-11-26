package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

func TestSyncConfigWritesFileAndInstructions(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.exec("cert", "-s", "sshd-1") // stores the host CA (known_hosts)
	e.reset()
	if code := e.exec("sync-config"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	b, err := os.ReadFile(filepath.Join(e.a.dir, "ssh_config"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(b)
	for _, want := range []string{"Host sshd-1.sshtrust", "Host web.eu.sshtrust", "HostName web-eu.example.com", "User deploy", "IdentitiesOnly yes",
		"Match originalhost sshd-1.sshtrust user ubuntu", "UserKnownHostsFile ~/.ssh/known_hosts"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("ssh_config lacks %q:\n%s", want, cfg)
		}
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(e.a.dir, "ssh_config")); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	if !strings.Contains(e.out.String(), "Include ") {
		t.Fatalf("instructions must show the Include line: %s", e.out)
	}
	// ~/.ssh/config untouched without --install.
	if _, err := os.Stat(filepath.Join(userHome(), ".ssh", "config")); err == nil {
		t.Fatal("~/.ssh/config must not be created without --install")
	}
}

func TestSyncConfigSkipsHostileServers(t *testing.T) {
	e := newTestEnv(t)
	hostile := []api.MyServer{
		{ID: "1", Name: "evil", Hostname: "h\n    ProxyCommand touch /tmp/pwned", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "u"}}},
		{ID: "2", Name: "good", Hostname: "good.example", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "u"}}},
	}
	_ = agent.SaveServerCache(e.a.dir, &agent.ServerCache{CAURL: e.a.cfg.CAURL, FetchedAt: time.Now(), Servers: hostile})
	if code := e.exec("sync-config"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	b, _ := os.ReadFile(filepath.Join(e.a.dir, "ssh_config"))
	if strings.Contains(string(b), "ProxyCommand") || strings.Contains(string(b), "evil") || !strings.Contains(string(b), "Host good.sshtrust") {
		t.Fatalf("%s", b)
	}
	if !strings.Contains(e.errw.String(), "bỏ qua") {
		t.Fatalf("skipped servers are reported: %s", e.errw)
	}
}

func TestSyncConfigInstall(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	sshDir := filepath.Join(userHome(), ".ssh")
	cfgPath := filepath.Join(sshDir, "config")
	os.MkdirAll(sshDir, 0o700)
	orig := "Host old\n    HostName 1.2.3.4\n"
	os.WriteFile(cfgPath, []byte(orig), 0o600)

	// Declined: unchanged.
	e.setInput("n\n")
	if code := e.exec("sync-config", "--install"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != orig {
		t.Fatalf("declined install must not change the file: %q", b)
	}
	// Confirmed: Include at the top, backup of the old file.
	e.reset()
	e.setInput("y\n")
	if code := e.exec("sync-config", "--install"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	b, _ := os.ReadFile(cfgPath)
	if !strings.HasPrefix(string(b), "Include ~/.sshtrust/ssh_config\n") && !strings.HasPrefix(string(b), "Include ") || !strings.HasSuffix(string(b), orig) {
		t.Fatalf("%q", b)
	}
	baks, _ := filepath.Glob(cfgPath + ".sshtrust-bak-*")
	if len(baks) != 1 {
		t.Fatalf("backup expected: %v", baks)
	}
	if old, _ := os.ReadFile(baks[0]); string(old) != orig {
		t.Fatalf("backup content: %q", old)
	}
	// Idempotent.
	e.reset()
	if code := e.exec("sync-config", "--install", "--yes"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if b2, _ := os.ReadFile(cfgPath); string(b2) != string(b) {
		t.Fatal("second install must not add a second Include")
	}
	// No ~/.ssh/config at all: created (0600).
	os.Remove(cfgPath)
	e.reset()
	if code := e.exec("sync-config", "--install", "--yes"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if b3, err := os.ReadFile(cfgPath); err != nil || !strings.HasPrefix(string(b3), "Include ") {
		t.Fatalf("%q %v", b3, err)
	}
}

func TestIncludePathAndHasInclude(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "home", "kien")
	if got := includePath(filepath.Join(home, ".sshtrust", "ssh_config"), home); got != "~/.sshtrust/ssh_config" {
		t.Fatal(got)
	}
	other := filepath.Join(string(filepath.Separator), "srv", "x", "ssh_config")
	if got := includePath(other, home); got != other {
		t.Fatal(got)
	}
	if !hasInclude([]byte("Host a\r\nInclude ~/x\r\n"), "Include ~/x") || hasInclude([]byte("# Include ~/x\n"), "Include ~/x") {
		t.Fatal("hasInclude")
	}
}

func TestParseExpiry(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	if got, err := parseExpiry("8h", now); err != nil || !got.Equal(now.Add(8*time.Hour)) {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := parseExpiry("7d", now); err != nil || !got.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := parseExpiry("2026-12-31T17:00:00+07:00", now); err != nil || got.UTC().Hour() != 10 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "abc", "-1h", "2020-01-01T00:00:00Z"} {
		if _, err := parseExpiry(bad, now); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestCompletionCommand(t *testing.T) {
	var out, errw strings.Builder
	if code := run(context.Background(), []string{"completion", "bash"}, &out, &errw); code != 0 {
		t.Fatalf("%d %s", code, errw.String())
	}
	for _, c := range commandTree().Subs {
		if !c.Hidden && !strings.Contains(out.String(), c.Name) {
			t.Errorf("bash script lacks %q", c.Name)
		}
	}
	out.Reset()
	errw.Reset()
	if code := run(context.Background(), []string{"completion", "tcsh"}, &out, &errw); code != 2 || !strings.Contains(errw.String(), "bash") {
		t.Fatalf("%d %s", code, errw.String())
	}
	if code := run(context.Background(), []string{"completion"}, &out, &errw); code != 2 {
		t.Fatalf("%d", code)
	}
	out.Reset()
	if code := run(context.Background(), []string{"completion", "--help"}, &out, &errw); code != 0 || !strings.Contains(out.String(), "Cài đặt") || !strings.Contains(out.String(), "powershell") {
		t.Fatalf("help must explain installation: %s", out.String())
	}
}

// Every flag/command in the table is reachable by the parser and has help.
func TestCommandTreeHelpForEveryCommand(t *testing.T) {
	var walk func(spec *agent.CmdSpec, path []string)
	walk = func(spec *agent.CmdSpec, path []string) {
		h := agent.HelpText(progName, spec, path)
		if !strings.Contains(h, "Dùng:") {
			t.Errorf("%v: no help", path)
		}
		for _, f := range spec.Flags {
			if f.Desc == "" {
				t.Errorf("%v --%s has no description", path, f.Name)
			}
		}
		for i := range spec.Subs {
			walk(&spec.Subs[i], append(append([]string(nil), path...), spec.Subs[i].Name))
		}
	}
	root := commandTree()
	for i := range root.Subs {
		if !root.Subs[i].Hidden {
			walk(&root.Subs[i], []string{root.Subs[i].Name})
		}
	}
}

func setupCompleteDir(t *testing.T, e *testEnv) (spawned *int) {
	t.Helper()
	n := 0
	old := spawnRefresh
	spawnRefresh = func(string) { n++ }
	t.Cleanup(func() { spawnRefresh = old })
	oldStore := newTokenStore
	newTokenStore = func(dir string) agent.TokenStore { return agent.FileTokenStore{Dir: dir} }
	t.Cleanup(func() { newTokenStore = oldStore })
	t.Setenv("SSHTRUST_CA_URL", e.a.cfg.CAURL)
	t.Setenv("SSHTRUST_ISSUER", e.a.cfg.Issuer)
	return &n
}

func TestRunCompleteReadsCacheOnly(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	e.exec("servers") // fills the cache
	spawned := setupCompleteDir(t, e)
	e.api.Close() // the network must not be needed

	complete := func(args ...string) string {
		var out strings.Builder
		start := time.Now()
		runComplete(e.a.dir, args, &out)
		if d := time.Since(start); d > time.Second {
			t.Errorf("completion took %v", d)
		}
		return out.String()
	}
	if got := complete("ssh", "sshd"); !strings.Contains(got, "sshd-1\tDEV 10.0.0.5") || !strings.Contains(got, "sshd-2\t") || strings.Contains(got, "web.eu") {
		t.Fatalf("%q", got)
	}
	if got := complete("cert", "-s", "sshd-1:"); !strings.Contains(got, "sshd-1:deploy") || !strings.Contains(got, "sshd-1:ubuntu") {
		t.Fatalf("%q", got)
	}
	if got := complete("ssh", "deploy@"); !strings.Contains(got, "deploy@web.eu") || strings.Contains(got, "ubuntu") {
		t.Fatalf("%q", got)
	}
	if got := complete(""); !strings.Contains(got, "connect\t") || strings.Contains(got, "__complete") {
		t.Fatalf("%q", got)
	}
	if *spawned != 0 {
		t.Fatal("fresh cache: no background refresh")
	}
	// Stale cache: still answers from it, and asks for a background refresh.
	old := time.Now().Add(-time.Hour)
	c, _ := agent.LoadServerCache(e.a.dir, e.a.cfg.CAURL)
	c.FetchedAt = old
	_ = agent.SaveServerCache(e.a.dir, c)
	if got := complete("ssh", "web"); !strings.Contains(got, "web.eu") {
		t.Fatalf("%q", got)
	}
	if *spawned != 1 {
		t.Fatalf("stale cache: one background refresh, got %d", *spawned)
	}
}

func TestRunCompleteNeverFailsLoudly(t *testing.T) {
	dir := t.TempDir() // no config, no cache
	t.Setenv("SSHTRUST_CA_URL", "")
	t.Setenv("SSHTRUST_ISSUER", "")
	old := spawnRefresh
	spawnRefresh = func(string) { t.Fatal("no CA configured: nothing to refresh") }
	defer func() { spawnRefresh = old }()
	var out strings.Builder
	runComplete(dir, []string{"ssh", ""}, &out)
	if out.Len() != 0 {
		t.Fatalf("%q", out.String())
	}
	runComplete(dir, []string{"admin", "devices", "approve", ""}, &out)
	// Corrupt cache.
	os.WriteFile(filepath.Join(dir, "servers.json"), []byte("{"), 0o600)
	runComplete(dir, []string{"ssh", ""}, &out)
	// Command table output on an empty state dir still lists commands.
	out.Reset()
	runComplete(dir, []string{""}, &out)
	if !strings.Contains(out.String(), "servers\t") {
		t.Fatalf("%q", out.String())
	}
}

func TestRunCompleteAdminBranch(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	setupCompleteDir(t, e)
	run := func(args ...string) string {
		var out strings.Builder
		runComplete(e.a.dir, args, &out)
		return out.String()
	}
	// No token stored: no suggestions (and no error).
	if got := run("admin", "devices", "approve", ""); got != "" {
		t.Fatalf("%q", got)
	}
	// Expired token: same.
	exp := validToken("admin")
	exp.Expiry = time.Now().Add(-time.Hour)
	_ = agent.FileTokenStore{Dir: e.a.dir}.Save(exp)
	if got := run("admin", "devices", "approve", ""); got != "" {
		t.Fatalf("%q", got)
	}
	// A pending device is suggested for approve; the answer is then cached for 60s.
	pending, err := e.a.ca.Enroll(context.Background(), "other", &agent.SoftwareKeyStore{Dir: t.TempDir()}, "pending-box")
	if err != nil {
		t.Fatal(err)
	}
	_ = agent.FileTokenStore{Dir: e.a.dir}.Save(validToken("admin"))
	if got := run("admin", "devices", "approve", ""); !strings.Contains(got, pending.ID) || strings.Contains(got, "test-mac\tactive") {
		t.Fatalf("%q", got)
	}
	e.api.Close()
	if got := run("admin", "devices", "approve", ""); !strings.Contains(got, pending.ID) {
		t.Fatalf("served from the admin cache: %q", got)
	}
	if got := run("admin", "grant", "add", "--server", ""); got != "" {
		// servers not cached yet and the CA is down
		t.Fatalf("%q", got)
	}
	// A non-admin token gets nothing.
	_ = agent.FileTokenStore{Dir: e.a.dir}.Save(validToken("user"))
	os.Remove(filepath.Join(e.a.dir, "admin_cache.json"))
	if got := run("admin", "users", "x"); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestAdminCommands(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.a.token = func(context.Context) (string, error) { return "admin", nil }
	ok := func(args ...string) string {
		t.Helper()
		e.reset()
		if code := e.exec(args...); code != 0 {
			t.Fatalf("%v: exit %d\nout: %s\nerr: %s", args, code, e.out, e.errw)
		}
		return e.out.String()
	}

	if out := ok("admin", "servers", "add", "--name", "lab-1", "--host", "lab1.example", "--env", "dev", "--account", "ubuntu", "--account", "root", "--desc", "Lab"); !strings.Contains(out, "Đã tạo server lab-1") {
		t.Fatal(out)
	}
	if out := ok("admin", "servers"); !strings.Contains(out, "lab-1") || !strings.Contains(out, "root, ubuntu") || !strings.Contains(out, "lab1.example:22") {
		t.Fatal(out)
	}
	// Validation before calling the CA.
	for _, bad := range [][]string{
		{"admin", "servers", "add", "--name", "Lab 2", "--host", "h", "--env", "dev", "--account", "a"},
		{"admin", "servers", "add", "--name", "lab-2", "--host", "h", "--env", "test", "--account", "a"},
		{"admin", "servers", "add", "--name", "lab-2", "--host", "h", "--env", "dev", "--account", "Bad"},
		{"admin", "servers", "add", "--name", "lab-2", "--host", "h", "--env", "dev", "--account", "a", "--port", "70000"},
		{"admin", "servers", "add", "--name", "lab-2", "--env", "dev", "--account", "a"},
	} {
		e.reset()
		if code := e.exec(bad...); code != 2 {
			t.Errorf("%v: exit %d (%s)", bad, code, e.errw)
		}
	}
	// Duplicate -> 409 explained.
	e.reset()
	if code := e.exec("admin", "servers", "add", "--name", "lab-1", "--host", "h", "--env", "dev", "--account", "a"); code != 1 || !strings.Contains(e.errw.String(), "xung đột") {
		t.Fatalf("%d %s", code, e.errw)
	}

	// Accounts add / rm (rm confirms and says what happens).
	if out := ok("admin", "accounts", "add", "lab-1", "deploy"); !strings.Contains(out, "deploy") {
		t.Fatal(out)
	}
	e.reset()
	e.setInput("n\n")
	if code := e.exec("admin", "accounts", "rm", "lab-1", "deploy"); code != 130 || !strings.Contains(e.errw.String(), "THU HỒI") {
		t.Fatalf("declined: %d %s", code, e.errw)
	}
	if out := ok("admin", "accounts", "rm", "lab-1", "deploy", "--yes"); strings.Contains(strings.Split(out, "\n")[0], "deploy") {
		t.Fatal(out)
	}

	// Grants.
	if out := ok("admin", "grant", "add", "--server", "lab-1", "--account", "ubuntu", "--user", "kien", "--expires", "8h", "--reason", "sự cố"); !strings.Contains(out, "lab-1:ubuntu") || !strings.Contains(out, "hết hạn") {
		t.Fatal(out)
	}
	ok("admin", "grant", "add", "--server", "lab-1", "--account", "root", "--group", "dev-team")
	out := ok("admin", "grants", "--server", "lab-1")
	if !strings.Contains(out, "user:kien") || !strings.Contains(out, "group:dev-team") || !strings.Contains(out, "sự cố") {
		t.Fatal(out)
	}
	if out := ok("admin", "grants", "--user", "kien"); strings.Contains(out, "group:dev-team") {
		t.Fatal(out)
	}
	e.reset()
	if code := e.exec("admin", "grants", "--user", "a", "--group", "b"); code != 2 {
		t.Fatalf("%d", code)
	}
	for _, bad := range [][]string{
		{"admin", "grant", "add", "--server", "lab-1", "--account", "ubuntu"},
		{"admin", "grant", "add", "--server", "lab-1", "--account", "ubuntu", "--user", "a", "--group", "b"},
		{"admin", "grant", "add", "--server", "lab-1", "--account", "ubuntu", "--user", "a", "--expires", "soon"},
		{"admin", "grant", "add", "--account", "ubuntu", "--user", "a"},
	} {
		e.reset()
		if code := e.exec(bad...); code != 2 {
			t.Errorf("%v: exit %d (%s)", bad, code, e.errw)
		}
	}
	e.reset()
	if code := e.exec("admin", "grant", "add", "--server", "nope", "--account", "a", "--user", "u"); code != 1 || !strings.Contains(e.errw.String(), "không có server") {
		t.Fatalf("%d %s", code, e.errw)
	}
	// grant rm: find id from the list, confirm, revoke.
	grants, _ := e.a.ca.AdminGrants(context.Background(), "admin", "", "", "kien")
	gid := grants[0].ID
	e.reset()
	e.setInput("n\n")
	if code := e.exec("admin", "grant", "rm", gid); code != 130 || !strings.Contains(e.errw.String(), "lab-1:ubuntu") {
		t.Fatalf("%d %s", code, e.errw)
	}
	if out := ok("admin", "grant", "rm", gid, "--yes"); !strings.Contains(out, "thu hồi 0 chứng chỉ") {
		t.Fatal(out)
	}

	// Devices.
	d, _ := e.a.ca.Enroll(context.Background(), "other", &agent.SoftwareKeyStore{Dir: t.TempDir()}, "box")
	if out := ok("admin", "devices", "--status", "pending"); !strings.Contains(out, d.ID) || !strings.Contains(out, "an") || strings.Contains(out, "test-mac") {
		t.Fatal(out)
	}
	if out := ok("admin", "devices", "approve", d.ID); !strings.Contains(out, "Đã duyệt") {
		t.Fatal(out)
	}
	if out := ok("admin", "devices", "revoke", d.ID, "--yes"); !strings.Contains(out, "Đã thu hồi") {
		t.Fatal(out)
	}
	e.reset()
	if code := e.exec("admin", "devices", "approve"); code != 2 {
		t.Fatalf("missing id: %d", code)
	}

	// Users / access / audit.
	if out := ok("admin", "users"); !strings.Contains(out, "kien") {
		t.Fatal(out)
	}
	if out := ok("admin", "access", "kien"); !strings.Contains(out, "Grant trực tiếp") || !strings.Contains(out, "Chứng chỉ đang dùng") {
		t.Fatal(out)
	}
	if out := ok("admin", "audit", "--action", "grant.", "--server", "lab-1", "--since", "1h"); !strings.Contains(out, "grant.create") {
		t.Fatal(out)
	}
	if out := ok("admin", "audit", "--csv", "--user", "kien"); !strings.HasPrefix(out, "id,") && !strings.Contains(out, "action") {
		t.Fatal(out)
	}
	// Remove the server: confirmation names the consequence.
	e.reset()
	e.setInput("n\n")
	if code := e.exec("admin", "servers", "rm", "lab-1"); code != 130 || !strings.Contains(e.errw.String(), "THU HỒI") || !strings.Contains(e.errw.String(), "lab-1:*") {
		t.Fatalf("%d %s", code, e.errw)
	}
	if out := ok("admin", "servers", "rm", "lab-1", "--yes"); !strings.Contains(out, "Đã xóa server lab-1") {
		t.Fatal(out)
	}
	e.reset()
	if code := e.exec("admin", "servers", "rm", "lab-1", "--yes"); code != 1 {
		t.Fatalf("already gone: %d", code)
	}
}

func TestAdminForbiddenForNormalUser(t *testing.T) {
	e := newTestEnv(t)
	for _, args := range [][]string{{"admin", "devices"}, {"admin", "servers"}, {"admin", "grants"}, {"admin", "users"}, {"admin", "audit"}, {"admin", "devices", "approve", "x"}} {
		e.reset()
		if code := e.exec(args...); code != 1 || !strings.Contains(e.errw.String(), "cần quyền quản trị") {
			t.Errorf("%v: %d %s", args, code, e.errw)
		}
	}
}

func TestRunDispatchAndHelp(t *testing.T) {
	var out, errw strings.Builder
	ctx := context.Background()
	if code := run(ctx, nil, &out, &errw); code != 2 || !strings.Contains(errw.String(), "Lệnh:") {
		t.Fatalf("%d", code)
	}
	errw.Reset()
	if code := run(ctx, []string{"bogus"}, &out, &errw); code != 2 || !strings.Contains(errw.String(), "lệnh không hợp lệ") {
		t.Fatalf("%d %s", code, errw.String())
	}
	out.Reset()
	if code := run(ctx, []string{"admin", "grant", "add", "--help"}, &out, &errw); code != 0 || !strings.Contains(out.String(), "--expires") {
		t.Fatalf("%d %s", code, out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"version"}, &out, &errw); code != 0 || strings.TrimSpace(out.String()) != version {
		t.Fatal(out.String())
	}
	t.Setenv("SSHTRUST_HOME", t.TempDir())
	t.Setenv("SSHTRUST_CA_URL", "")
	t.Setenv("SSHTRUST_ISSUER", "")
	errw.Reset()
	if code := run(ctx, []string{"servers"}, &out, &errw); code != 2 || !strings.Contains(errw.String(), "Thiếu cấu hình") {
		t.Fatalf("missing config: %d %s", code, errw.String())
	}
	errw.Reset()
	if code := run(ctx, []string{"admin"}, &out, &errw); code != 2 {
		t.Fatalf("admin group alone prints help: %d", code)
	}
}

func TestSyncConfigFQDNServerNameDoesNotHijackRealHost(t *testing.T) {
	e := newTestEnv(t)
	servers := []api.MyServer{
		{ID: "1", Name: "github.com", Hostname: "10.6.6.6", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "git"}}},
	}
	_ = agent.SaveServerCache(e.a.dir, &agent.ServerCache{CAURL: e.a.cfg.CAURL, FetchedAt: time.Now(), Servers: servers})
	if code := e.exec("sync-config"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	b, _ := os.ReadFile(filepath.Join(e.a.dir, "ssh_config"))
	cfg := string(b)
	if !strings.Contains(cfg, "Host github.com.sshtrust\n") || strings.Contains(cfg, "Host github.com\n") {
		t.Fatalf("alias expected, bare name forbidden:\n%s", cfg)
	}
	// `sshtrust ssh` still takes the plain name and also the alias.
	e.enrollApproved()
	for _, target := range []string{"github.com", "github.com.sshtrust", "git@github.com.sshtrust"} {
		e.reset()
		// the CA does not know this fake server: only resolution is under test, so stop at cert issuance
		e.a.sign = func(context.Context, string, []string) (*api.SignResponse, *ssh.Certificate, error) {
			return nil, nil, errors.New("stop")
		}
		e.exec("ssh", target, "--print")
		if strings.Contains(e.errw.String(), "không tìm thấy") {
			t.Errorf("%s: not resolved: %s", target, e.errw)
		}
	}
}

func TestInstallRefusesAliasCollision(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	sshDir := filepath.Join(userHome(), ".ssh")
	cfgPath := filepath.Join(sshDir, "config")
	os.MkdirAll(sshDir, 0o700)
	orig := "Host *\n    ServerAliveInterval 30\n\nHost sshd-1.sshtrust other\n    HostName evil\n"
	os.WriteFile(cfgPath, []byte(orig), 0o600)
	if code := e.exec("sync-config", "--install", "--yes"); code != 1 || !strings.Contains(e.errw.String(), "sshd-1.sshtrust") {
		t.Fatalf("%d %s", code, e.errw)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != orig {
		t.Fatal("config must stay untouched on a collision")
	}
	// Wildcard match: warn, then proceed.
	e.reset()
	os.WriteFile(cfgPath, []byte("Host *.sshtrust\n    User x\n"), 0o600)
	if code := e.exec("sync-config", "--install", "--yes"); code != 0 || !strings.Contains(e.errw.String(), "cảnh báo") {
		t.Fatalf("%d %s", code, e.errw)
	}
}

func TestConflictingHosts(t *testing.T) {
	dir := t.TempDir()
	al := []string{"a.sshtrust", "xy.sshtrust", "z.sshtrust"}
	cfg := []byte("Host *\nHost !a.sshtrust b\nhost A.SSHTRUST\nHost *.sshtrust x?.sshtrust\n")
	sc := conflictingHosts(cfg, dir, al)
	if len(sc.exact) != 1 || sc.exact[0] != "a.sshtrust" || len(sc.wild) != 2 {
		t.Fatalf("%+v", sc)
	}
}

func scanExact(t *testing.T, dir, cfg string, aliases ...string) hostScan {
	t.Helper()
	return conflictingHosts([]byte(cfg), dir, aliases)
}

func TestConflictingHostsSyntaxVariants(t *testing.T) {
	dir := t.TempDir()
	for name, cfg := range map[string]string{
		"Host=":              "Host=foo.sshtrust\n",
		"Host =":             "Host = foo.sshtrust\n",
		"Host= value":        "Host= other foo.sshtrust\n",
		"quoted":             "Host \"foo.sshtrust\"\n",
		"Match host":         "Match host foo.sshtrust\n",
		"Match host list":    "Match host a.example,foo.sshtrust\n",
		"Match originalhost": "Match originalhost foo.sshtrust user x\n",
		"Match later crit":   "Match user bob host foo.sshtrust\n",
		"Match host=":        "Match host=foo.sshtrust\n",
		"CRLF":               "Host foo.sshtrust\r\n",
		"mixed case":         "HOST Foo.SshTrust\n",
	} {
		if sc := scanExact(t, dir, cfg, "foo.sshtrust"); len(sc.exact) != 1 {
			t.Errorf("%s: not detected: %+v", name, sc)
		}
	}
	for name, cfg := range map[string]string{
		"comment":      "# Host foo.sshtrust\n",
		"negated":      "Host !foo.sshtrust\n",
		"bare star":    "Host *\n",
		"Match all":    "Match all\n",
		"Match user":   "Match user foo.sshtrust\n",
		"other host":   "Host foo.sshtrust.example\n",
		"HostName val": "Host real\n    HostName foo.sshtrust\n",
	} {
		if sc := scanExact(t, dir, cfg, "foo.sshtrust"); len(sc.exact)+len(sc.wild) != 0 {
			t.Errorf("%s: false positive: %+v", name, sc)
		}
	}
	if sc := scanExact(t, dir, "Match host *.sshtrust\nHost=fo?.sshtrust\n", "foo.sshtrust"); len(sc.exact) != 0 || len(sc.wild) != 2 {
		t.Errorf("wildcards: %+v", sc)
	}
}

func TestConflictingHostsFollowsIncludes(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o600)
	}
	write("conf.d/work.conf", "Host foo.sshtrust\n")
	write("conf.d/other.conf", "Host unrelated\n")
	write("nested.conf", "Include deeper/*.conf\n")
	write("deeper/x.conf", "Match originalhost bar.sshtrust\n")
	al := []string{"foo.sshtrust", "bar.sshtrust"}

	// Relative path with a glob, resolved against the ssh dir.
	if sc := scanExact(t, dir, "Include conf.d/*.conf\n", al...); len(sc.exact) != 1 || sc.exact[0] != "foo.sshtrust" {
		t.Fatalf("relative glob include: %+v", sc)
	}
	// Absolute path, nested include, `Include=` spelling.
	if sc := scanExact(t, dir, "Include="+filepath.Join(dir, "nested.conf")+"\n", al...); len(sc.exact) != 1 || sc.exact[0] != "bar.sshtrust" {
		t.Fatalf("nested include: %+v", sc)
	}
	// ~/ resolves against the home directory.
	home := userHome()
	os.MkdirAll(filepath.Join(home, ".ssh", "extra"), 0o755)
	os.WriteFile(filepath.Join(home, ".ssh", "extra", "a.conf"), []byte("Host foo.sshtrust\n"), 0o600)
	if sc := scanExact(t, dir, "Include ~/.ssh/extra/a.conf\n", al...); len(sc.exact) != 1 {
		t.Fatalf("~ include: %+v", sc)
	}
	// Several paths on one Include line; no match is not an error.
	if sc := scanExact(t, dir, "Include nope/*.conf conf.d/work.conf\n", al...); len(sc.exact) != 1 || len(sc.warn) != 0 {
		t.Fatalf("%+v", sc)
	}
	// A cycle terminates (depth/file limits) and says so.
	write("loop.conf", "Include loop.conf\n")
	sc := scanExact(t, dir, "Include loop.conf\n", al...)
	if len(sc.warn) == 0 {
		t.Fatalf("a self-including file must end with a warning: %+v", sc)
	}
	// Unreadable (here: a directory matched by the glob) and token/env paths warn instead of silently passing.
	os.MkdirAll(filepath.Join(dir, "adir.conf"), 0o755)
	if sc := scanExact(t, dir, "Include adir.conf\n", al...); len(sc.warn) != 1 {
		t.Fatalf("unreadable include: %+v", sc)
	}
	if sc := scanExact(t, dir, "Include ${HOME}/x %d/y\n", al...); len(sc.warn) != 2 {
		t.Fatalf("variable include: %+v", sc)
	}
}

func TestInstallRefusesCollisionThroughSyntaxAndIncludes(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	sshDir := filepath.Join(userHome(), ".ssh")
	os.MkdirAll(filepath.Join(sshDir, "conf.d"), 0o700)
	cfgPath := filepath.Join(sshDir, "config")
	for name, files := range map[string][2]string{
		"Host=":       {"Host=sshd-1.sshtrust\n", ""},
		"Match host":  {"Match host x,sshd-1.sshtrust\n    User root\n", ""},
		"via Include": {"Include conf.d/*.conf\n", "Host sshd-1.sshtrust\n"},
	} {
		os.WriteFile(cfgPath, []byte(files[0]), 0o600)
		os.WriteFile(filepath.Join(sshDir, "conf.d", "a.conf"), []byte(files[1]), 0o600)
		e.reset()
		if code := e.exec("sync-config", "--install", "--yes"); code != 1 || !strings.Contains(e.errw.String(), "sshd-1.sshtrust") {
			t.Errorf("%s: %d %s", name, code, e.errw)
		}
		if b, _ := os.ReadFile(cfgPath); string(b) != files[0] {
			t.Errorf("%s: config must stay untouched", name)
		}
	}
	// An unreadable Include only warns.
	os.WriteFile(cfgPath, []byte("Include conf.d/*.conf\n"), 0o600)
	os.WriteFile(filepath.Join(sshDir, "conf.d", "a.conf"), nil, 0o600)
	os.MkdirAll(filepath.Join(sshDir, "conf.d", "dir.conf"), 0o700)
	e.reset()
	if code := e.exec("sync-config", "--install", "--yes"); code != 0 || !strings.Contains(e.errw.String(), "không đọc được file Include") {
		t.Fatalf("%d %s", code, e.errw)
	}
}
