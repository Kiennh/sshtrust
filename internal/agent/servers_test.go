package agent

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

var testNow = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

func acc(name string) api.MyAccount {
	return api.MyAccount{Account: name, Principal: "x:" + name, Via: "user"}
}

func sampleServers() []api.MyServer {
	return []api.MyServer{
		{ID: "1", Name: "db", Hostname: "db.internal", Port: 22, Env: "dev", Description: "Database dev", Accounts: []api.MyAccount{acc("ubuntu")}},
		{ID: "2", Name: "db-prod", Hostname: "db1.prod.internal", Port: 2222, Env: "prod", Description: "Cơ sở dữ liệu", Accounts: []api.MyAccount{
			acc("ubuntu"), {Account: "root", Principal: "db-prod:root", Sensitive: true}}},
		{ID: "3", Name: "sshd-1", Hostname: "10.0.0.5", Port: 22, Env: "staging", Accounts: []api.MyAccount{acc("deploy")}},
		{ID: "4", Name: "web.eu", Hostname: "web-eu.example.com", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("deploy")}},
	}
}

func names(s []api.MyServer) []string {
	var out []string
	for _, x := range s {
		out = append(out, x.Name)
	}
	return out
}

func TestMatchServersTiers(t *testing.T) {
	sv := sampleServers()
	cases := []struct {
		q    string
		tier MatchTier
		want []string
	}{
		{"db", MatchExact, []string{"db"}},                 // exact beats prefix (db-prod)
		{"DB", MatchExact, []string{"db"}},                 // case-insensitive
		{"db-", MatchPrefix, []string{"db-prod"}},          // prefix
		{"sshd", MatchPrefix, []string{"sshd-1"}},          //
		{"prod", MatchContains, []string{"db-prod"}},       // substring of name
		{"example.com", MatchContains, []string{"web.eu"}}, // substring of hostname
		{"10.0.0", MatchContains, []string{"sshd-1"}},
		{"nope", MatchNone, nil},
		{"", MatchNone, nil},
	}
	for _, c := range cases {
		tier, got := MatchServers(sv, c.q)
		if tier != c.tier || !reflect.DeepEqual(names(got), c.want) {
			t.Errorf("MatchServers(%q) = %v %v, want %v %v", c.q, tier, names(got), c.tier, c.want)
		}
	}
	// Ambiguous: two servers share a prefix and none is exact.
	two := []api.MyServer{{Name: "app-a"}, {Name: "app-b"}}
	if tier, got := MatchServers(two, "app"); tier != MatchPrefix || len(got) != 2 {
		t.Errorf("ambiguous: %v %v", tier, names(got))
	}
}

func TestFilterServers(t *testing.T) {
	sv := sampleServers()
	cases := map[string][]string{
		"":             {"db", "db-prod", "sshd-1", "web.eu"},
		"prod":         {"db-prod"},
		"dev database": {"db"}, // every word must match (env + description)
		"cơ sở":        {"db-prod"},
		"DEPLOY":       {"sshd-1", "web.eu"}, // account names are searchable
		"staging":      {"sshd-1"},
		"nothing-here": nil,
	}
	for q, want := range cases {
		if got := names(FilterServers(sv, q)); !reflect.DeepEqual(got, want) {
			t.Errorf("FilterServers(%q) = %v, want %v", q, got, want)
		}
	}
}

func TestParseTarget(t *testing.T) {
	ok := map[string]Target{
		"sshd-1":        {Server: "sshd-1"},
		"root@sshd-1":   {Account: "root", Server: "sshd-1"},
		"sshd-1:ubuntu": {Account: "ubuntu", Server: "sshd-1"},
		"deploy@web.eu": {Account: "deploy", Server: "web.eu"},
	}
	for in, want := range ok {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %+v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "@srv", "acc@", "a@b@c", "a:b:c", "a@b:c", ":x", "x:"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) should fail", bad)
		}
	}
}

func TestPickAccount(t *testing.T) {
	past, future := testNow.Add(-time.Hour), testNow.Add(time.Hour)
	one := api.MyServer{Name: "a", Accounts: []api.MyAccount{acc("ubuntu")}}
	many := api.MyServer{Name: "b", Accounts: []api.MyAccount{acc("root"), acc("ubuntu"), {Account: "old", ExpiresAt: &past}, {Account: "temp", ExpiresAt: &future}}}

	if a, err := PickAccount(one, "", testNow); err != nil || a.Account != "ubuntu" {
		t.Fatalf("single account is chosen automatically: %v %v", a, err)
	}
	if _, err := PickAccount(many, "", testNow); !errors.Is(err, ErrNeedAccountChoice) {
		t.Fatalf("several accounts need a choice, got %v", err)
	}
	if a, err := PickAccount(many, "root", testNow); err != nil || a.Account != "root" {
		t.Fatalf("named account: %v %v", a, err)
	}
	if _, err := PickAccount(many, "old", testNow); err == nil || !strings.Contains(err.Error(), "không có quyền") {
		t.Fatalf("expired grant must not be usable: %v", err)
	}
	if _, err := PickAccount(many, "nobody", testNow); err == nil || !strings.Contains(err.Error(), "ubuntu") {
		t.Fatalf("error should list usable accounts: %v", err)
	}
	// Only expired grants left.
	gone := api.MyServer{Name: "c", Accounts: []api.MyAccount{{Account: "old", ExpiresAt: &past}}}
	if _, err := PickAccount(gone, "", testNow); err == nil {
		t.Fatal("no usable accounts must be an error")
	}
	// Usable accounts are sorted and exclude expired ones.
	var got []string
	for _, a := range UsableAccounts(many, testNow) {
		got = append(got, a.Account)
	}
	if !reflect.DeepEqual(got, []string{"root", "temp", "ubuntu"}) {
		t.Fatalf("UsableAccounts = %v", got)
	}
}

func TestParseSpan(t *testing.T) {
	ok := map[string]time.Duration{
		"90m": 90 * time.Minute, "8h": 8 * time.Hour, "7d": 7 * 24 * time.Hour,
		"2w": 14 * 24 * time.Hour, "1.5d": 36 * time.Hour, "24h": 24 * time.Hour, "30s": 30 * time.Second,
	}
	for in, want := range ok {
		if got, err := ParseSpan(in); err != nil || got != want {
			t.Errorf("ParseSpan(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "x", "d", "-5h", "0h", "0d", "-1d", "1.2.3d", "5 d", "NaNd", "1e99d", "h8"} {
		if got, err := ParseSpan(bad); err == nil {
			t.Errorf("ParseSpan(%q) = %v, should fail", bad, got)
		}
	}
}

func TestCleanStripsTerminalControl(t *testing.T) {
	in := "ok\x1b[2J\x1b]0;pwned\x07name\r\nx y\x7f"
	got := Clean(in)
	for _, r := range got {
		if r < 0x20 || r == 0x7f || r == 0x2028 {
			t.Fatalf("control character %q left in %q", r, got)
		}
	}
	if !strings.Contains(got, "ok") || !strings.Contains(got, "name") {
		t.Fatalf("printable text must survive: %q", got)
	}
	if Clean("Cơ sở dữ liệu") != "Cơ sở dữ liệu" {
		t.Fatal("Vietnamese text must be unchanged")
	}
}

func TestValidServer(t *testing.T) {
	good := api.MyServer{Name: "sshd-1", Hostname: "host.example.com", Port: 22, Accounts: []api.MyAccount{acc("ubuntu")}}
	if err := ValidServer(good); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*api.MyServer){
		"name upper":      func(s *api.MyServer) { s.Name = "SSHD" },
		"name newline":    func(s *api.MyServer) { s.Name = "a\nb" },
		"host option":     func(s *api.MyServer) { s.Hostname = "-oProxyCommand=evil" },
		"host space":      func(s *api.MyServer) { s.Hostname = "a b" },
		"host newline":    func(s *api.MyServer) { s.Hostname = "a\nProxyCommand evil" },
		"host quote":      func(s *api.MyServer) { s.Hostname = `a"b` },
		"host empty":      func(s *api.MyServer) { s.Hostname = "" },
		"port 0":          func(s *api.MyServer) { s.Port = 0 },
		"port big":        func(s *api.MyServer) { s.Port = 70000 },
		"account bad":     func(s *api.MyServer) { s.Accounts = []api.MyAccount{acc("Root")} },
		"account newline": func(s *api.MyServer) { s.Accounts = []api.MyAccount{acc("a\nb")} },
	} {
		s := good
		mut(&s)
		if err := ValidServer(s); err == nil {
			t.Errorf("%s: should be rejected", name)
		}
	}
	for _, h := range []string{"10.0.0.5", "fe80::1", "a-b.c_d", "srv.example.com"} {
		if !SafeHostname(h) {
			t.Errorf("SafeHostname(%q) should hold", h)
		}
	}
}

func TestEnvTagAndHumanDuration(t *testing.T) {
	if EnvTag("prod", false) != "[PROD]" {
		t.Fatal("plain tag")
	}
	if tag := EnvTag("prod", true); !strings.Contains(tag, "\x1b[") || !strings.Contains(tag, "PROD") {
		t.Fatalf("prod must be highlighted: %q", tag)
	}
	if strings.Contains(EnvTag("dev\x1b[31m", false), "\x1b") {
		t.Fatal("env from the CA must be sanitized")
	}
	for d, want := range map[time.Duration]string{
		30 * time.Second: "dưới 1 phút", 5 * time.Minute: "5 phút", 7*time.Hour + 12*time.Minute: "7 giờ 12 phút",
		3 * time.Hour: "3 giờ", 72 * time.Hour: "3 ngày", -time.Second: "đã hết",
	} {
		if got := HumanDuration(d); got != want {
			t.Errorf("HumanDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestNeedsMFAAndExpiry(t *testing.T) {
	soon, later := testNow.Add(2*time.Hour), testNow.Add(24*time.Hour)
	s := api.MyServer{Accounts: []api.MyAccount{
		{Account: "a", ExpiresAt: &later}, {Account: "root", Sensitive: true, ExpiresAt: &soon}}}
	if !NeedsMFA(s, testNow) {
		t.Fatal("root[MFA] must flag the server")
	}
	if e := EarliestExpiry(s, testNow); e == nil || !e.Equal(soon) {
		t.Fatalf("EarliestExpiry = %v", e)
	}
	if EarliestExpiry(api.MyServer{Accounts: []api.MyAccount{acc("x")}}, testNow) != nil {
		t.Fatal("no expiry expected")
	}
}
