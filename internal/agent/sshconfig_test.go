package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

func renderFor(t *testing.T, servers []api.MyServer) (string, []SkippedServer) {
	t.Helper()
	out, skipped, err := RenderSSHConfig(SSHConfigParams{Servers: servers, Dir: "/h/.sshtrust", KeyPath: "/h/.sshtrust/id_ecdsa",
		KnownHosts: "/h/.sshtrust/known_hosts", Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	return out, skipped
}

func TestRenderSSHConfigBlocks(t *testing.T) {
	out, skipped := renderFor(t, sampleServers())
	if len(skipped) != 0 {
		t.Fatalf("skipped: %+v", skipped)
	}
	// Single account: User + CertificateFile inside the Host block.
	for _, want := range []string{
		"Host sshd-1.sshtrust\n    HostName 10.0.0.5\n    Port 22\n    User deploy\n    CertificateFile /h/.sshtrust/certs/sshd-1__deploy-cert.pub\n",
		"IdentityFile /h/.sshtrust/id_ecdsa\n    IdentitiesOnly yes\n    UserKnownHostsFile ~/.ssh/known_hosts /h/.sshtrust/known_hosts\n",
		"Host db-prod.sshtrust\n    HostName db1.prod.internal\n    Port 2222\n",
		// Several accounts: one Match block per account, no User in the Host block.
		"Match originalhost db-prod.sshtrust user root\n    CertificateFile /h/.sshtrust/certs/db-prod__root-cert.pub\n",
		"Match originalhost db-prod.sshtrust user ubuntu\n    CertificateFile /h/.sshtrust/certs/db-prod__ubuntu-cert.pub\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing:\n%s\nin:\n%s", want, out)
		}
	}
	hostDB := out[strings.Index(out, "Host db-prod.sshtrust"):]
	hostDB = hostDB[:strings.Index(hostDB, "Match")]
	if strings.Contains(hostDB, "User ") {
		t.Errorf("multi-account host must not fix User:\n%s", hostDB)
	}
}

func TestRenderSSHConfigWithoutKnownHosts(t *testing.T) {
	out, _, err := RenderSSHConfig(SSHConfigParams{Servers: sampleServers()[2:3], Dir: "/d", KeyPath: "/d/k", Now: testNow})
	if err != nil || strings.Contains(out, "UserKnownHostsFile") {
		t.Fatalf("no host CA stored yet: %v\n%s", err, out)
	}
}

// Data from the CA must never be able to inject ssh_config directives.
func TestRenderSSHConfigSkipsHostileServers(t *testing.T) {
	good := sampleServers()[2]
	hostile := []api.MyServer{
		{Name: "evil", Hostname: "h\n    ProxyCommand touch /tmp/pwned", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u")}},
		{Name: "evil2\nProxyCommand id", Hostname: "h", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u")}},
		{Name: "evil3", Hostname: "h", Port: 22, Env: "dev\nProxyCommand id", Description: "x\nProxyCommand id", Accounts: []api.MyAccount{acc("u\nProxyCommand id")}},
		{Name: "evil4", Hostname: "-oProxyCommand=id", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u")}},
		{Name: "evil5", Hostname: "h h", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u")}},
		{Name: "evil6", Hostname: "h", Port: 99999, Env: "dev", Accounts: []api.MyAccount{acc("u")}},
		{Name: "evil7", Hostname: "h", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u"), acc("Root User")}},
		{Name: "*", Hostname: "h", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u")}},
		{Name: "a b", Hostname: "h", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u")}},
	}
	out, skipped := renderFor(t, append(hostile, good))
	if len(skipped) != len(hostile) {
		t.Fatalf("skipped %d of %d hostile servers: %+v", len(skipped), len(hostile), skipped)
	}
	if strings.Contains(out, "ProxyCommand") || strings.Contains(out, "pwned") || strings.Contains(out, "evil") {
		t.Fatalf("hostile data reached the file:\n%s", out)
	}
	if !strings.Contains(out, "Host sshd-1.sshtrust") {
		t.Fatal("valid server must still be written")
	}
	for _, s := range skipped {
		if strings.ContainsAny(s.Name+s.Reason, "\n\r\x1b") {
			t.Errorf("report text must be sanitized: %q", s)
		}
	}
	// Every non-comment line is a known directive: no surprise keywords.
	allowed := map[string]bool{"Host": true, "HostName": true, "Port": true, "User": true, "CertificateFile": true,
		"IdentityFile": true, "IdentitiesOnly": true, "UserKnownHostsFile": true, "Match": true,
		"HostKeyAlias": true}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if kw := strings.Fields(line)[0]; !allowed[kw] {
			t.Errorf("unexpected directive %q in %q", kw, line)
		}
	}
}

func TestRenderSSHConfigDropsExpiredAccounts(t *testing.T) {
	past := testNow.Add(-time.Hour)
	s := api.MyServer{Name: "x", Hostname: "h", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "old", ExpiresAt: &past}, acc("new")}}
	out, skipped := renderFor(t, []api.MyServer{s})
	if len(skipped) != 0 || strings.Contains(out, "old") || !strings.Contains(out, "User new") {
		t.Fatalf("expired account must be omitted, single account becomes User:\n%s", out)
	}
	gone := api.MyServer{Name: "y", Hostname: "h", Port: 22, Accounts: []api.MyAccount{{Account: "old", ExpiresAt: &past}}}
	if out, skipped := renderFor(t, []api.MyServer{gone}); len(skipped) != 1 || strings.Contains(out, "Host y.sshtrust") {
		t.Fatalf("server without usable accounts is skipped: %v", skipped)
	}
}

func TestIncludeLine(t *testing.T) {
	if got, _ := IncludeLine("~/.sshtrust/ssh_config"); got != "Include ~/.sshtrust/ssh_config" {
		t.Fatal(got)
	}
	if got, _ := IncludeLine("/home/a b/ssh_config"); got != `Include "/home/a b/ssh_config"` {
		t.Fatal(got)
	}
	if _, err := IncludeLine("/x\ny"); err == nil {
		t.Fatal("newline in path must be refused")
	}
}

// A CA-chosen server name that is a real domain must never become a Host
// pattern of its own: `ssh github.com` / git must keep going to GitHub.
func TestRenderSSHConfigNeverUsesBareServerNameAsHost(t *testing.T) {
	for _, name := range []string{"github.com", "gitlab.com", "example.org", "a.b.c"} {
		s := api.MyServer{Name: name, Hostname: "10.9.9.9", Port: 22, Env: "dev", Accounts: []api.MyAccount{acc("u"), acc("v")}}
		out, skipped := renderFor(t, []api.MyServer{s})
		if len(skipped) != 0 {
			t.Fatalf("%s skipped: %+v", name, skipped)
		}
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && (f[0] == "Host" || (f[0] == "Match" && f[1] == "originalhost")) {
				if pat := f[1]; f[0] == "Match" {
					pat = f[2]
					if pat != name+AliasSuffix {
						t.Errorf("%s: Match pattern %q", name, pat)
					}
				} else if pat != name+AliasSuffix {
					t.Errorf("%s: Host pattern %q must be the alias", name, pat)
				}
			}
		}
		if strings.Contains(out, "Host "+name+"\n") || strings.Contains(out, "originalhost "+name+" ") {
			t.Errorf("%s: bare name used as pattern:\n%s", name, out)
		}
	}
	if SSHAlias("sshd-1") != "sshd-1.sshtrust" || StripAlias("sshd-1.sshtrust") != "sshd-1" || StripAlias("sshd-1") != "sshd-1" {
		t.Fatal("alias helpers")
	}
}

func TestRenderSSHConfigStrictForCertifiedHost(t *testing.T) {
	out, _, err := RenderSSHConfig(SSHConfigParams{Servers: sampleServers(), Dir: "/h/.sshtrust", KeyPath: "/h/.sshtrust/id_ecdsa",
		KnownHosts: "/h/.sshtrust/known_hosts", CAHostPattern: "10.0.0.5,db1.prod.internal", Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	// sshd-1 (10.0.0.5) is certified; db-prod (db1.prod.internal) is too; web.eu is not listed.
	block := func(alias string) string {
		b := out[strings.Index(out, "Host "+alias+"\n"):]
		if i := strings.Index(b[1:], "\nHost "); i >= 0 {
			b = b[:i+1]
		}
		return b
	}
	if !strings.Contains(block("sshd-1.sshtrust"), "    StrictHostKeyChecking yes\n") {
		t.Errorf("certified host lacks strict option:\n%s", out)
	}
	if !strings.Contains(block("db-prod.sshtrust"), "    StrictHostKeyChecking yes\n") {
		t.Errorf("db-prod is certified too:\n%s", out)
	}
	if strings.Contains(block("web.eu.sshtrust"), "StrictHostKeyChecking") {
		t.Errorf("uncertified host must not be strict:\n%s", out)
	}
}

// A host the CA certifies gets a block that reads sshtrust's known_hosts alone
// (GlobalKnownHostsFile none, StrictHostKeyChecking yes); any other host keeps
// ~/.ssh/known_hosts first so TOFU never writes into sshtrust's file.
func TestRenderSSHConfigCertifiedBlockUsesOnlyOurKnownHosts(t *testing.T) {
	out, _, err := RenderSSHConfig(SSHConfigParams{Servers: sampleServers(), Dir: "/h/.sshtrust", KeyPath: "/h/.sshtrust/id_ecdsa",
		KnownHosts: "/h/.sshtrust/known_hosts", CAHostPattern: "10.0.0.5", Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	block := func(alias string) string {
		i := strings.Index(out, "\nHost "+alias+"\n")
		if i < 0 {
			t.Fatalf("no Host %s block:\n%s", alias, out)
		}
		rest := out[i+1:]
		if j := strings.Index(rest[1:], "\nHost "); j >= 0 {
			return rest[:j+1]
		}
		return rest
	}
	certified := block("sshd-1.sshtrust")
	for _, want := range []string{"    UserKnownHostsFile /h/.sshtrust/known_hosts\n", "    GlobalKnownHostsFile none\n", "    StrictHostKeyChecking yes\n"} {
		if !strings.Contains(certified, want) {
			t.Errorf("certified block lacks %q:\n%s", want, certified)
		}
	}
	if strings.Contains(certified, "~/.ssh/known_hosts") {
		t.Errorf("certified block reads ~/.ssh/known_hosts:\n%s", certified)
	}
	other := block("db.sshtrust")
	if !strings.Contains(other, "    UserKnownHostsFile ~/.ssh/known_hosts /h/.sshtrust/known_hosts\n") {
		t.Errorf("other block must keep ~/.ssh/known_hosts first:\n%s", other)
	}
	if strings.Contains(other, "GlobalKnownHostsFile") || strings.Contains(other, "StrictHostKeyChecking") {
		t.Errorf("other block must not change the system file or strictness:\n%s", other)
	}
}
