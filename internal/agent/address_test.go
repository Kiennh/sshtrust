package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
)

func addrServer() api.MyServer {
	s := goodServer()
	s.Name = "web1"
	s.Hostname = "web1.internal"
	s.Address = "10.1.2.3"
	s.Port = 2200
	return s
}

func TestSafeAddress(t *testing.T) {
	for _, a := range []string{"10.1.2.3", "fe80::1", "2001:db8::7", "bastion.example.com", "a-b.c_d", "web-1"} {
		if !SafeAddress(a) {
			t.Errorf("SafeAddress(%q) should hold", a)
		}
	}
	for _, a := range []string{
		"-oProxyCommand=x", "a b", "host:22", "[::1]:22", "user@host", "a\nb", `a"b`,
		"host$(id)", "fe80::1%en0", "10.1.2.3/24", "a\tb", " host", "-",
	} {
		if SafeAddress(a) {
			t.Errorf("SafeAddress(%q) should be refused", a)
		}
	}
}

func TestValidServerAddress(t *testing.T) {
	good := addrServer()
	if err := ValidServer(good); err != nil {
		t.Fatal(err)
	}
	// "" means: connect to the hostname (valid, the older CA answer).
	plain := addrServer()
	plain.Address = ""
	if err := ValidServer(plain); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"-oProxyCommand=evil", "10.1.2.3:22", "a b", "h\nProxyCommand x"} {
		s := good
		s.Address = a
		if err := ValidServer(s); err == nil {
			t.Errorf("address %q accepted", a)
		}
	}
}

func TestConnectHostAndEndpoint(t *testing.T) {
	s := addrServer()
	if got := ConnectHost(s); got != "10.1.2.3" {
		t.Errorf("ConnectHost = %q, want the address", got)
	}
	if got := Endpoint(s); got != "10.1.2.3:2200, host web1.internal" {
		t.Errorf("Endpoint = %q", got)
	}
	s.Address = ""
	if got := ConnectHost(s); got != "web1.internal" {
		t.Errorf("ConnectHost without address = %q", got)
	}
	if got := Endpoint(s); got != "web1.internal:2200" {
		t.Errorf("Endpoint without address = %q", got)
	}
}

func TestSSHArgsConnectsToAddressWithHostKeyAlias(t *testing.T) {
	args, err := SSHArgs(SSHParams{Server: addrServer(), Account: "ubuntu", KeyPath: "/k", CertPath: "/c",
		KnownHosts: "/kh", CAHostPattern: "*.internal"})
	if err != nil {
		t.Fatal(err)
	}
	i := indexOf(args, "--")
	if i < 0 || args[i+1] != "10.1.2.3" || len(args) != i+2 {
		t.Fatalf("destination must be the address after --: %q", args)
	}
	alias := indexOf(args, "HostKeyAlias=web1.internal")
	if alias < 0 || args[alias-1] != "-o" || alias > i {
		t.Fatalf("HostKeyAlias=<hostname> must be an option before --: %q", args)
	}
	if !contains(args, "-p") || args[indexOf(args, "-p")+1] != "2200" {
		t.Fatalf("port missing: %q", args)
	}
	// Host certificates and known_hosts follow the hostname: the host matches
	// the CA's host_pattern, so the host must be checked strictly.
	if !contains(args, "StrictHostKeyChecking=yes") {
		t.Fatalf("certified hostname must keep StrictHostKeyChecking=yes: %q", args)
	}
	// The certified host is verified by sshtrust's known_hosts alone.
	if !contains(args, "UserKnownHostsFile=/kh") || !contains(args, "GlobalKnownHostsFile=none") || strings.Contains(strings.Join(args, " "), "~/.ssh/known_hosts") {
		t.Fatalf("known_hosts must be sshtrust's alone for a certified host: %q", args)
	}
}

func TestSSHArgsAddressUserExtrasCannotOverrideAlias(t *testing.T) {
	args, err := SSHArgs(SSHParams{Server: addrServer(), Account: "ubuntu", KeyPath: "/k", CertPath: "/c",
		Extra: []string{"-o", "HostKeyAlias=evil", "--", "uptime"}})
	if err != nil {
		t.Fatal(err)
	}
	// ssh keeps the first value: ours comes before the user's options.
	ours := indexOf(args, "HostKeyAlias=web1.internal")
	theirs := indexOf(args, "HostKeyAlias=evil")
	if ours < 0 || theirs < 0 || ours > theirs {
		t.Fatalf("our HostKeyAlias must come first: %q", args)
	}
}

func TestSSHArgsWithoutAddressUsesHostname(t *testing.T) {
	s := addrServer()
	s.Address = ""
	args, err := SSHArgs(SSHParams{Server: s, Account: "ubuntu", KeyPath: "/k", CertPath: "/c"})
	if err != nil {
		t.Fatal(err)
	}
	if contains(args, "HostKeyAlias=web1.internal") || args[len(args)-1] != "web1.internal" {
		t.Fatalf("no address: hostname is the destination, no HostKeyAlias: %q", args)
	}
}

func TestSSHArgsRejectsHostileAddress(t *testing.T) {
	s := addrServer()
	s.Address = "-oProxyCommand=touch /tmp/pwned"
	if _, err := SSHArgs(SSHParams{Server: s, Account: "ubuntu", KeyPath: "/k", CertPath: "/c"}); err == nil {
		t.Fatal("hostile address accepted")
	}
}

func TestSSHConfigUsesAddressAndAlias(t *testing.T) {
	s := addrServer()
	out, skipped := renderFor(t, []api.MyServer{s})
	if len(skipped) != 0 {
		t.Fatalf("skipped: %+v", skipped)
	}
	want := "Host web1.sshtrust\n    HostName 10.1.2.3\n    Port 2200\n    HostKeyAlias web1.internal\n"
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	s.Address = ""
	out, _ = renderFor(t, []api.MyServer{s})
	if !strings.Contains(out, "Host web1.sshtrust\n    HostName web1.internal\n    Port 2200\n") || strings.Contains(out, "HostKeyAlias") {
		t.Fatalf("no address: hostname and no alias:\n%s", out)
	}
}

func TestMatchAndFilterByAddress(t *testing.T) {
	sv := append(sampleServers(), addrServer())
	if tier, got := MatchServers(sv, "10.1.2"); tier != MatchContains || !reflect.DeepEqual(names(got), []string{"web1"}) {
		t.Errorf("MatchServers by address: %v %v", tier, names(got))
	}
	if got := names(FilterServers(sv, "10.1.2.3")); !reflect.DeepEqual(got, []string{"web1"}) {
		t.Errorf("FilterServers by address: %v", got)
	}
}

// A cache written before the address existed decodes with an empty address
// (connect to the hostname); a new cache keeps the address.
func TestServerCacheAddressCompatibility(t *testing.T) {
	dir := t.TempDir()
	old := `{"ca_url":"https://ca","fetched_at":"2026-05-01T12:00:00Z","servers":[{"id":"1","name":"db","hostname":"db.internal","port":22,"env":"dev","description":"","accounts":[]}]}`
	if err := os.WriteFile(filepath.Join(dir, "servers.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadServerCache(dir, "https://ca")
	if err != nil || len(c.Servers) != 1 || c.Servers[0].Address != "" || ConnectHost(c.Servers[0]) != "db.internal" {
		t.Fatalf("old cache: %+v %v", c, err)
	}
	if err := SaveServerCache(dir, &ServerCache{CAURL: "https://ca", FetchedAt: testNow, Servers: []api.MyServer{addrServer()}}); err != nil {
		t.Fatal(err)
	}
	c, err = LoadServerCache(dir, "https://ca")
	if err != nil || c.Servers[0].Address != "10.1.2.3" {
		t.Fatalf("address round trip: %+v %v", c, err)
	}
	b, _ := json.Marshal(c.Servers[0])
	if !strings.Contains(string(b), `"address":"10.1.2.3"`) {
		t.Fatalf("json: %s", b)
	}
}
