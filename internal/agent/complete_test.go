package agent

import (
	"reflect"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
)

func values(cs []Candidate) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Value)
	}
	return out
}

func testData() CompleteData {
	return CompleteData{
		Servers: sampleServers(), Now: testNow,
	}
}

func complete(args ...string) []string { return values(Complete(testTree(), args, testData())) }

func TestCompleteSubcommandsAndFlags(t *testing.T) {
	if got := complete(""); !reflect.DeepEqual(got, []string{"ssh", "servers", "cert", "login", "completion", "group"}) {
		t.Fatalf("top level (hidden excluded): %v", got)
	}
	if got := complete("s"); !reflect.DeepEqual(got, []string{"ssh", "servers"}) {
		t.Fatalf("prefix: %v", got)
	}
	if got := complete("group", ""); !reflect.DeepEqual(got, []string{"items", "sub"}) {
		t.Fatalf("group subs: %v", got)
	}
	if got := complete("group", "items", ""); !reflect.DeepEqual(got, []string{"show", "hide"}) {
		t.Fatalf("items subs: %v", got)
	}
	if got := complete("servers", "--"); !reflect.DeepEqual(got, []string{"--json", "--refresh", "--help"}) {
		t.Fatalf("flags: %v", got)
	}
	// A flag already given (non-repeatable) is not offered again.
	if got := complete("servers", "--json", "--"); !reflect.DeepEqual(got, []string{"--refresh", "--help"}) {
		t.Fatalf("used flag: %v", got)
	}
	// Repeatable flags stay available.
	if got := complete("cert", "-s", "x", "--"); !contains(got, "--server") {
		t.Fatalf("repeatable: %v", got)
	}
}

func TestCompleteServerNames(t *testing.T) {
	if got := complete("ssh", ""); !reflect.DeepEqual(got, []string{"db", "db-prod", "sshd-1", "web.eu"}) {
		t.Fatalf("ssh servers: %v", got)
	}
	if got := complete("ssh", "db-"); !reflect.DeepEqual(got, []string{"db-prod"}) {
		t.Fatalf("prefix: %v", got)
	}
	if got := complete("servers", "web"); !reflect.DeepEqual(got, []string{"web.eu"}) {
		t.Fatalf("servers filter: %v", got)
	}
	cs := Complete(testTree(), []string{"ssh", "db-p"}, testData())
	if len(cs) != 1 || !strings.Contains(cs[0].Desc, "PROD") || !strings.Contains(cs[0].Desc, "Cơ sở dữ liệu") {
		t.Fatalf("description shows env and description: %+v", cs)
	}
	// After the first positional there is nothing more to complete for ssh.
	if got := complete("ssh", "db", ""); got != nil {
		t.Fatalf("second positional: %v", got)
	}
	// Everything after -- belongs to ssh itself.
	if got := complete("ssh", "db", "--", ""); got != nil {
		t.Fatalf("after --: %v", got)
	}
}

func TestCompleteAccounts(t *testing.T) {
	// server: -> accounts of that server (cert -s).
	if got := complete("cert", "-s", "db-prod:"); !reflect.DeepEqual(got, []string{"db-prod:ubuntu", "db-prod:root"}) && !reflect.DeepEqual(got, []string{"db-prod:root", "db-prod:ubuntu"}) {
		t.Fatalf("server:account: %v", got)
	}
	if got := complete("cert", "-s", "db-prod:r"); !reflect.DeepEqual(got, []string{"db-prod:root"}) {
		t.Fatalf("account prefix: %v", got)
	}
	cs := Complete(testTree(), []string{"cert", "-s", "db-prod:r"}, testData())
	if cs[0].Desc != "cần MFA" {
		t.Fatalf("sensitive accounts are annotated: %+v", cs)
	}
	// An exact server name also offers its server:account forms.
	if got := complete("cert", "-s", "sshd-1"); !reflect.DeepEqual(got, []string{"sshd-1", "sshd-1:deploy"}) {
		t.Fatalf("exact name: %v", got)
	}
	// --server=<value> form.
	if got := complete("cert", "--server=sshd"); !reflect.DeepEqual(got, []string{"--server=sshd-1"}) {
		t.Fatalf("--flag=value: %v", got)
	}
	// account@ -> servers that grant that account, as account@server.
	if got := complete("ssh", "deploy@"); !reflect.DeepEqual(got, []string{"deploy@sshd-1", "deploy@web.eu"}) {
		t.Fatalf("account@: %v", got)
	}
	if got := complete("ssh", "root@"); !reflect.DeepEqual(got, []string{"root@db-prod"}) {
		t.Fatalf("root@: %v", got)
	}
	if got := complete("ssh", "deploy@w"); !reflect.DeepEqual(got, []string{"deploy@web.eu"}) {
		t.Fatalf("account@prefix: %v", got)
	}
	// ssh also understands server:account.
	if got := complete("ssh", "sshd-1:"); !reflect.DeepEqual(got, []string{"sshd-1:deploy"}) {
		t.Fatalf("ssh server:account: %v", got)
	}
}

func TestCompleteNestedGroupAndEnums(t *testing.T) {
	if got := complete("group", "items", "--status", ""); !reflect.DeepEqual(got, []string{"pending", "active", "revoked"}) {
		t.Fatalf("enum: %v", got)
	}
	if got := complete("group", "sub", "add", "--env", "p"); !reflect.DeepEqual(got, []string{"prod"}) {
		t.Fatalf("enum prefix: %v", got)
	}
	if got := complete("group", "sub", "add", "--server", "web"); !reflect.DeepEqual(got, []string{"web.eu"}) {
		t.Fatalf("flag value from the user's server cache: %v", got)
	}
}

func TestCompleteIsSafeWithoutData(t *testing.T) {
	d := CompleteData{} // no cache
	for _, args := range [][]string{{"ssh", ""}, {"group", "items", "show", ""}, {"cert", "-s", "x:"}, {"ssh", "a@"}} {
		if got := Complete(testTree(), args, d); len(got) != 0 {
			t.Errorf("%v: %v", args, got)
		}
	}
	if got := Complete(testTree(), nil, d); len(got) == 0 {
		t.Fatal("no words at all: list commands")
	}
	if got := Complete(testTree(), []string{"nonexistent", ""}, d); got != nil {
		t.Fatalf("unknown command: %v", got)
	}
}

func TestCompleteNextWordMarker(t *testing.T) {
	// PowerShell cannot pass an empty argument: --next means "start a new word".
	a := values(Complete(testTree(), []string{NextWordMarker, "group"}, testData()))
	b := values(Complete(testTree(), []string{"group", ""}, testData()))
	if !reflect.DeepEqual(a, b) || len(a) == 0 {
		t.Fatalf("%v vs %v", a, b)
	}
	if got := values(Complete(testTree(), []string{NextWordMarker}, testData())); !reflect.DeepEqual(got, complete("")) {
		t.Fatalf("marker alone: %v", got)
	}
}

func TestCompleteSanitizesDescriptions(t *testing.T) {
	d := testData()
	d.Servers = []api.MyServer{{Name: "x", Hostname: "h", Env: "dev", Description: "bad\tdesc\x1b[2J\nline2", Accounts: []api.MyAccount{acc("u")}},
		{Name: "bad\nname", Hostname: "h"}}
	cs := Complete(testTree(), []string{"ssh", ""}, d)
	if len(cs) != 1 || cs[0].Value != "x" {
		t.Fatalf("invalid server names are never suggested: %+v", cs)
	}
	if strings.ContainsAny(cs[0].Desc, "\t\n\x1b") {
		t.Fatalf("description must be one clean line (the protocol is TAB-separated): %q", cs[0].Desc)
	}
}

func TestCompleteShellArg(t *testing.T) {
	if got := complete("completion", ""); !reflect.DeepEqual(got, []string{"bash", "zsh", "fish", "powershell"}) {
		t.Fatalf("%v", got)
	}
}

// A hostile account name from the CA must never be offered as a
// server:account candidate (the shell completion script does not escape it).
func TestCompleteServerAccountRejectsUnsafeAccount(t *testing.T) {
	servers := []api.MyServer{{Name: "sshd-1", Hostname: "10.0.0.5", Port: 22, Env: "dev", Accounts: []api.MyAccount{
		acc("deploy"), acc("x;touch${IFS}/tmp/pwn"), acc("a$(id)"), acc("b`id`"),
	}}}
	d := CompleteData{Servers: servers, Now: testNow}
	for _, args := range [][]string{{"ssh", "sshd-1:"}, {"cert", "-s", "sshd-1:"}} {
		got := values(Complete(testTree(), args, d))
		if !reflect.DeepEqual(got, []string{"sshd-1:deploy"}) {
			t.Fatalf("%v: %q (unsafe account must be filtered)", args, got)
		}
	}
}
