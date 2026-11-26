package agent

import (
	"reflect"
	"strings"
	"testing"
)

func testTree() *CmdSpec {
	return &CmdSpec{Subs: []CmdSpec{
		{Name: "ssh", Desc: "ssh", Args: []ArgKind{ArgTarget}, Flags: []FlagSpec{{Name: "print", Desc: "p"}}},
		{Name: "servers", Desc: "list", Args: []ArgKind{ArgServer}, Flags: []FlagSpec{{Name: "json"}, {Name: "refresh"}}},
		{Name: "cert", Desc: "cert", Flags: []FlagSpec{
			{Name: "server", Short: "s", Takes: true, Value: ArgServerAccount, Multi: true},
			{Name: "principal", Short: "p", Takes: true, Multi: true}}},
		{Name: "login", Desc: "login", Flags: []FlagSpec{{Name: "device"}}},
		{Name: "completion", Desc: "completion", Args: []ArgKind{ArgShell}},
		{Name: "hidden", Hidden: true},
		{Name: "admin", Desc: "admin", Subs: []CmdSpec{
			{Name: "devices", Desc: "devices", Flags: []FlagSpec{{Name: "status", Takes: true, Enum: []string{"pending", "active", "revoked"}}},
				Subs: []CmdSpec{{Name: "approve", Desc: "approve", Args: []ArgKind{ArgDevicePending}}, {Name: "revoke", Desc: "revoke", Args: []ArgKind{ArgDeviceActive}}}},
			{Name: "accounts", Desc: "accounts", Subs: []CmdSpec{{Name: "rm", Desc: "rm", Args: []ArgKind{ArgAdminServer, ArgAdminAccount}}}},
			{Name: "grant", Desc: "grant", Subs: []CmdSpec{{Name: "add", Desc: "add", Flags: []FlagSpec{
				{Name: "server", Takes: true, Value: ArgAdminServer}, {Name: "account", Takes: true, Value: ArgAdminAccount},
				{Name: "user", Takes: true, Value: ArgUsername}, {Name: "env", Takes: true, Enum: []string{"dev", "prod"}}}},
				{Name: "rm", Desc: "rm", Args: []ArgKind{ArgGrantID}}}},
		}},
	}}
}

func TestParseArgs(t *testing.T) {
	cert := testTree().sub("cert")
	p, err := ParseArgs(cert, []string{"-s", "a:b", "--server=c", "-pfoo:bar", "--principal", "x:y"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.List("server"), []string{"a:b", "c"}) || !reflect.DeepEqual(p.List("principal"), []string{"foo:bar", "x:y"}) {
		t.Fatalf("flags: %+v", p.Flags)
	}
	// Flags may follow positionals; "--" passes the rest through untouched.
	ssh := testTree().sub("ssh")
	p, err = ParseArgs(ssh, []string{"root@sshd-1", "--print", "--", "-L", "1:h:2", "--print", "uptime"})
	if err != nil || p.Pos[0] != "root@sshd-1" || !p.Bool("print") || !reflect.DeepEqual(p.Rest, []string{"-L", "1:h:2", "--print", "uptime"}) {
		t.Fatalf("ssh parse: %+v %v", p, err)
	}
	if p, err := ParseArgs(ssh, []string{"--print", "srv"}); err != nil || p.Pos[0] != "srv" {
		t.Fatalf("flag before positional: %+v %v", p, err)
	}
	// Single-dash long flag (old std-flag habit: -device).
	login := testTree().sub("login")
	if p, err := ParseArgs(login, []string{"-device"}); err != nil || !p.Bool("device") {
		t.Fatalf("-device: %+v %v", p, err)
	}
	if p, _ := ParseArgs(login, []string{"--device=false"}); p.Bool("device") {
		t.Fatal("--device=false")
	}
	if p, _ := ParseArgs(login, []string{"-h"}); !p.Help {
		t.Fatal("-h")
	}
}

func TestParseArgsErrors(t *testing.T) {
	tree := testTree()
	cases := []struct {
		cmd  string
		args []string
		want string
	}{
		{"cert", []string{"--bogus"}, "cờ không hợp lệ"},
		{"cert", []string{"-s"}, "cần một giá trị"},
		{"login", []string{"--device=maybe"}, "không nhận giá trị"},
		{"login", []string{"extra"}, "thừa đối số"},
		{"ssh", []string{"a", "b"}, "thừa đối số"},
		{"devices", nil, ""},
	}
	for _, c := range cases {
		spec := tree.sub(c.cmd)
		if spec == nil {
			continue
		}
		_, err := ParseArgs(spec, c.args)
		if c.want == "" {
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %v: err = %v, want %q", c.cmd, c.args, err, c.want)
		}
	}
	// A repeated single-valued flag is rejected.
	dev := tree.sub("admin").sub("devices")
	if _, err := ParseArgs(dev, []string{"--status", "pending", "--status", "active"}); err == nil {
		t.Fatal("non-repeatable flag given twice")
	}
	// Terminal escapes in a bad flag are not echoed raw.
	if _, err := ParseArgs(dev, []string{"--\x1b[31mx"}); err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("error must be sanitized: %v", err)
	}
}

func TestResolve(t *testing.T) {
	tree := testTree()
	spec, path, rest, ok := Resolve(tree, []string{"admin", "devices", "approve", "abc", "--x"})
	if !ok || spec.Name != "approve" || !reflect.DeepEqual(path, []string{"admin", "devices", "approve"}) || !reflect.DeepEqual(rest, []string{"abc", "--x"}) {
		t.Fatalf("%v %v %v %v", spec.Name, path, rest, ok)
	}
	if _, _, _, ok := Resolve(tree, []string{"nope"}); ok {
		t.Fatal("unknown command")
	}
	if spec, _, rest, _ := Resolve(tree, []string{"servers", "approve"}); spec.Name != "servers" || len(rest) != 1 {
		t.Fatal("a word that is not a subcommand stays a positional")
	}
}

func TestHelpText(t *testing.T) {
	tree := testTree()
	h := HelpText("sshtrust", tree.sub("cert"), []string{"cert"})
	for _, want := range []string{"Dùng: sshtrust cert", "-s, --server", "-p, --principal", "lặp lại được"} {
		if !strings.Contains(h, want) {
			t.Errorf("help missing %q:\n%s", want, h)
		}
	}
	top := HelpText("sshtrust", tree, nil)
	if strings.Contains(top, "hidden") {
		t.Fatal("hidden commands must not be listed")
	}
}
