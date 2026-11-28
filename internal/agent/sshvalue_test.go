package agent

import (
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
)

// I-1: ssh (8.4 and later) expands ${VAR} in UserKnownHostsFile, RevokedHostKeys,
// IdentityFile, CertificateFile and IdentityAgent. A path with '$' is refused
// everywhere sshtrust writes one, not only for the agent socket.
func TestSSHValueRefusesDollar(t *testing.T) {
	for _, p := range []string{"/h/${HOME}/known_hosts", "/h/$HOME/krl", "/h/a\"b", "/h/a\nb"} {
		if _, err := sshValue(p); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
	// Spaces and '%' are quoted or escaped, not refused.
	if v, err := sshValue("/h/my dir/100%/known_hosts"); err != nil || v != `"/h/my dir/100%%/known_hosts"` {
		t.Fatalf("quoting changed: %q %v", v, err)
	}
}

func TestSSHArgsAndConfigRefuseDollarPaths(t *testing.T) {
	srv := goodServer()
	base := SSHParams{Server: srv, Account: "ubuntu", KeyPath: "/h/id", CertPath: "/h/c-cert.pub"}
	cases := map[string]func(p *SSHParams){
		"KnownHosts":      func(p *SSHParams) { p.KnownHosts = "/h/${X}/known_hosts" },
		"RevokedHostKeys": func(p *SSHParams) { p.RevokedHostKeys = "/h/$X/krl" },
		"KeyPath":         func(p *SSHParams) { p.KeyPath = "/h/$X/id" },
		"CertPath":        func(p *SSHParams) { p.CertPath = "/h/$X-cert.pub" },
		"AgentSock":       func(p *SSHParams) { p.AgentSock = "/tmp/${HOME}/agent" },
	}
	for name, set := range cases {
		p := base
		set(&p)
		if _, err := SSHArgs(p); err == nil {
			t.Errorf("%s: SSHArgs accepted '$'", name)
		}
	}
	out := SSHConfigParams{Servers: []api.MyServer{srv}, Dir: "/h/.sshtrust", KeyPath: "/h/id", Now: testNow}
	out.RevokedHostKeys = "/h/$X/krl"
	if _, _, err := RenderSSHConfig(out); err == nil {
		t.Error("RenderSSHConfig accepted '$' in RevokedHostKeys")
	}
	if _, err := IncludeLine("/h/$X/ssh_config"); err == nil {
		t.Error("IncludeLine accepted '$'")
	}
}

// The ssh_config header says when the KRL was last refreshed, only when there
// is a KRL to pass.
func TestRenderSSHConfigKRLNote(t *testing.T) {
	srv := goodServer()
	with, _, err := RenderSSHConfig(SSHConfigParams{Servers: []api.MyServer{srv}, Dir: "/h/.sshtrust", KeyPath: "/h/id",
		RevokedHostKeys: "/h/.sshtrust/host_krl", Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(with, "# KRL của Host CA (RevokedHostKeys) chỉ mới bằng lần chạy sshtrust gần nhất") {
		t.Fatalf("note missing:\n%s", with)
	}
	without, _, err := RenderSSHConfig(SSHConfigParams{Servers: []api.MyServer{srv}, Dir: "/h/.sshtrust", KeyPath: "/h/id", Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(without, "KRL của Host CA") {
		t.Fatalf("note without a KRL:\n%s", without)
	}
}
