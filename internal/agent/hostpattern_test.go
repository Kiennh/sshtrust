package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

func TestHostPatternOverlap(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"*.example.com", "*.example.com", true},
		{"*.example.com", "web.example.com", true},
		{"*.example.com", "10.0.0.5", false},
		{"10.0.0.5", "10.0.0.5", true},
		{"10.0.0.5", "10.0.0.6", false},
		{"*.dev.example.com", "*.prod.example.com", false},
		{"*.example.com", "*.prod.example.com", true},
		{"*.b.test", "*.example.com", false},
		{"*", "anything.test", true},
		{"a*b", "*.test", true}, // not a suffix pattern: conservative
		{"*.example.com,!bad.example.com", "bad.example.com", true},
		{"*.example.com,!web.example.com", "web.example.com", true}, // negation ignored: conservative
		{"", "*.example.com", false},
	}
	for _, c := range cases {
		_, _, got := HostPatternOverlap(c.a, c.b)
		if got != c.want {
			t.Errorf("overlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
		if _, _, rev := HostPatternOverlap(c.b, c.a); rev != got {
			t.Errorf("overlap must be symmetric for %q and %q", c.a, c.b)
		}
	}
	x, y, ok := HostPatternOverlap("10.0.0.5,*.example.com", "web.example.com")
	if !ok || x != "*.example.com" || y != "web.example.com" {
		t.Errorf("first overlapping pair: %q %q %v", x, y, ok)
	}
}

// Several CAs' groups: one header, each group under its label, its own key and
// KRL; a single unlabelled group renders exactly like RenderSSHConfig.
func TestRenderSSHConfigFleet(t *testing.T) {
	srv := api.MyServer{Name: "sshd-1", Hostname: "10.0.0.5", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "ubuntu"}}}
	p := SSHConfigParams{Servers: []api.MyServer{srv}, Dir: "/s/profiles/a", KeyPath: "/s/profiles/a/id_ecdsa", Now: time.Now()}
	single, _, err := RenderSSHConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	one, _, err := RenderSSHConfigFleet([]SSHConfigGroup{{Params: p}})
	if err != nil || one != single {
		t.Fatalf("single group must equal RenderSSHConfig:\n%s\n---\n%s", one, single)
	}
	q := p
	q.Dir, q.KeyPath, q.RevokedHostKeys = "/s/profiles/b", "/s/profiles/b/id_ecdsa", "/s/profiles/b/host_krl"
	q.Servers = []api.MyServer{{Name: "only-b", Hostname: "10.0.1.5", Port: 22, Env: "dev", Accounts: []api.MyAccount{{Account: "ubuntu"}}}}
	out, _, err := RenderSSHConfigFleet([]SSHConfigGroup{{Label: "a", Params: p}, {Label: "b", Params: q}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "# Tạo bởi") != 1 {
		t.Errorf("one header expected:\n%s", out)
	}
	ia, ib := strings.Index(out, "# CA a"), strings.Index(out, "# CA b")
	if ia < 0 || ib < ia {
		t.Fatalf("groups labelled in order:\n%s", out)
	}
	if !strings.Contains(out[ia:ib], "IdentityFile /s/profiles/a/id_ecdsa") || !strings.Contains(out[ib:], "IdentityFile /s/profiles/b/id_ecdsa") {
		t.Errorf("each group keeps its own identity:\n%s", out)
	}
	if !strings.Contains(out[ib:], "RevokedHostKeys /s/profiles/b/host_krl") || strings.Contains(out[ia:ib], "RevokedHostKeys") {
		t.Errorf("each group keeps its own KRL:\n%s", out)
	}
}
