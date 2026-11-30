package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// twoCAs builds two CAs (two httptest servers, each with its own user and Host
// CA) that share one state root, as profiles "a" and "b". Their host_pattern
// differ: "*.example.com,10.0.0.5,10.0.0.6" for a (the harness default) and
// "*.b.test" for b. Both users are enrolled. "sshd-1" exists on both CAs with
// different hosts; "web.eu" and "only-b" are on one CA each.
func twoCAs(t *testing.T) (root string, a, b *testEnv) {
	t.Helper()
	root = t.TempDir()
	a = newTestEnvIn(t, root, "a", nil)
	b = newTestEnvIn(t, root, "b", nil)
	a.seed()
	a.enrollApproved()
	b.enrollApproved()
	b.addGrant(b.addServer("sshd-1", "sshd1.b.test", 22, "dev", "ubuntu"), "ubuntu", "kien", nil)
	only := b.addServer("only-b", "onlyb.b.test", 22, "dev", "ubuntu")
	b.addGrant(only, "ubuntu", "kien", nil)
	setPattern(t, b, "*.b.test")
	return root, a, b
}

// setPattern makes the CA's cached discovery publish pattern.
func setPattern(t *testing.T, e *testEnv, pattern string) {
	t.Helper()
	if err := agent.SaveDiscoveryCache(e.a.dir, &agent.DiscoveryCache{CAURL: e.a.cfg.CAURL, FetchedAt: time.Now(),
		ClientDiscovery: agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: pattern}}); err != nil {
		t.Fatal(err)
	}
}

// fleetOf makes a's app the root of a command over both CAs (or the given ones).
func fleetOf(a *testEnv, apps ...*testEnv) {
	list := []*app{}
	var pf profileFile
	for _, e := range apps {
		list = append(list, e.a)
		pf.Profiles = append(pf.Profiles, profile{Name: e.a.name, CAURL: e.a.cfg.CAURL})
	}
	for _, m := range list {
		m.setPeers(&pf)
	}
	a.a.fleet = list
}

func TestFleetServersMergesCAs(t *testing.T) {
	_, a, b := twoCAs(t)
	fleetOf(a, a, b)
	if code := a.exec("servers"); code != 0 {
		t.Fatalf("servers: exit %d: %s", code, a.errw)
	}
	out := a.out.String()
	for _, want := range []string{"CA", "sshd-1", "only-b", "web.eu"} {
		if !strings.Contains(out, want) {
			t.Errorf("merged table lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "\nb ") || !strings.Contains(out, "\na ") {
		t.Errorf("each row must name its CA:\n%s", out)
	}
	a.reset()
	if code := a.exec("servers", "--json"); code != 0 {
		t.Fatalf("servers --json: exit %d", code)
	}
	if !strings.Contains(a.out.String(), `"ca": "b"`) || !strings.Contains(a.out.String(), `"ca": "a"`) {
		t.Errorf("JSON must carry the CA of every server:\n%s", a.out.String())
	}
}

func TestFleetDuplicateNameNeedsCA(t *testing.T) {
	_, a, b := twoCAs(t)
	fleetOf(a, a, b)
	if code := a.exec("ssh", "sshd-1"); code == 0 {
		t.Fatal("a name listed by two CAs must not pick one silently")
	}
	msg := a.errw.String()
	if !strings.Contains(msg, "sshd-1 (a)") || !strings.Contains(msg, "sshd-1 (b)") || !strings.Contains(msg, "--ca") {
		t.Errorf("the error must list both CAs and the flag: %s", msg)
	}
	if a.execed || b.execed {
		t.Fatal("nothing may be connected")
	}
}

func TestFleetSSHWithCASelectsItsServer(t *testing.T) {
	root, a, b := twoCAs(t)
	fleetOf(a, b) // what `--ca b` leaves: only that CA is a member
	if code := a.exec("ssh", "sshd-1"); code != 0 {
		t.Fatalf("ssh sshd-1 --ca b: exit %d: %s", code, a.errw)
	}
	if !b.execed || a.execed {
		t.Fatalf("the CA b's server must be used: a=%v b=%v", a.execed, b.execed)
	}
	if _, err := os.Stat(agent.ServerCertPath(profileDir(root, "b"), "sshd-1", "ubuntu")); err != nil {
		t.Fatalf("certificate must be stored in the state of b: %v", err)
	}
	if _, err := os.Stat(agent.ServerCertPath(profileDir(root, "a"), "sshd-1", "ubuntu")); err == nil {
		t.Fatal("certificate of b stored in a's state")
	}
}

// A CA that does not answer is reported and left out; the others still work.
func TestFleetOneCADownStillListsTheOther(t *testing.T) {
	_, a, b := twoCAs(t)
	b.api.Close()
	fleetOf(a, a, b)
	if code := a.exec("servers"); code != 0 {
		t.Fatalf("servers with one CA down: exit %d: %s", code, a.errw)
	}
	if !strings.Contains(a.out.String(), "sshd-1") || strings.Contains(a.out.String(), "only-b") {
		t.Errorf("only CA a's servers expected:\n%s", a.out.String())
	}
	if !strings.Contains(a.errw.String(), "[b] lỗi") {
		t.Errorf("the failing CA must be named: %s", a.errw.String())
	}
}

// Two CAs whose host_pattern overlap: the sync refuses and names both.
func TestFleetOverlappingPatternsRefused(t *testing.T) {
	root, a, b := twoCAs(t)
	setPattern(t, b, "*.example.com")
	fleetOf(a, a, b)
	if code := a.exec("sync-config"); code == 0 {
		t.Fatal("overlapping host_pattern must be refused")
	}
	msg := a.errw.String() + a.out.String()
	if !strings.Contains(msg, "chồng nhau") || !strings.Contains(msg, "CA a (") || !strings.Contains(msg, "CA b (") {
		t.Errorf("error must name both CAs: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(root, "ssh_config")); err == nil {
		t.Fatal("ssh_config written despite the overlap")
	}
}

// The name of a server listed by two CAs gets no Host block; each CA's group
// keeps its own identity file.
func TestSyncConfigFleetSkipsSharedNames(t *testing.T) {
	root, a, b := twoCAs(t)
	a.learnHostCA(t)
	b.learnHostCA(t)
	fleetOf(a, a, b)
	if code := a.exec("sync-config"); code != 0 {
		t.Fatalf("sync-config: exit %d: %s", code, a.errw)
	}
	b2, err := os.ReadFile(filepath.Join(root, "ssh_config"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(b2)
	if strings.Contains(cfg, "Host sshd-1.sshtrust") {
		t.Error("a name shared by two CAs must not get a Host block")
	}
	if !strings.Contains(a.errw.String(), "trùng tên") {
		t.Errorf("the skipped name must be explained: %s", a.errw.String())
	}
	for _, want := range []string{"# CA a", "# CA b", "Host only-b.sshtrust", "IdentityFile " + filepath.Join(root, "profiles", "a", "id_ecdsa"), "IdentityFile " + filepath.Join(root, "profiles", "b", "id_ecdsa")} {
		if !strings.Contains(cfg, want) {
			t.Errorf("ssh_config lacks %q:\n%s", want, cfg)
		}
	}
}

// A host_pattern that overlaps another CA's stops the Host CA from being stored
// (cert keeps the certificate and warns).
func TestHostCARefusedOnOverlap(t *testing.T) {
	root, a, b := twoCAs(t)
	setPattern(t, b, "*.example.com")
	a.a.setPeers(&profileFile{Profiles: []profile{{Name: "a", CAURL: a.api.URL}, {Name: "b", CAURL: b.api.URL}}})
	a.a.home = root
	if err := a.a.hostPatternClash(); err == nil || !strings.Contains(err.Error(), "b") {
		t.Fatalf("clash expected naming b: %v", err)
	}
	a.reset()
	if code := a.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("cert must still work, only the Host CA is refused: exit %d: %s", code, a.errw)
	}
	if !strings.Contains(a.errw.String(), "không lưu được Host CA") {
		t.Errorf("the refusal must be said: %s", a.errw.String())
	}
	if _, err := os.Stat(filepath.Join(profileDir(root, "a"), "known_hosts")); err == nil {
		t.Fatal("known_hosts written for an overlapping pattern")
	}
}
