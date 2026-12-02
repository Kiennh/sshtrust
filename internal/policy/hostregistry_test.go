package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Host certificates from the server registry (policy.host_allow): a node may
// obtain a certificate for exactly the hostname of the server whose
// node_client is its azp.

func regCfg(allow ...string) *Config {
	c := &Config{HostAllow: allow}
	c.Defaults()
	return c
}

func regSrv(id, name, host, client, sub string) *registry.Server {
	return &registry.Server{ID: id, Name: name, Hostname: host, NodeClient: client, NodeClientSub: sub}
}

func regServers() []*registry.Server {
	return []*registry.Server{
		regSrv("1", "db1", "db1.prod.evg.internal", "node-db1", "sa-node-db1"), // pinned
		regSrv("2", "db2", "db2.prod.evg.internal", "node-db2", ""),            // attached by hand
		regSrv("3", "ads3", "ads3", "node-ads3", "sa-node-ads3"),               // single-label name
		regSrv("4", "web", "web.dmz.example.com", "node-web", ""),              // outside host_allow
		regSrv("5", "nonode", "nonode.prod.evg.internal", "", ""),              // no node
		regSrv("6", "bad", "", "node-bad", ""),                                 // corrupt row
	}
}

func TestDecideHostRegistryAllowed(t *testing.T) {
	c := regCfg("*.prod.evg.internal", "ads3")
	for _, tc := range []struct {
		client string
		req    []string
		want   string
		pinned bool
		server string
	}{
		{"node-db1", []string{"DB1.prod.evg.internal.", "db1.prod.evg.internal"}, "db1.prod.evg.internal", true, "db1"},
		{"node-db2", []string{"db2.prod.evg.internal"}, "db2.prod.evg.internal", false, "db2"},
		{"node-ads3", []string{"ADS3"}, "ads3", true, "ads3"},
	} {
		d, err := c.DecideHostWith(node(tc.client), tc.req, regServers())
		if err != nil {
			t.Fatalf("%s: %v", tc.client, err)
		}
		if len(d.Hostnames) != 1 || d.Hostnames[0] != tc.want || d.Source != SourceServerRegistry ||
			d.Server != tc.server || d.SubjectPinned != tc.pinned || d.TTL != DefaultHostTTL {
			t.Errorf("%s: %+v", tc.client, d)
		}
	}
}

func TestDecideHostRegistryDenied(t *testing.T) {
	c := regCfg("*.prod.evg.internal", "ads3")
	svs := regServers()
	impostor := &authn.Identity{Subject: "human-1", PreferredUsername: "service-account-node-db1", AuthorizedParty: "node-db1"}
	human := &authn.Identity{Subject: "u1", PreferredUsername: "kien", AuthorizedParty: "node-db1"}
	cases := []struct {
		name string
		id   *authn.Identity
		req  []string
		svs  []*registry.Server
		want error
	}{
		{"human token via node client", human, []string{"db1.prod.evg.internal"}, svs, ErrNotNodeIdentity},
		{"nil identity", nil, []string{"db1.prod.evg.internal"}, svs, ErrNotNodeIdentity},
		{"node A asks for server B's hostname", node("node-db1"), []string{"db2.prod.evg.internal"}, svs, ErrHostNotAllowed},
		{"own hostname plus another", node("node-db1"), []string{"db1.prod.evg.internal", "db2.prod.evg.internal"}, svs, ErrHostNotAllowed},
		{"own hostname plus a short alias", node("node-db1"), []string{"db1.prod.evg.internal", "db1"}, svs, ErrHostNotAllowed},
		{"hostname of a server without node", node("node-db1"), []string{"nonode.prod.evg.internal"}, svs, ErrHostNotAllowed},
		{"wildcard request", node("node-db1"), []string{"*.prod.evg.internal"}, svs, ErrBadHostname},
		{"no hostnames", node("node-db1"), nil, svs, ErrNoHostnames},
		{"server hostname outside host_allow", node("node-web"), []string{"web.dmz.example.com"}, svs, ErrServerHostNotAllowed},
		{"server hostname empty", node("node-bad"), []string{"x.prod.evg.internal"}, svs, ErrServerHostname},
		{"sub differs from the pinned one", impostor, []string{"db1.prod.evg.internal"}, svs, ErrNodeSubject},
		{"client bound to no server, no policy.hosts", node("node-other"), []string{"db1.prod.evg.internal"}, svs, ErrUnknownNode},
		{"server deleted", node("node-db1"), []string{"db1.prod.evg.internal"}, svs[1:], ErrUnknownNode},
		{"node_client moved to another client", node("node-db1"), []string{"db1.prod.evg.internal"},
			[]*registry.Server{regSrv("1", "db1", "db1.prod.evg.internal", "node-db1-new", "")}, ErrUnknownNode},
		{"hostname shared with a server of another node", node("node-db2"), []string{"db2.prod.evg.internal"},
			append(regServers(), regSrv("7", "db2-copy", "DB2.prod.evg.internal", "node-x", "")), ErrServerHostShared},
		{"duplicate node_client rows", node("node-db2"), []string{"db2.prod.evg.internal"},
			append(regServers(), regSrv("8", "db2-dup", "db2.prod.evg.internal", "node-db2", "")), ErrServerHostShared},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := c.DecideHostWith(tc.id, tc.req, tc.svs)
			if !errors.Is(err, tc.want) || d != nil {
				t.Fatalf("want %v, got %v (%+v)", tc.want, err, d)
			}
		})
	}
	// Registry path off: fail closed, whatever the server says.
	off := regCfg()
	if _, err := off.DecideHostWith(node("node-db1"), []string{"db1.prod.evg.internal"}, svs); !errors.Is(err, ErrHostAllowOff) {
		t.Fatalf("host_allow empty: %v", err)
	}
}

// A server sharing a hostname with a server that has no node is fine (one
// machine, several ports): only another node makes ownership ambiguous.
func TestDecideHostRegistrySharedWithoutNode(t *testing.T) {
	c := regCfg("*.prod.evg.internal")
	svs := append(regServers(), regSrv("9", "db1-alt-port", "db1.prod.evg.internal", "", ""))
	if _, err := c.DecideHostWith(node("node-db1"), []string{"db1.prod.evg.internal"}, svs); err != nil {
		t.Fatal(err)
	}
}

// Denials carry their source for the audit record.
func TestDecideHostRegistryErrorSource(t *testing.T) {
	c := regCfg("*.prod.evg.internal")
	_, err := c.DecideHostWith(node("node-db1"), []string{"db2.prod.evg.internal"}, regServers())
	var he *HostError
	if !errors.As(err, &he) || he.Source != SourceServerRegistry || he.Server != "db1" || !he.SubjectPinned {
		t.Fatalf("%#v", err)
	}
	if !strings.Contains(err.Error(), "db2.prod.evg.internal") {
		t.Errorf("message should name the refused hostname: %v", err)
	}
	_, err = hostCfg().DecideHost(node("sshtrust-node-dev"), []string{"db1.prod.evg.internal"})
	if !errors.As(err, &he) || he.Source != SourcePolicyHosts || he.Server != "" || he.SubjectPinned {
		t.Fatalf("%#v", err)
	}
}

// policy.hosts and the registry are two sources; each must accept the whole
// request on its own. Names are never combined across them.
func TestDecideHostSourcesUnion(t *testing.T) {
	c := regCfg("*.prod.evg.internal")
	c.Hosts = []HostRule{{Client: "node-db1", Subject: "sa-node-db1", Hostnames: []string{"*.static.evg.internal"}}}
	svs := regServers()
	id := node("node-db1")

	d, err := c.DecideHostWith(id, []string{"a.static.evg.internal", "b.static.evg.internal"}, svs)
	if err != nil || d.Source != SourcePolicyHosts || len(d.Hostnames) != 2 || !d.SubjectPinned || d.Server != "" {
		t.Fatalf("static: %+v %v", d, err)
	}
	d, err = c.DecideHostWith(id, []string{"db1.prod.evg.internal"}, svs)
	if err != nil || d.Source != SourceServerRegistry || d.Server != "db1" {
		t.Fatalf("registry: %+v %v", d, err)
	}
	if _, err := c.DecideHostWith(id, []string{"db1.prod.evg.internal", "a.static.evg.internal"}, svs); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("mixed sources must be refused: %v", err)
	}
	// Static rule alone keeps working when the registry path is off, and its
	// own refusal (not "host_allow off") is reported.
	c.HostAllow = nil
	if _, err := c.DecideHostWith(id, []string{"a.static.evg.internal"}, svs); err != nil {
		t.Fatal(err)
	}
	var he *HostError
	if _, err := c.DecideHostWith(id, []string{"db1.prod.evg.internal"}, svs); !errors.Is(err, ErrHostNotAllowed) ||
		!errors.As(err, &he) || he.Source != SourcePolicyHosts {
		t.Fatalf("static refusal expected: %v", err)
	}
	// A static rule pinned to another sub does not open the registry path
	// for an impostor, and the registry pin is checked on its own.
	c.HostAllow = []string{"*.prod.evg.internal"}
	impostor := &authn.Identity{Subject: "evil", PreferredUsername: "service-account-node-db1", AuthorizedParty: "node-db1"}
	if _, err := c.DecideHostWith(impostor, []string{"db1.prod.evg.internal"}, svs); !errors.Is(err, ErrNodeSubject) {
		t.Fatalf("impostor: %v", err)
	}
}

func TestValidateHostAllow(t *testing.T) {
	for _, p := range []string{"ads3", "ADS3", "localhost", "*.dev.evg.internal", "db?.prod.evg.internal", "10.0.0.5", "::1", "10.0.*.*"} {
		c := regCfg(p)
		if err := c.Validate(); err != nil {
			t.Errorf("%q should be valid: %v", p, err)
		}
	}
	for _, p := range []string{"", "*", "*.*", "*.internal", "ads3.", "a b", "evg..internal", "-x.evg.internal", "[", "a/b.evg.internal", "0:0::1"} {
		c := regCfg(p)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "policy.host_allow[0]") {
			t.Errorf("%q should be refused, got %v", p, err)
		}
	}
}

func TestHostAllowWarnings(t *testing.T) {
	broad := regCfg("*.evg.internal", "*.prod.evg.internal", "ads3")
	w := broad.HostWarnings()
	if len(w) != 1 || !strings.Contains(w[0], `"*.evg.internal"`) {
		t.Fatalf("warnings %v", w)
	}
	if w := regCfg("*.prod.evg.internal", "localhost").HostWarnings(); len(w) != 0 {
		t.Fatalf("no warning expected: %v", w)
	}
}

func TestCheckServerHostname(t *testing.T) {
	if err := regCfg().CheckServerHostname("anything.example.com"); err != nil {
		t.Fatalf("host_allow off: %v", err)
	}
	c := regCfg("*.prod.evg.internal", "ads3")
	for _, h := range []string{"db1.prod.evg.internal", "ADS3"} {
		if err := c.CheckServerHostname(h); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	for _, h := range []string{"db1.dev.evg.internal", "a.db1.prod.evg.internal", "ads4", "10.0.0.5"} {
		if err := c.CheckServerHostname(h); !errors.Is(err, ErrServerHostNotAllowed) {
			t.Errorf("%s: %v", h, err)
		}
	}
	if err := c.CheckServerHostname(""); !errors.Is(err, ErrServerHostname) {
		t.Errorf("empty: %v", err)
	}
}

func TestNodeOwnsServer(t *testing.T) {
	pinned := regSrv("1", "db1", "db1", "node-db1", "sa-node-db1")
	open := regSrv("2", "db2", "db2", "node-db2", "")
	for _, tc := range []struct {
		id   *authn.Identity
		sv   *registry.Server
		want bool
	}{
		{node("node-db1"), pinned, true},
		{&authn.Identity{Subject: "evil", AuthorizedParty: "node-db1"}, pinned, false},
		{node("node-db2"), open, true},
		{&authn.Identity{Subject: "any", AuthorizedParty: "node-db2"}, open, true},
		{node("node-db1"), open, false},
		{node(""), regSrv("3", "x", "x", "", ""), false},
		{nil, pinned, false},
		{node("node-db1"), nil, false},
	} {
		if got := NodeOwnsServer(tc.id, tc.sv); got != tc.want {
			t.Errorf("NodeOwnsServer(%+v, %+v) = %v", tc.id, tc.sv, got)
		}
	}
}

// M1: a subject pinned by policy.hosts for a client also binds the registry
// path, even when the server row itself is not pinned (attached by hand).
func TestDecideHostRegistryHonoursStaticSubject(t *testing.T) {
	c := regCfg("*.prod.evg.internal")
	c.Hosts = []HostRule{{Client: "node-db2", Subject: "sa-real", Hostnames: []string{"db2.static.evg.internal"}}}
	svs := regServers() // db2: node-db2, NodeClientSub ""
	impostor := &authn.Identity{Subject: "human-1", PreferredUsername: "service-account-node-db2", AuthorizedParty: "node-db2"}
	_, err := c.DecideHostWith(impostor, []string{"db2.prod.evg.internal"}, svs)
	var he *HostError
	if !errors.Is(err, ErrNodeSubject) || !errors.As(err, &he) || he.Source != SourceServerRegistry || !he.SubjectPinned {
		t.Fatalf("impostor: %#v", err)
	}
	real := &authn.Identity{Subject: "sa-real", PreferredUsername: "service-account-node-db2", AuthorizedParty: "node-db2"}
	d, err := c.DecideHostWith(real, []string{"db2.prod.evg.internal"}, svs)
	if err != nil || d.Source != SourceServerRegistry || !d.SubjectPinned {
		t.Fatalf("pinned node: %+v %v", d, err)
	}
}

// L1: a registry hostname inside another client's policy.hosts patterns is
// ambiguous and refused; the client's own static rule does not count.
func TestDecideHostRegistryOverlapsOtherStaticRule(t *testing.T) {
	c := regCfg("*.prod.evg.internal")
	c.Hosts = []HostRule{{Client: "node-legacy", Subject: "sa-legacy", Hostnames: []string{"db?.prod.evg.internal"}}}
	if _, err := c.DecideHostWith(node("node-db1"), []string{"db1.prod.evg.internal"}, regServers()); !errors.Is(err, ErrServerHostShared) {
		t.Fatalf("overlap with another client's rule: %v", err)
	}
	c.Hosts = []HostRule{{Client: "node-db1", Subject: "sa-node-db1", Hostnames: []string{"db?.prod.evg.internal"}}}
	if _, err := c.DecideHostWith(node("node-db1"), []string{"db1.prod.evg.internal"}, regServers()); err != nil {
		t.Fatalf("own static rule: %v", err)
	}
}

func TestHostnameConflict(t *testing.T) {
	svs := []*registry.Server{
		regSrv("1", "db1", "db1.prod.evg.internal", "node-db1", ""),
		regSrv("2", "box", "box.prod.evg.internal", "", ""),
		regSrv("3", "legacy", " Weird Host ", "", ""),
	}
	for _, tc := range []struct {
		name string
		sv   *registry.Server
		want string
	}{
		{"node server onto a node server", regSrv("9", "x", "DB1.prod.evg.internal.", "node-x", ""), "db1"},
		{"plain server onto a node server", regSrv("9", "x", "db1.prod.evg.internal", "", ""), "db1"},
		{"node server onto a plain server", regSrv("9", "x", "box.prod.evg.internal", "node-x", ""), "box"},
		{"plain onto plain", regSrv("9", "x", "box.prod.evg.internal", "", ""), ""},
		{"itself", regSrv("1", "db1", "db1.prod.evg.internal", "node-db1-new", ""), ""},
		{"distinct", regSrv("9", "x", "db2.prod.evg.internal", "node-x", ""), ""},
		{"invalid legacy value compared raw", regSrv("9", "x", "weird host", "node-x", ""), "legacy"},
	} {
		got := HostnameConflict(tc.sv, svs)
		if (got == nil && tc.want != "") || (got != nil && got.Name != tc.want) {
			t.Errorf("%s: got %+v", tc.name, got)
		}
	}
}

// L7: HostError.ServerOwned is true only when the token was verified against
// the server (client and pinned sub) before the refusal, so the wire response
// names the server only to its own node. host_allow_off is checked first yet
// still records it; the identity refusals and a stale token never do.
func TestHostErrorServerOwned(t *testing.T) {
	servers := regServers() // db1 pinned to sa-node-db1
	wrong := &authn.Identity{Subject: "evil", PreferredUsername: "service-account-node-db1", AuthorizedParty: "node-db1"}
	for _, tc := range []struct {
		name  string
		cfg   *Config
		id    *authn.Identity
		hosts []string
		want  error
		owned bool
	}{
		{"owner, registry off", regCfg(), node("node-db1"), []string{"db1.prod.evg.internal"}, ErrHostAllowOff, true},
		{"wrong sub, registry off", regCfg(), wrong, []string{"db1.prod.evg.internal"}, ErrHostAllowOff, false},
		{"wrong sub", regCfg("*.prod.evg.internal"), wrong, []string{"db1.prod.evg.internal"}, ErrNodeSubject, false},
		{"owner, hostname outside host_allow", regCfg("*.other.internal"), node("node-db1"), []string{"db1.prod.evg.internal"}, ErrServerHostNotAllowed, true},
		{"wrong sub, hostname outside host_allow", regCfg("*.other.internal"), wrong, []string{"db1.prod.evg.internal"}, ErrNodeSubject, false},
	} {
		_, err := tc.cfg.DecideHostWith(tc.id, tc.hosts, servers)
		var he *HostError
		if !errors.Is(err, tc.want) || !errors.As(err, &he) || he.Server != "db1" || he.ServerOwned != tc.owned {
			t.Errorf("%s: %#v, want %v owned=%v", tc.name, err, tc.want, tc.owned)
		}
	}
}
