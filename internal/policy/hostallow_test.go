package policy

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Effective host_allow = config ∪ admin patterns (API 0.8.0).

func TestNormalizeHostAllowPattern(t *testing.T) {
	for in, want := range map[string]string{
		"*.prod.evg.internal":     "*.prod.evg.internal",
		"  *.PROD.evg.Internal. ": "*.prod.evg.internal",
		"ADS3":                    "ads3",
		"db1.prod.evg.internal.":  "db1.prod.evg.internal",
		"10.0.0.5":                "10.0.0.5",
		"2001:DB8:0:0::1":         "2001:db8::1",
		"db?.prod.evg.internal":   "db?.prod.evg.internal",
		"*.evg.internal":          "*.evg.internal", // broad: warned, not refused
	} {
		got, err := NormalizeHostAllowPattern(in)
		if err != nil || got != want {
			t.Errorf("%q: %q, %v (want %q)", in, got, err, want)
		}
		// Whatever the admin API stores, the config loader accepts too.
		if err == nil {
			if verr := validateHostAllowPattern(got); verr != nil {
				t.Errorf("%q normalised to %q rejected by config rules: %v", in, got, verr)
			}
		}
	}
	for _, in := range []string{
		"", "   ", ".", "*", "*.*", "*.internal", "*.*.internal", "a.*.*", "?.internal",
		"a b.evg.internal", "*.evg/x.internal", `*.evg\.internal`, "[.evg.internal", "*.evg\n.internal",
		"-bad.evg.internal", "bad_.evg.internal", "*.ev g.internal", "*.evg.internal;rm", "*.[^a].evg.internal",
		"*.!x.evg.internal", "db1..evg.internal", strings.Repeat("a", 254), "*." + strings.Repeat("a.", 130) + "x",
		"ạ.evg.internal", "*.ạ.evg.internal",
		// No character classes (security review M1): "[.0]" would become
		// "[/0]" in matchHost and match a label boundary.
		"db[12].prod.evg.internal", "a[.]b.evg.internal", "db].prod.evg.internal",
	} {
		if got, err := NormalizeHostAllowPattern(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestHostAllowPatternWarning(t *testing.T) {
	for p, warn := range map[string]bool{
		"*.evg.internal": true, "db?.evg.internal": true, "*.prod.evg.internal": false,
		"ads3": false, "db1.evg.internal": false, "10.0.0.5": false,
	} {
		if got := HostAllowPatternWarning(p) != ""; got != warn {
			t.Errorf("%q: warning %v", p, got)
		}
	}
	c := regCfg("*.evg.internal", "*.prod.evg.internal")
	w := strings.Join(c.HostWarnings(), "\n")
	if !strings.Contains(w, `policy.host_allow[0] "*.evg.internal" khá rộng`) || strings.Contains(w, "host_allow[1]") {
		t.Errorf("warnings: %s", w)
	}
}

func TestEffectiveHostAllow(t *testing.T) {
	got := EffectiveHostAllow([]string{"ads3", "*.Prod.evg.internal"}, []string{"*.prod.evg.internal", "*.lab.evg.internal", "ads3", ""})
	if !slices.Equal(got, []string{"ads3", "*.Prod.evg.internal", "*.lab.evg.internal"}) {
		t.Fatalf("%v", got)
	}
	if got := EffectiveHostAllow(nil, nil); got == nil || len(got) != 0 {
		t.Fatalf("empty: %#v", got)
	}
	if got := EffectiveHostAllow(nil, []string{"x.evg.internal"}); !slices.Equal(got, []string{"x.evg.internal"}) {
		t.Fatalf("admin only: %v", got)
	}
}

// DecideHostIn decides on the list it is given: config patterns and admin
// patterns count alike, an empty list is off, and c is never modified.
func TestDecideHostInEffectiveList(t *testing.T) {
	c := regCfg("ads3") // static floor
	svs := regServers()
	// db1 is outside the static list.
	if _, err := c.DecideHostIn(node("node-db1"), []string{"db1.prod.evg.internal"}, svs, c.HostAllow); !errors.Is(err, ErrServerHostNotAllowed) {
		t.Fatalf("static only: %v", err)
	}
	eff := EffectiveHostAllow(c.HostAllow, []string{"*.prod.evg.internal"})
	d, err := c.DecideHostIn(node("node-db1"), []string{"db1.prod.evg.internal"}, svs, eff)
	if err != nil || d.Source != SourceServerRegistry || d.Hostnames[0] != "db1.prod.evg.internal" {
		t.Fatalf("admin pattern: %+v %v", d, err)
	}
	// The static floor still applies with admin patterns present.
	if _, err := c.DecideHostIn(node("node-ads3"), []string{"ads3"}, svs, eff); err != nil {
		t.Fatalf("static floor: %v", err)
	}
	// Admin pattern alone (empty config) turns the path on; empty = off.
	off := regCfg()
	if _, err := off.DecideHostIn(node("node-db1"), []string{"db1.prod.evg.internal"}, svs, []string{"*.prod.evg.internal"}); err != nil {
		t.Fatalf("admin only: %v", err)
	}
	if _, err := off.DecideHostIn(node("node-db1"), []string{"db1.prod.evg.internal"}, svs, []string{}); !errors.Is(err, ErrHostAllowOff) {
		t.Fatalf("empty: %v", err)
	}
	// An admin pattern never lets a node certify another server's hostname,
	// nor a hostname outside its own server.
	wide := []string{"*.prod.evg.internal", "*.dmz.example.com"}
	if _, err := c.DecideHostIn(node("node-db1"), []string{"db2.prod.evg.internal"}, svs, wide); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("other server: %v", err)
	}
	if _, err := c.DecideHostIn(node("node-db1"), []string{"evil.prod.evg.internal"}, svs, wide); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("foreign name: %v", err)
	}
	if _, err := c.DecideHostIn(node("node-web"), []string{"web.dmz.example.com"}, svs, wide); err != nil {
		t.Fatalf("web: %v", err)
	}
	if !slices.Equal(c.HostAllow, []string{"ads3"}) {
		t.Fatalf("config mutated: %v", c.HostAllow)
	}
	// DecideHostWith keeps using the static list only.
	if _, err := c.DecideHostWith(node("node-db1"), []string{"db1.prod.evg.internal"}, svs); !errors.Is(err, ErrServerHostNotAllowed) {
		t.Fatalf("DecideHostWith: %v", err)
	}
}

// Concurrent decisions with different lists share one Config safely (go
// test -race).
func TestDecideHostInConcurrent(t *testing.T) {
	c := regCfg("ads3")
	svs := regServers()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			allow := c.HostAllow
			if i%2 == 0 {
				allow = EffectiveHostAllow(c.HostAllow, []string{"*.prod.evg.internal"})
			}
			_, err := c.DecideHostIn(node("node-db1"), []string{"db1.prod.evg.internal"}, svs, allow)
			if (i%2 == 0) != (err == nil) {
				t.Errorf("%d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func TestCheckServerHostnameIn(t *testing.T) {
	if err := CheckServerHostnameIn("anything.example.com", nil); err != nil {
		t.Fatalf("off: %v", err)
	}
	allow := []string{"ads3", "*.lab.evg.internal"}
	for _, h := range []string{"ADS3", "x.lab.evg.internal."} {
		if err := CheckServerHostnameIn(h, allow); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	if err := CheckServerHostnameIn("x.prod.evg.internal", allow); !errors.Is(err, ErrServerHostNotAllowed) {
		t.Errorf("outside: %v", err)
	}
	if err := CheckServerHostnameIn("", allow); !errors.Is(err, ErrServerHostname) {
		t.Errorf("empty: %v", err)
	}
	if !MatchHostAllow("X.Lab.evg.internal.", allow) || MatchHostAllow("a.x.lab.evg.internal", allow) || MatchHostAllow("*.lab.evg.internal", allow) {
		t.Error("MatchHostAllow")
	}
}
