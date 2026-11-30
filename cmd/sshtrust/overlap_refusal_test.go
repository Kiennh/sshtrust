package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// M1: a CA that starts publishing a host_pattern overlapping another CA's must
// stop the connection, and this CA's Host CA line must leave known_hosts (it was
// stored earlier, when the patterns did not overlap).
func TestOverlapAfterHostCALearnedBlocksAndRemovesLine(t *testing.T) {
	root, a, b := twoCAs(t)
	a.learnHostCA(t)
	kh := filepath.Join(profileDir(root, "a"), "known_hosts")
	if raw, err := os.ReadFile(kh); err != nil || !strings.Contains(string(raw), "@cert-authority") {
		t.Fatalf("precondition: a Host CA line stored: %v %q", err, raw)
	}
	setPattern(t, a, "*.b.test") // a's CA now certifies what b certifies
	a.a.setPeers(&profileFile{Profiles: []profile{{Name: "a", CAURL: a.api.URL}, {Name: "b", CAURL: b.api.URL}}})
	a.reset()
	if code := a.exec("ssh", "ubuntu@sshd-1"); code == 0 {
		t.Fatal("an overlapping host_pattern must block the connection")
	}
	if a.execed {
		t.Fatal("ssh was started despite the overlap")
	}
	if !strings.Contains(a.errw.String(), "chồng nhau") {
		t.Errorf("the refusal must name the overlap: %s", a.errw.String())
	}
	if raw, _ := os.ReadFile(kh); strings.Contains(string(raw), "@cert-authority") {
		t.Errorf("the Host CA line is still in known_hosts:\n%s", raw)
	}
}
