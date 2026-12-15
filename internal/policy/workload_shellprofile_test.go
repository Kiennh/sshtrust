package policy

import (
	"errors"
	"testing"
)

// A profile with no argv is an interactive shell. A sensitive entry may not use
// one: "a fixed profile" must not be satisfiable with a shell under a name.
func TestDecideWorkloadSensitiveEntryRefusesShellProfile(t *testing.T) {
	f := sensitiveFix(t)
	if _, err := f.decide(); err != nil {
		t.Fatalf("baseline sensitive entry: %v", err)
	}
	f.in.Profile.Argv, f.in.Profile.Params = nil, nil
	f.reseal()
	if _, err := f.decide(); !errors.Is(err, ErrAccessTooWeak) {
		t.Fatalf("sensitive entry with a shell profile: %v", err)
	}
	// A non-sensitive entry may use a shell profile (dev/staging).
	g := newWL(t)
	g.in.Profile.Argv, g.in.Profile.Params = nil, nil
	g.reseal()
	if _, err := g.decide(); err != nil {
		t.Fatalf("non-sensitive shell profile: %v", err)
	}
}
