package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The Host CA record round-trips, is private (0600), and an unreadable or
// foreign-shaped file counts as absent (nil: unknown, R4-01).
func TestHostCAStateRoundTripAndAbsence(t *testing.T) {
	dir := t.TempDir()
	if LoadHostCAState(dir) != nil {
		t.Fatal("a record appeared from nothing")
	}
	want := &HostCAState{CAURL: "https://ca.example", HasHostCA: true, HostPattern: "*.example.com", CheckedAt: time.Unix(1700000000, 0).UTC()}
	if err := SaveHostCAState(dir, want); err != nil {
		t.Fatal(err)
	}
	got := LoadHostCAState(dir)
	if got == nil || got.CAURL != want.CAURL || got.HasHostCA != want.HasHostCA || got.HostPattern != want.HostPattern || !got.CheckedAt.Equal(want.CheckedAt) {
		t.Fatalf("round trip: got %+v, want %+v", got, want)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, hostCAStateFile))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v %v, want 0600", fi, err)
		}
	}
	for _, junk := range []string{"{", `{"has_host_ca":true}`, "[]"} {
		if err := os.WriteFile(filepath.Join(dir, hostCAStateFile), []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		if LoadHostCAState(dir) != nil {
			t.Fatalf("%q read as a record", junk)
		}
	}
}
