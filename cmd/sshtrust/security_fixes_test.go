package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/api"
)

// M2: concurrent starts (several sshtrust processes) migrate once, and every
// caller gets the same profile list.
func TestConcurrentPrepareMigratesOnce(t *testing.T) {
	useKeyedTokens(t, dirKeyedTokens{})
	home := t.TempDir()
	writeLegacyState(t, home, "https://trust-dev.wpublishing.io")
	const n = 4
	var wg sync.WaitGroup
	pfs := make([]*profileFile, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pfs[i], errs[i] = prepareProfiles(home, io.Discard)
		}(i)
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if len(pfs[i].Profiles) != 1 || pfs[i].Profiles[0].Name != "trust-dev" {
			t.Fatalf("caller %d sees %+v", i, pfs[i].Profiles)
		}
	}
}

// M2/L5: completion never migrates and never creates anything.
func TestCompletionDoesNotMigrate(t *testing.T) {
	useKeyedTokens(t, dirKeyedTokens{})
	t.Setenv(envCAURL, "https://trust.wpublishing.io")
	home := t.TempDir()
	writeLegacyState(t, home, "https://trust-dev.wpublishing.io")
	var out bytes.Buffer
	runComplete(home, []string{"ssh", ""}, &out)
	if _, err := os.Stat(profilesPath(home)); err == nil {
		t.Fatal("completion wrote profiles.json")
	}
	if _, err := os.Stat(filepath.Join(home, "config.json")); err != nil {
		t.Fatal("completion moved the legacy state")
	}
}

// M3: a result from more than one CA is ambiguous, whatever its match tier.
func TestMatchFleetAmbiguousAcrossCAs(t *testing.T) {
	a, b := &app{name: "a"}, &app{name: "b"}
	sets := []fleetSet{
		{app: a, servers: []api.MyServer{{Name: "sshd-1"}}},
		{app: b, servers: []api.MyServer{{Name: "sshd-1x"}}}, // prefix match only
	}
	if m := matchFleet(sets, "sshd-1"); len(m) != 2 {
		t.Fatalf("exact on one CA and prefix on another must both be returned: %d", len(m))
	}
	if m := matchFleet(sets[:1], "sshd-1"); len(m) != 1 || m[0].app != a {
		t.Fatalf("one CA: its own result: %+v", m)
	}
}

// M3: SSHTRUST_CA restricts the commands that read every CA, as --ca does.
func TestEnvCARestrictsFleet(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	t.Setenv(envCA, "nope")
	if code, _, errw := runIn(t, root, "servers"); code != 2 || !strings.Contains(errw, "không có CA") {
		t.Fatalf("SSHTRUST_CA must be honoured by servers: %d %s", code, errw)
	}
}

// M3: a connection names the CA of the server first.
func TestConnectNamesTheCA(t *testing.T) {
	_, a, b := twoCAs(t)
	fleetOf(a, b)
	if code := a.exec("ssh", "sshd-1"); code != 0 {
		t.Fatalf("exit %d: %s", code, a.errw)
	}
	if !strings.Contains(b.errw.String(), "CA b\n") {
		t.Errorf("the CA must be named before connecting: %s", b.errw.String())
	}
}

// L4: every line of a fleet error carries the CA prefix.
func TestFleetErrorLinesAllPrefixed(t *testing.T) {
	var buf bytes.Buffer
	writePrefixed(&buf, "lỗi: dòng một\n[a] giả mạo dòng hai\n", "[b] ")
	for _, l := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if !strings.HasPrefix(l, "[b] ") {
			t.Fatalf("unprefixed line %q in %q", l, buf.String())
		}
	}
}

// L1: a directory left by an earlier CA is not reused by ca add.
func TestCAAddRefusesLeftoverDirectory(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	if err := os.MkdirAll(profileDir(root, "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	ca := discoStub(t, "*.other.test")
	if code, _, errw := runIn(t, root, "ca", "add", ca, "--name", "other"); code == 0 || !strings.Contains(errw, "còn sót") {
		t.Fatalf("leftover directory must be refused: %d %s", code, errw)
	}
}

// L2: only the known state files move; unknown files stay, and the generated
// ssh_config of the old layout (it names the old key paths) is removed.
func TestMigrationMovesOnlyKnownFiles(t *testing.T) {
	useKeyedTokens(t, dirKeyedTokens{})
	home := t.TempDir()
	writeLegacyState(t, home, "https://trust-dev.wpublishing.io")
	if err := os.WriteFile(filepath.Join(home, "notes.txt"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "ssh_config"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareProfiles(home, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(topNames(t, home), ","); got != "notes.txt,profiles,profiles.json" {
		t.Fatalf("root after migration: %s", got)
	}
	if _, err := os.Stat(filepath.Join(profileDir(home, "trust-dev"), "config.json")); err != nil {
		t.Fatalf("known state not moved: %v", err)
	}
}

// L3: a crash between the commit and the token move is finished by the next
// run: the marker says so, the legacy copy is saved into the profile.
func TestPendingTokenMoveIsResumed(t *testing.T) {
	home := t.TempDir()
	writeLegacyState(t, home, "https://trust-dev.wpublishing.io")
	tokens := dirKeyedTokens{}
	useKeyedTokens(t, tokens)
	if _, err := prepareProfiles(home, io.Discard); err != nil {
		t.Fatal(err)
	}
	dir := profileDir(home, "trust-dev")
	tokens[home] = &oauth2.Token{AccessToken: "pending"}
	if err := os.WriteFile(filepath.Join(dir, pendingTokenMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareProfiles(home, io.Discard); err != nil {
		t.Fatal(err)
	}
	if tok := tokens[dir]; tok == nil || tok.AccessToken != "pending" {
		t.Fatalf("token not moved on resume: %v", tokens)
	}
	if _, ok := tokens[home]; ok {
		t.Error("legacy token left behind")
	}
	if pathExists(filepath.Join(dir, pendingTokenMarker)) {
		t.Error("marker not removed")
	}
}

// L6: removing a CA says that ssh_config still holds its group.
func TestCARemoveSaysSyncConfigIsStale(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	ca := discoStub(t, "*.other.test")
	if code, _, errw := runIn(t, root, "ca", "add", ca, "--name", "other"); code != 0 {
		t.Fatalf("add: %s", errw)
	}
	if err := os.WriteFile(filepath.Join(root, "ssh_config"), []byte("# CA other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errw := runIn(t, root, "ca", "remove", "other", "--local", "--yes")
	if code != 0 || !strings.Contains(out, "sync-config") {
		t.Fatalf("remove must point to sync-config: %d %s %s", code, out, errw)
	}
}
