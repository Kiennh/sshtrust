package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// discoStub serves GET /v1/client-config with the given host_pattern, as a CA
// with that policy would, and returns its URL.
func discoStub(t *testing.T, pattern string) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/client-config" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: pattern})
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

// runIn runs a command line against the state root (SSHTRUST_HOME) and returns
// the exit code and both outputs.
func runIn(t *testing.T, root string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("SSHTRUST_HOME", root)
	var out, errw bytes.Buffer
	code := run(context.Background(), args, &out, &errw)
	return code, out.String(), errw.String()
}

func readProfilesOrFail(t *testing.T, root string) *profileFile {
	t.Helper()
	pf, err := readProfiles(root)
	if err != nil || pf == nil {
		t.Fatalf("profiles.json: %v", err)
	}
	return pf
}

// twoProfilesRoot is a state root with the CA "a" (the harness CA) and profile
// "a" default; the returned env is that CA.
func twoProfilesRoot(t *testing.T) (string, *testEnv) {
	t.Helper()
	useKeyedTokens(t, dirKeyedTokens{})
	root := t.TempDir()
	e := newTestEnvIn(t, root, "a", nil)
	t.Setenv(envCAURL, "")
	t.Setenv(envCA, "")
	return root, e
}

func TestRunMigratesOneCAStateOnFirstRun(t *testing.T) {
	useKeyedTokens(t, dirKeyedTokens{})
	t.Setenv(envCAURL, "")
	t.Setenv(envCA, "")
	root := t.TempDir()
	writeLegacyState(t, root, "https://trust-dev.wpublishing.io")
	code, out, errw := runIn(t, root, "ca", "list", "--json")
	if code != 0 {
		t.Fatalf("ca list: exit %d: %s", code, errw)
	}
	var rows []caListRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(rows) != 1 || rows[0].Name != "trust-dev" || !rows[0].Default || !rows[0].Enrolled {
		t.Fatalf("rows %+v", rows)
	}
	if !strings.Contains(errw, "Đã chuyển trạng thái cũ") {
		t.Errorf("the migration must be said: %s", errw)
	}
	if _, err := os.Stat(filepath.Join(profileDir(root, "trust-dev"), "config.json")); err != nil {
		t.Fatalf("state not in the profile: %v", err)
	}
}

func TestCAAddRefusesOverlappingPattern(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	before, _ := os.ReadFile(profilesPath(root))
	other := discoStub(t, "*.example.com,10.0.0.5")
	code, _, errw := runIn(t, root, "ca", "add", other, "--name", "other")
	if code == 0 || !strings.Contains(errw, "chồng nhau") || !strings.Contains(errw, "CA other") || !strings.Contains(errw, "CA a") {
		t.Fatalf("overlap must be refused naming both CAs: %d %s", code, errw)
	}
	after, _ := os.ReadFile(profilesPath(root))
	if string(before) != string(after) {
		t.Errorf("profiles.json changed by a refused add:\n%s\n%s", before, after)
	}
	if _, err := os.Stat(profileDir(root, "other")); err == nil {
		t.Error("the refused CA's directory was kept")
	}
}

func TestCAAddNewCADefaultStays(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	ca := discoStub(t, "*.other.test")
	code, out, errw := runIn(t, root, "ca", "add", ca+"/", "--name", "other")
	if code != 0 {
		t.Fatalf("ca add: exit %d: %s", code, errw)
	}
	pf := readProfilesOrFail(t, root)
	if len(pf.Profiles) != 2 || pf.Default != "a" || pf.find("other") == nil {
		t.Fatalf("profiles %+v default %q", pf.Profiles, pf.Default)
	}
	if pf.find("other").CAURL != ca {
		t.Errorf("the URL is kept as given (no trailing /): %q", pf.find("other").CAURL)
	}
	if !strings.Contains(out, "sshtrust login --ca other") {
		t.Errorf("login hint missing: %s", out)
	}
	if _, err := os.Stat(filepath.Join(profileDir(root, "other"), "discovery.json")); err != nil {
		t.Errorf("the new CA's discovery was not cached in its directory: %v", err)
	}
	// The same CA under another spelling is the same profile.
	if code, _, errw := runIn(t, root, "ca", "add", ca+"/", "--name", "again"); code == 0 || !strings.Contains(errw, `"other"`) {
		t.Errorf("duplicate CA: %d %s", code, errw)
	}
}

func TestCADefaultRemoveAndUnknown(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	ca := discoStub(t, "*.other.test")
	if code, _, errw := runIn(t, root, "ca", "add", ca, "--name", "other"); code != 0 {
		t.Fatalf("add: %s", errw)
	}
	if code, out, _ := runIn(t, root, "ca", "default", "other"); code != 0 || !strings.Contains(out, "other") {
		t.Fatalf("default: %d %s", code, out)
	}
	if pf := readProfilesOrFail(t, root); pf.Default != "other" {
		t.Fatalf("default %q", pf.Default)
	}
	if code, _, _ := runIn(t, root, "ca", "default", "nope"); code == 0 {
		t.Error("unknown default must fail")
	}
	// Removing a CA that this machine never enrolled with needs no network.
	if code, _, errw := runIn(t, root, "ca", "remove", "other", "--local", "--yes"); code != 0 {
		t.Fatalf("remove: %d %s", code, errw)
	}
	pf := readProfilesOrFail(t, root)
	if pf.find("other") != nil || len(pf.Profiles) != 1 || pf.Default != "" {
		t.Fatalf("after remove: %+v default %q", pf.Profiles, pf.Default)
	}
	if _, err := os.Stat(profileDir(root, "other")); err == nil {
		t.Error("the removed CA's state is still there")
	}
}

// Several CAs and no default: the commands that act on one CA say which ones
// exist and how to choose; the ones that read all of them do not ask.
func TestSeveralCAsNeedAChoice(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	ca := discoStub(t, "*.other.test")
	if code, _, errw := runIn(t, root, "ca", "add", ca, "--name", "other"); code != 0 {
		t.Fatalf("add: %s", errw)
	}
	pf := readProfilesOrFail(t, root)
	pf.Default = ""
	if err := writeProfiles(root, pf); err != nil {
		t.Fatal(err)
	}
	code, _, errw := runIn(t, root, "login")
	if code != 2 || !strings.Contains(errw, "có 2 CA") || !strings.Contains(errw, "a, other") {
		t.Fatalf("login without a choice: %d %s", code, errw)
	}
	if code, out, _ := runIn(t, root, "status", "--json"); code != 0 {
		t.Fatalf("status --json over two CAs: exit %d", code)
	} else {
		var list []statusJSON
		if err := json.Unmarshal([]byte(out), &list); err != nil || len(list) != 2 {
			t.Fatalf("status over every CA must be an array of two: %v %s", err, out)
		}
	}
}

// The environment variable names a CA: it becomes a profile when it is new.
func TestCAURLEnvironmentOnlySelects(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	t.Setenv(envCAURL, "https://trust.wpublishing.io")
	pf, err := openState(root, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.Profiles) != 1 || pf.findURL("https://trust.wpublishing.io") != nil {
		t.Fatalf("SSHTRUST_CA_URL must not create a profile: %+v", pf.Profiles)
	}
	if n := len(readProfilesOrFail(t, root).Profiles); n != 1 {
		t.Fatalf("profiles.json changed: %d", n)
	}
	code, _, errw := runIn(t, root, "login")
	if code == 0 || !strings.Contains(errw, "ca add") {
		t.Fatalf("an unlisted CA from the env must be pointed at ca add: %d %s", code, errw)
	}
}

// An unknown --ca value is refused before any network call.
func TestUnknownCAFlagRefused(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	code, _, errw := runIn(t, root, "status", "--ca", "nope")
	if code != 2 || !strings.Contains(errw, "không có CA") {
		t.Fatalf("%d %s", code, errw)
	}
}
