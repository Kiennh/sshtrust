package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// dirKeyedTokens simulates the token stores that are bound to the state dir
// path: the Keychain account and the DPAPI entropy are both derived from it.
type dirKeyedTokens map[string]*oauth2.Token

type keyedStore struct {
	m   dirKeyedTokens
	key string
}

func (s keyedStore) Load() (*oauth2.Token, error) {
	if t, ok := s.m[s.key]; ok {
		return t, nil
	}
	return nil, agent.ErrNoToken
}

func (s keyedStore) Save(t *oauth2.Token) error { s.m[s.key] = t; return nil }

func (s keyedStore) Delete() error { delete(s.m, s.key); return nil }

// useKeyedTokens makes every state dir get its own token item in m for the
// rest of the test.
func useKeyedTokens(t *testing.T, m dirKeyedTokens) {
	t.Helper()
	old := tokenStoreFor
	tokenStoreFor = func(dir string) agent.TokenStore { return keyedStore{m: m, key: dir} }
	t.Cleanup(func() { tokenStoreFor = old })
}

// brokenStore fails every operation the way a locked keychain does.
type brokenStore struct{}

func (brokenStore) Load() (*oauth2.Token, error) {
	return nil, errors.New("kho bảo mật đang khóa")
}
func (brokenStore) Save(*oauth2.Token) error { return errors.New("kho bảo mật đang khóa") }
func (brokenStore) Delete() error            { return errors.New("kho bảo mật đang khóa") }

// writeLegacyState lays out a one-CA state as the previous versions left it:
// files directly in the state root.
func writeLegacyState(t *testing.T, home, caURL string) map[string]string {
	t.Helper()
	files := map[string]string{
		"config.json":                   `{"ca_url":"` + caURL + `","device_id":"dev-1","key_protection":"software"}`,
		"id_ecdsa":                      "PRIVATE-USER-KEY",
		"device_ecdsa":                  "PRIVATE-DEVICE-KEY",
		"discovery.json":                `{"ca_url":"` + caURL + `"}`,
		"known_hosts":                   "@cert-authority * ssh-ecdsa AAAA",
		"certs/sshd-1__ubuntu-cert.pub": "CERT",
	}
	if err := os.MkdirAll(filepath.Join(home, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// topNames lists the entries of dir, sorted by os.ReadDir.
func topNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		if e.Name() != stateLockName {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestCanonicalCAURL(t *testing.T) {
	cases := map[string]string{
		"https://Trust.WPublishing.io/":   "https://trust.wpublishing.io",
		"https://trust.example.com:443":   "https://trust.example.com",
		"https://trust.example.com:8443/": "https://trust.example.com:8443",
		"http://localhost:8443":           "http://localhost:8443",
		"http://127.0.0.1:80":             "http://127.0.0.1",
		"https://trust.example.com/sub/":  "https://trust.example.com/sub",
	}
	for raw, want := range cases {
		got, err := canonicalCAURL(raw)
		if err != nil || got != want {
			t.Errorf("canonicalCAURL(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"http://ca.example.com", "ftp://ca.example.com", "https://user:pw@ca.example.com"} {
		if _, err := canonicalCAURL(raw); err == nil {
			t.Errorf("%q must be refused", raw)
		}
	}
}

func TestDeriveAndUniqueProfileNames(t *testing.T) {
	if got := deriveProfileName("https://trust-dev.wpublishing.io"); got != "trust-dev" {
		t.Errorf("derived %q", got)
	}
	if got := deriveProfileName("https://_weird.example.com"); got != "weird" {
		t.Errorf("derived %q", got)
	}
	if got := deriveProfileName("http://127.0.0.1:8443"); got != "127" {
		t.Errorf("derived %q", got)
	}
	pf := &profileFile{Version: profilesVersion, Profiles: []profile{{Name: "trust", CAURL: "https://trust.example.com"}}}
	if got := pf.uniqueName("trust"); got != "trust-2" {
		t.Errorf("unique %q", got)
	}
	pf.Profiles = append(pf.Profiles, profile{Name: "trust-2", CAURL: "https://x.example.com"})
	if got := pf.uniqueName("trust"); got != "trust-3" {
		t.Errorf("unique %q", got)
	}
}

func TestNewProfileRefusesDuplicatesAndBadNames(t *testing.T) {
	pf := &profileFile{Version: profilesVersion, Profiles: []profile{{Name: "trust", CAURL: "https://trust.wpublishing.io"}}}
	if _, err := newProfile(pf, "https://trust.wpublishing.io/", ""); err == nil || !strings.Contains(err.Error(), `"trust"`) {
		t.Errorf("same CA under another spelling must name its profile: %v", err)
	}
	if _, err := newProfile(pf, "https://other.example.com", "trust"); err == nil {
		t.Error("taken name must be refused")
	}
	if _, err := newProfile(pf, "https://other.example.com", "Bad Name"); err == nil {
		t.Error("invalid name must be refused")
	}
	p, err := newProfile(pf, "https://other.example.com/", "")
	if err != nil || p.Name != "other" || p.CAURL != "https://other.example.com" {
		t.Errorf("new profile %+v %v", p, err)
	}
}

func TestChooseProfile(t *testing.T) {
	two := &profileFile{Version: profilesVersion, Profiles: []profile{
		{Name: "trust-dev", CAURL: "https://trust-dev.wpublishing.io"},
		{Name: "trust", CAURL: "https://trust.wpublishing.io"},
	}}
	if _, err := two.choose(""); err == nil || !strings.Contains(err.Error(), "trust-dev, trust") {
		t.Errorf("several CAs without default must list them: %v", err)
	}
	if p, err := two.choose("trust"); err != nil || p.Name != "trust" {
		t.Errorf("by name: %+v %v", p, err)
	}
	if p, err := two.choose("https://TRUST-DEV.wpublishing.io/"); err != nil || p.Name != "trust-dev" {
		t.Errorf("by URL: %+v %v", p, err)
	}
	if _, err := two.choose("nope"); err == nil {
		t.Error("unknown CA must be an error")
	}
	two.Default = "trust"
	if p, err := two.choose(""); err != nil || p.Name != "trust" {
		t.Errorf("default: %+v %v", p, err)
	}
	one := &profileFile{Version: profilesVersion, Profiles: []profile{{Name: "trust", CAURL: "https://trust.wpublishing.io"}}}
	if p, err := one.choose(""); err != nil || p.Name != "trust" {
		t.Errorf("only CA: %+v %v", p, err)
	}
	none := &profileFile{Version: profilesVersion}
	if _, err := none.choose(""); err == nil || !strings.Contains(err.Error(), "Thiếu cấu hình") {
		t.Errorf("no CA: %v", err)
	}
}

func TestMigrateLegacyStateMovesEverythingAndKeepsToken(t *testing.T) {
	home := t.TempDir()
	const caURL = "https://trust-dev.wpublishing.io"
	files := writeLegacyState(t, home, caURL)
	tokens := dirKeyedTokens{home: &oauth2.Token{AccessToken: "legacy-access"}}
	useKeyedTokens(t, tokens)

	var warn bytes.Buffer
	pf, err := prepareProfiles(home, &warn)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(pf.Profiles) != 1 || pf.Profiles[0].Name != "trust-dev" || pf.Profiles[0].CAURL != caURL || pf.Default != "trust-dev" {
		t.Fatalf("profiles %+v", pf)
	}
	// Only profiles.json and profiles/ are left in the root.
	if got := strings.Join(topNames(t, home), ","); got != "profiles,profiles.json" {
		t.Fatalf("root after migration: %s", got)
	}
	dir := profileDir(home, "trust-dev")
	for name, body := range files {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != body {
			t.Errorf("%s after migration: %q %v", name, b, err)
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "id_ecdsa")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("key mode after migration: %v %v", st, err)
	}
	// The token belongs to the profile now; the legacy item is gone.
	if tok := tokens[dir]; tok == nil || tok.AccessToken != "legacy-access" {
		t.Errorf("token not re-keyed to the profile: %v", tokens)
	}
	if _, ok := tokens[home]; ok {
		t.Error("legacy token item must be deleted after the move")
	}
	if !strings.Contains(warn.String(), "trust-dev") {
		t.Errorf("notice missing: %q", warn.String())
	}

	// The migrated state is read as it is; a second run changes nothing.
	warn.Reset()
	pf2, err := prepareProfiles(home, &warn)
	if err != nil || len(pf2.Profiles) != 1 || warn.Len() != 0 {
		t.Fatalf("second run: %+v %v %q", pf2, err, warn.String())
	}
}

func TestMigrateWithoutCAKeepsEntries(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "id_ecdsa"), []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envCAURL, "")
	useKeyedTokens(t, dirKeyedTokens{})
	pf, err := prepareProfiles(home, &bytes.Buffer{})
	if err != nil || len(pf.Profiles) != 0 {
		t.Fatalf("%+v %v", pf, err)
	}
	if got := strings.Join(topNames(t, home), ","); got != "id_ecdsa" {
		t.Fatalf("nothing may move without a CA: %s", got)
	}
}

func TestMigrateStopsWhenLegacyTokenUnreadable(t *testing.T) {
	home := t.TempDir()
	writeLegacyState(t, home, "https://trust-dev.wpublishing.io")
	old := tokenStoreFor
	tokenStoreFor = func(string) agent.TokenStore { return brokenStore{} }
	t.Cleanup(func() { tokenStoreFor = old })

	if _, err := prepareProfiles(home, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "không đọc được token cũ") {
		t.Fatalf("unreadable token must stop the migration: %v", err)
	}
	if _, err := os.Stat(profilesPath(home)); err == nil {
		t.Fatal("profiles.json written after a failed migration")
	}
	if _, err := os.Stat(filepath.Join(home, "id_ecdsa")); err != nil {
		t.Fatalf("legacy key moved after a failed migration: %v", err)
	}
}

// An interrupted migration (a crash between two of its renames) is undone on
// the next run, which then migrates again.
func TestMigrationInterruptedIsRecovered(t *testing.T) {
	const caURL = "https://trust-dev.wpublishing.io"
	t.Run("entries in staging", func(t *testing.T) {
		home := t.TempDir()
		writeLegacyState(t, home, caURL)
		useKeyedTokens(t, dirKeyedTokens{})
		staging := filepath.Join(home, stagingDirName)
		if err := os.Mkdir(staging, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"config.json", "id_ecdsa"} {
			if err := os.Rename(filepath.Join(home, n), filepath.Join(staging, n)); err != nil {
				t.Fatal(err)
			}
		}
		pf, err := prepareProfiles(home, &bytes.Buffer{})
		if err != nil || len(pf.Profiles) != 1 {
			t.Fatalf("%+v %v", pf, err)
		}
		if _, err := os.Stat(filepath.Join(profileDir(home, "trust-dev"), "id_ecdsa")); err != nil {
			t.Fatalf("key not migrated: %v", err)
		}
	})
	t.Run("moved into profiles/<name>", func(t *testing.T) {
		home := t.TempDir()
		writeLegacyState(t, home, caURL)
		useKeyedTokens(t, dirKeyedTokens{})
		if err := os.MkdirAll(filepath.Join(home, profilesDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		// All entries were moved, then the staging dir was renamed: no profiles.json yet.
		if err := os.Mkdir(filepath.Join(home, stagingDirName), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, n := range topNames(t, home) {
			if n == profilesDirName || n == stagingDirName {
				continue
			}
			if err := os.Rename(filepath.Join(home, n), filepath.Join(home, stagingDirName, n)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Rename(filepath.Join(home, stagingDirName), profileDir(home, "trust-dev")); err != nil {
			t.Fatal(err)
		}
		pf, err := prepareProfiles(home, &bytes.Buffer{})
		if err != nil || len(pf.Profiles) != 1 || pf.Profiles[0].Name != "trust-dev" {
			t.Fatalf("%+v %v", pf, err)
		}
		if got := strings.Join(topNames(t, home), ","); got != "profiles,profiles.json" {
			t.Fatalf("root after recovery: %s", got)
		}
	})
}

// A token saved for one CA is not visible to another CA's app: each profile
// has its own store.
func TestProfileTokensAreIsolated(t *testing.T) {
	useKeyedTokens(t, dirKeyedTokens{})
	home := t.TempDir()
	a, err := openProfile(home, profile{Name: "a", CAURL: "https://a.example.com"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := openProfile(home, profile{Name: "b", CAURL: "https://b.example.com"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.login.Store.Save(&oauth2.Token{AccessToken: "token-of-a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.login.Store.Load(); !errors.Is(err, agent.ErrNoToken) {
		t.Fatalf("the token of a reached b: %v", err)
	}
	if a.cfg.CAURL == b.cfg.CAURL || a.dir == b.dir {
		t.Fatal("profiles must not share a CA or a state dir")
	}
}
