package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// writeConfigJSON writes config.json as an older version left it.
func writeConfigJSON(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// appFromDisk runs the start of a command: config.json is read (loadConfig),
// then the app is built, which takes the snapshot of the cached answer.
func appFromDisk(t *testing.T, dir string) *app {
	t.Helper()
	clearRetiredEnv(t)
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := discoAppIn(t, dir, cfg)
	return a
}

// T1: a token of an older version was issued by the issuer that the old
// config.json named (X). The cache written by that version holds the CA's
// current issuer (Y), so the cache alone would confirm it. The token must not
// be adopted: it is deleted and nothing reaches Y.
func TestLegacyTokenFromOtherConfigIssuerIsDeleted(t *testing.T) {
	y, yHits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+y.URL+`","client_id":"sshtrust-client"}`)
	dir := filepath.Join(t.TempDir(), "state")
	writeConfigJSON(t, dir, `{"ca_url":"`+ca.URL+`","issuer":"https://old-sso.example/realms/x"}`)
	seedDiscoveryCache(t, dir, ca.URL, y.URL, "sshtrust-client", time.Now())
	a := appFromDisk(t, dir)
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")

	_, err := a.token(context.Background())
	if !errors.Is(err, agent.ErrLoginRequired) {
		t.Fatalf("want login required, got %v", err)
	}
	if !strings.Contains(err.Error(), "issuer đổi từ https://old-sso.example/realms/x sang "+y.URL) {
		t.Fatalf("message lacks the issuer change: %v", err)
	}
	if yHits.Load() != 0 {
		t.Fatalf("the CA's issuer got %d requests", yHits.Load())
	}
	tokenGone(t, dir)
	// The key is never written back, not even by the next save.
	if err := saveConfig(dir, a.cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := rawConfigKeys(t, dir)["issuer"]; ok {
		t.Fatal("issuer key survived the write")
	}
}

// The same token, after a logout: nothing is sent to Y and the token is gone.
func TestLegacyTokenFromOtherConfigIssuerLogoutSendsNothing(t *testing.T) {
	y, yHits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+y.URL+`","client_id":"sshtrust-client"}`)
	dir := filepath.Join(t.TempDir(), "state")
	writeConfigJSON(t, dir, `{"ca_url":"`+ca.URL+`","issuer":"https://old-sso.example/realms/x"}`)
	seedDiscoveryCache(t, dir, ca.URL, y.URL, "sshtrust-client", time.Now())
	a := appFromDisk(t, dir)
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if err := a.login.Logout(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if yHits.Load() != 0 {
		t.Fatalf("the CA's issuer got %d requests", yHits.Load())
	}
	tokenGone(t, dir)
}

// config.json names the CA's current issuer: the token is adopted when the
// cached answer confirms it as before (the rule of the older version).
func TestLegacyTokenConfigIssuerMatchesIsAdopted(t *testing.T) {
	issuer, hits := fakeIssuer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+issuer.URL+`","client_id":"sshtrust-client"}`)
	dir := filepath.Join(t.TempDir(), "state")
	writeConfigJSON(t, dir, `{"ca_url":"`+ca.URL+`","issuer":"`+issuer.URL+`"}`)
	seedDiscoveryCache(t, dir, ca.URL, issuer.URL, "sshtrust-client", time.Now())
	a := appFromDisk(t, dir)
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")

	got, err := a.token(context.Background())
	if err != nil || got != "a" {
		t.Fatalf("%q %v", got, err)
	}
	if a.login.LegacyIssuer != nil {
		t.Fatalf("matching config issuer must not be a mismatch: %q", *a.login.LegacyIssuer)
	}
	if hits.Load() != 0 {
		t.Fatalf("hits=%d", hits.Load())
	}
	if iss, cid := storedBinding(t, dir); iss != issuer.URL || cid != "sshtrust-client" {
		t.Fatalf("binding not recorded on first use: %q %q", iss, cid)
	}
}

// config.json names the CA's issuer but nothing was cached before this run:
// the older rule still applies and the token is refused.
func TestLegacyTokenConfigIssuerMatchesWithoutCacheIsDeleted(t *testing.T) {
	issuer, hits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+issuer.URL+`","client_id":"sshtrust-client"}`)
	dir := filepath.Join(t.TempDir(), "state")
	writeConfigJSON(t, dir, `{"ca_url":"`+ca.URL+`","issuer":"`+issuer.URL+`"}`)
	a := appFromDisk(t, dir)
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")
	if _, err := a.token(context.Background()); !errors.Is(err, agent.ErrLoginRequired) || !strings.Contains(err.Error(), "chưa ghi nhận issuer/client_id") {
		t.Fatalf("%v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("hits=%d", hits.Load())
	}
	tokenGone(t, dir)
}

// No issuer key in config.json: the decision is the older rule, unchanged.
func TestLegacyTokenWithoutConfigIssuerKeepsRule(t *testing.T) {
	issuer, hits := fakeIssuer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+issuer.URL+`","client_id":"sshtrust-client"}`)
	dir := filepath.Join(t.TempDir(), "state")
	writeConfigJSON(t, dir, `{"ca_url":"`+ca.URL+`"}`)
	seedDiscoveryCache(t, dir, ca.URL, issuer.URL, "sshtrust-client", time.Now())
	a := appFromDisk(t, dir)
	if a.legacyIssuer != nil || a.login.LegacyIssuer != nil {
		t.Fatal("no issuer key must not be recorded")
	}
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")
	if got, err := a.token(context.Background()); err != nil || got != "a" {
		t.Fatalf("%q %v", got, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("hits=%d", hits.Load())
	}

	// Same config without a cache: refused as before.
	dir2 := filepath.Join(t.TempDir(), "state")
	writeConfigJSON(t, dir2, `{"ca_url":"`+ca.URL+`"}`)
	b := appFromDisk(t, dir2)
	seedLegacyToken(t, b, dir2, "2999-01-01T00:00:00Z")
	if _, err := b.token(context.Background()); !errors.Is(err, agent.ErrLoginRequired) {
		t.Fatalf("want login required, got %v", err)
	}
	tokenGone(t, dir2)
}

// readLegacyIssuer: absent and null are "no key"; an empty or non-string value
// is still a key (and so a mismatch, never a match).
func TestReadLegacyIssuer(t *testing.T) {
	cases := map[string]struct {
		body string
		want *string
	}{
		"absent": {`{"ca_url":"https://ca"}`, nil},
		"null":   {`{"issuer":null}`, nil},
		"string": {`{"issuer":"https://x/r"}`, ptr("https://x/r")},
		"empty":  {`{"issuer":""}`, ptr("")},
		"number": {`{"issuer":7}`, ptr("7")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := readLegacyIssuer([]byte(c.body))
			switch {
			case got == nil && c.want == nil:
			case got == nil || c.want == nil || *got != *c.want:
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
}

func ptr(s string) *string { return &s }
