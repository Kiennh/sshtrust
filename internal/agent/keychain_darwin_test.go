//go:build darwin

package agent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// newTestKeychain returns a store on a throwaway service name, cleaned up
// afterwards. It skips when the login keychain is unavailable (locked/headless).
func newTestKeychain(t *testing.T) *KeychainTokenStore {
	t.Helper()
	k := &KeychainTokenStore{Service: fmt.Sprintf("sshtrust-test-%d-%d", os.Getpid(), time.Now().UnixNano()), Account: "test"}
	if err := k.Save(testToken()); err != nil {
		t.Skipf("login keychain unavailable: %v", err)
	}
	t.Cleanup(func() { k.Delete() })
	return k
}

func TestKeychainTokenStore(t *testing.T) {
	k := newTestKeychain(t)

	// Realistic Keycloak tokens are far above the 4 KB `security -i` limit.
	big := &oauth2.Token{
		AccessToken:  strings.Repeat("a", 3000),
		RefreshToken: strings.Repeat("r", 3000),
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(5 * time.Minute).Round(time.Second),
	}
	if err := k.Save(big); err != nil {
		t.Fatal(err)
	}
	got, err := k.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != big.AccessToken || got.RefreshToken != big.RefreshToken || !got.Expiry.Equal(big.Expiry) {
		t.Fatal("token corrupted by keychain round trip")
	}

	// -U updates in place.
	if err := k.Save(testToken()); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Load(); got.AccessToken != "a" {
		t.Fatalf("update did not replace: %q", got.AccessToken[:10])
	}

	if err := k.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("after delete: %v", err)
	}
	if err := k.Delete(); err != nil {
		t.Fatalf("delete of missing item must be a no-op: %v", err)
	}
}

func TestKeychainAccountPerStateDir(t *testing.T) {
	a, b := NewKeychainTokenStore("/a"), NewKeychainTokenStore("/b")
	if a.Account == b.Account || a.Account != NewKeychainTokenStore("/a").Account {
		t.Fatal("account must be stable per dir and distinct across dirs")
	}
}

func TestHardwareInfo(t *testing.T) {
	if v := osVersion(); !strings.HasPrefix(v, "macOS ") {
		t.Errorf("osVersion = %q", v)
	}
	if s := serialNumber(); s == "" {
		t.Log("no serial (VM?)")
	}
	const sample = "    | \"IOPlatformSerialNumber\" = \"C02ABC123XYZ\"\n    | \"model\" = <\"Mac15,3\">"
	if got := parseSerial(sample); got != "C02ABC123XYZ" {
		t.Errorf("parseSerial = %q", got)
	}
	if parseSerial("nothing") != "" {
		t.Error("expected empty serial")
	}
}
