package config

import (
	"strings"
	"testing"
)

// keycloak.client_id: the public OIDC client served at GET /v1/client-config.
func TestClientIDDefault(t *testing.T) {
	for _, body := range []string{"", "  client_id: \"\"\n"} {
		c, err := loadBody(t, body)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if c.Keycloak.ClientID != DefaultClientID || c.EffectiveClientID() != "sshtrust-client" {
			t.Errorf("%q: client_id %q, want default", body, c.Keycloak.ClientID)
		}
	}
	// A CA built without Load still reports the default.
	if got := (&CA{}).EffectiveClientID(); got != DefaultClientID {
		t.Errorf("zero CA: %q", got)
	}
}

func TestClientIDSetAndEnv(t *testing.T) {
	c, err := loadBody(t, "  client_id: sshtrust-cli.v2\n")
	if err != nil || c.Keycloak.ClientID != "sshtrust-cli.v2" {
		t.Fatalf("got %v, %v", c, err)
	}
	t.Setenv("SSHTRUST_TEST_CLIENT_ID", "corp-ssh-client")
	c, err = loadBody(t, "  client_id: ${SSHTRUST_TEST_CLIENT_ID}\n")
	if err != nil || c.Keycloak.ClientID != "corp-ssh-client" {
		t.Fatalf("env: got %v, %v", c, err)
	}
	// Unset variable: error naming the field, never a silent default.
	_, err = loadBody(t, "  client_id: ${SSHTRUST_TEST_CLIENT_ID_UNSET}\n")
	if err == nil || !strings.Contains(err.Error(), "keycloak.client_id") {
		t.Fatalf("unset env: %v", err)
	}
}

func TestClientIDRejected(t *testing.T) {
	const elevated = "  admin_elevated_client: sshtrust-admin-elevated\n"
	for body, want := range map[string]string{
		// Not a Keycloak clientId.
		"  client_id: \"-bad\"\n":                             "không hợp lệ",
		"  client_id: \"a b\"\n":                              "không hợp lệ",
		"  client_id: \"x;rm\"\n":                             "không hợp lệ",
		"  client_id: \"" + strings.Repeat("a", 129) + "\"\n": "không hợp lệ",
		// Same as the CA audience or an admin client.
		"  client_id: sshtrust-ca\n":                        "keycloak.audience",
		"  client_id: sshtrust-admin\n":                     "keycloak.admin_portal_client",
		elevated + "  client_id: sshtrust-admin-elevated\n": "keycloak.admin_elevated_client",
	} {
		_, err := loadBody(t, body)
		if err == nil {
			t.Errorf("%q accepted", body)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %q lacks %q", body, err, want)
		}
	}
	// The default itself must not collide with an admin client either.
	if _, err := loadKeycloak(t, "  admin_portal_client: sshtrust-client\n"); err == nil ||
		!strings.Contains(err.Error(), "keycloak.client_id") {
		t.Errorf("admin_portal_client = default client_id accepted: %v", err)
	}
}

// keycloak.ios_client_id: client served for ?platform=ios; empty = client_id.
func TestIOSClientIDFallbackAndSet(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil || c.Keycloak.IOSClientID != "" || c.EffectiveIOSClientID() != DefaultClientID {
		t.Fatalf("unset: %+v, %v", c.Keycloak, err)
	}
	c, err = loadBody(t, "  client_id: corp-cli\n")
	if err != nil || c.EffectiveIOSClientID() != "corp-cli" {
		t.Fatalf("fallback to client_id: %v, %v", c, err)
	}
	c, err = loadBody(t, "  client_id: corp-cli\n  ios_client_id: corp-ios\n")
	if err != nil || c.EffectiveIOSClientID() != "corp-ios" || c.EffectiveClientID() != "corp-cli" {
		t.Fatalf("set: %v, %v", c, err)
	}
	// May equal client_id (one Keycloak client with both redirect URIs).
	if c, err = loadBody(t, "  client_id: corp-cli\n  ios_client_id: corp-cli\n"); err != nil || c.EffectiveIOSClientID() != "corp-cli" {
		t.Fatalf("equal to client_id: %v, %v", c, err)
	}
	// A CA built without Load.
	if got := (&CA{}).EffectiveIOSClientID(); got != DefaultClientID {
		t.Errorf("zero CA: %q", got)
	}
}

func TestIOSClientIDEnv(t *testing.T) {
	t.Setenv("SSHTRUST_TEST_IOS_CLIENT_ID", "corp-ios")
	c, err := loadBody(t, "  ios_client_id: ${SSHTRUST_TEST_IOS_CLIENT_ID}\n")
	if err != nil || c.Keycloak.IOSClientID != "corp-ios" {
		t.Fatalf("env: %v, %v", c, err)
	}
	// Unset variable: error naming the field, never a silent fallback.
	_, err = loadBody(t, "  ios_client_id: ${SSHTRUST_TEST_IOS_CLIENT_ID_UNSET}\n")
	if err == nil || !strings.Contains(err.Error(), "keycloak.ios_client_id") {
		t.Fatalf("unset env: %v", err)
	}
	// A variable set to "" expands to "" = fallback to client_id.
	t.Setenv("SSHTRUST_TEST_IOS_CLIENT_ID_EMPTY", "")
	c, err = loadBody(t, "  ios_client_id: ${SSHTRUST_TEST_IOS_CLIENT_ID_EMPTY}\n")
	if err != nil || c.EffectiveIOSClientID() != DefaultClientID {
		t.Fatalf("empty env: %v, %v", c, err)
	}
}

func TestIOSClientIDRejected(t *testing.T) {
	const elevated = "  admin_elevated_client: sshtrust-admin-elevated\n"
	for body, want := range map[string]string{
		"  ios_client_id: \"-bad\"\n":                             "keycloak.ios_client_id",
		"  ios_client_id: \"a b\"\n":                              "keycloak.ios_client_id",
		"  ios_client_id: \"x;rm\"\n":                             "keycloak.ios_client_id",
		"  ios_client_id: \"" + strings.Repeat("a", 129) + "\"\n": "keycloak.ios_client_id",
		"  ios_client_id: sshtrust-ca\n":                          "keycloak.audience",
		"  ios_client_id: sshtrust-admin\n":                       "keycloak.admin_portal_client",
		elevated + "  ios_client_id: sshtrust-admin-elevated\n":   "keycloak.admin_elevated_client",
	} {
		_, err := loadBody(t, body)
		if err == nil {
			t.Errorf("%q accepted", body)
			continue
		}
		if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "ios_client_id") {
			t.Errorf("%q: error %q lacks %q", body, err, want)
		}
	}
	// When ios_client_id falls back to client_id, the client_id check still applies first.
	if _, err := loadBody(t, "  client_id: sshtrust-ca\n"); err == nil || !strings.Contains(err.Error(), "keycloak.client_id") {
		t.Errorf("client_id = audience: %v", err)
	}
}
