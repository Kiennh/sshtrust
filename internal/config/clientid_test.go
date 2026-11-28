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
