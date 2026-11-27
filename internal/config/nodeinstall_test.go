package config_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/config"
)

func nodeInstallBody(issuer, publicURL, distDir string) string {
	b := "keycloak:\n  issuer: " + issuer + "\n  audience: sshtrust-ca\n  admin_portal_client: sshtrust-admin\n"
	if publicURL != "" {
		b += "public_url: " + publicURL + "\n"
	}
	if distDir != "" {
		b += "node_dist_dir: " + distDir + "\n"
	}
	return b
}

func TestPublicURL(t *testing.T) {
	const iss = "https://sso.example.test/realms/corp"
	ok := []string{
		"https://ca.evgcorp.net", "https://ca.evgcorp.net:8443", "https://ca.evgcorp.net/sshtrust",
		"http://localhost:8443", "http://127.0.0.1:8443", "https://10.0.0.5",
	}
	for _, u := range ok {
		c, err := config.Load(writeConfig(t, nodeInstallBody(iss, u, "/srv/dist")))
		if err != nil {
			t.Errorf("%s: %v", u, err)
			continue
		}
		if c.TokenURL() != iss+"/protocol/openid-connect/token" {
			t.Errorf("token url %q", c.TokenURL())
		}
	}
	bad := map[string]string{
		"http non-loopback": "http://ca.evgcorp.net",
		"http dev compose":  "http://ca:8443",
		"trailing slash":    "https://ca.evgcorp.net/",
		"query":             "'https://ca.evgcorp.net?x=1'",
		"fragment":          "'https://ca.evgcorp.net#x'",
		"semicolon":         "'https://ca.evgcorp.net;id'",
		"subshell":          "'https://ca.evgcorp.net/$(id)'",
		"backtick":          "'https://ca.evgcorp.net/`id`'",
		"double quote":      `'https://ca.evgcorp.net/"'`,
		"single quote":      `"https://ca.evgcorp.net/'"`,
		"newline":           `"https://ca.evgcorp.net\nid"`,
		"space":             "'https://ca.evgcorp.net x'",
		"userinfo":          "https://u@ca.evgcorp.net",
		"no scheme":         "ca.evgcorp.net",
		"ftp":               "ftp://ca.evgcorp.net",
		"no host":           "https:///x",
		// '[' ']' are outside the script-safe set (shell glob characters).
		"ipv6 literal": "'http://[::1]:8443'",
	}
	for name, u := range bad {
		_, err := config.Load(writeConfig(t, nodeInstallBody(iss, u, "/srv/dist")))
		if err == nil {
			t.Errorf("%s (%s) accepted", name, u)
		} else if !strings.Contains(err.Error(), "public_url") {
			t.Errorf("%s: error should name public_url: %v", name, err)
		}
	}
}

func TestPublicURLUnsafeIssuer(t *testing.T) {
	for name, iss := range map[string]string{
		"semicolon":    "'https://sso.example.test/realms/a;id'",
		"subshell":     "'https://sso.example.test/realms/$(id)'",
		"double quote": `'https://sso.example.test/realms/"'`,
		"newline":      `"https://sso.example.test/realms/a\nid"`,
		"query":        "'https://sso.example.test/realms/a?x=1'",
	} {
		_, err := config.Load(writeConfig(t, nodeInstallBody(iss, "https://ca.evgcorp.net", "/srv/dist")))
		if err == nil || !strings.Contains(err.Error(), "keycloak.issuer") {
			t.Errorf("%s: want issuer error, got %v", name, err)
		}
	}
}

func TestNodeDistDir(t *testing.T) {
	const iss = "https://sso.example.test/realms/corp"
	for _, d := range []string{"", "relative/dist"} {
		if _, err := config.Load(writeConfig(t, nodeInstallBody(iss, "https://ca.evgcorp.net", d))); err == nil ||
			!strings.Contains(err.Error(), "node_dist_dir") {
			t.Errorf("dist dir %q: want node_dist_dir error, got %v", d, err)
		}
	}
	// Feature off: no public_url, node_dist_dir ignored.
	c, err := config.Load(writeConfig(t, nodeInstallBody(iss, "", "relative/dist")))
	if err != nil || c.PublicURL != "" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestPublicURLFromEnv(t *testing.T) {
	t.Setenv("SSHTRUST_TEST_PUBLIC_URL", "https://ca.evgcorp.net")
	t.Setenv("SSHTRUST_TEST_DIST", "/srv/dist")
	c, err := config.Load(writeConfig(t, nodeInstallBody("https://sso.example.test/realms/corp",
		"${SSHTRUST_TEST_PUBLIC_URL}", "${SSHTRUST_TEST_DIST}")))
	if err != nil || c.PublicURL != "https://ca.evgcorp.net" || c.NodeDistDir != "/srv/dist" {
		t.Fatalf("%+v %v", c, err)
	}
	// Env values are validated after expansion.
	t.Setenv("SSHTRUST_TEST_PUBLIC_URL", "https://ca.evgcorp.net/$(id)")
	if _, err := config.Load(writeConfig(t, nodeInstallBody("https://sso.example.test/realms/corp",
		"${SSHTRUST_TEST_PUBLIC_URL}", "/srv/dist"))); err == nil {
		t.Fatal("unsafe env value accepted")
	}
}

func TestPublicURLHTTPIssuerWarns(t *testing.T) {
	c, err := config.Load(writeConfig(t, nodeInstallBody("http://keycloak:8080/realms/dev", "http://localhost:8443", "/dist")))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	c.LogWarnings(slog.New(slog.NewTextHandler(&buf, nil)))
	if !strings.Contains(buf.String(), "keycloak.issuer dùng http") {
		t.Fatalf("want http issuer warning, got:\n%s", buf.String())
	}
}

func TestNodeInstallRateLimits(t *testing.T) {
	base := nodeInstallBody("https://sso.example.test/realms/corp", "https://ca.evgcorp.net", "/srv/dist")
	// Unset: zero (the server applies its defaults).
	c, err := config.Load(writeConfig(t, base))
	if err != nil || c.RateLimits.InstallPerMinute != 0 || c.RateLimits.NodeBinaryPerMinute != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = config.Load(writeConfig(t, base+"rate_limits:\n  install_per_minute: 60\n  node_binary_per_minute: 5\n"))
	if err != nil || c.RateLimits.InstallPerMinute != 60 || c.RateLimits.NodeBinaryPerMinute != 5 {
		t.Fatalf("%+v %v", c, err)
	}
	if w := strings.Join(c.Warnings(), "\n"); strings.Contains(w, "rate_limits") {
		t.Fatalf("unexpected warning: %s", w)
	}
	// Negative disables (accepted, with a warning).
	c, err = config.Load(writeConfig(t, base+"rate_limits:\n  node_binary_per_minute: -1\n"))
	if err != nil || c.RateLimits.NodeBinaryPerMinute != -1 {
		t.Fatalf("%+v %v", c, err)
	}
	if w := strings.Join(c.Warnings(), "\n"); !strings.Contains(w, "rate_limits") {
		t.Fatalf("want disabled-limit warning, got %q", w)
	}
	for _, k := range []string{"install_per_minute", "node_binary_per_minute"} {
		_, err := config.Load(writeConfig(t, base+"rate_limits:\n  "+k+": 100001\n"))
		if err == nil || !strings.Contains(err.Error(), "rate_limits."+k) {
			t.Errorf("%s too large: want error naming the key, got %v", k, err)
		}
		_, err = config.Load(writeConfig(t, base+"rate_limits:\n  "+k+": nhieu\n"))
		if err == nil {
			t.Errorf("%s non-integer accepted", k)
		}
	}
}
