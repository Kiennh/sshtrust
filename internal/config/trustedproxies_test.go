package config

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTrustedProxiesDefaultEmpty(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.HTTP.TrustedProxies) != 0 || len(c.TrustedProxyPrefixes()) != 0 {
		t.Fatalf("default must trust no proxy: %v", c.HTTP.TrustedProxies)
	}
}

func TestTrustedProxiesLoad(t *testing.T) {
	c, err := loadBody(t, "http:\n  trusted_proxies: [\"172.18.0.0/16\", \"10.1.2.3\", \"fd00::/8\", \"::1\", \"172.19.5.7/16\", \"::ffff:192.0.2.0/120\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range c.TrustedProxyPrefixes() {
		got = append(got, p.String())
	}
	want := "172.18.0.0/16 10.1.2.3/32 fd00::/8 ::1/128 172.19.0.0/16 192.0.2.0/24"
	if strings.Join(got, " ") != want {
		t.Fatalf("prefixes = %v, want %s", got, want)
	}
	if !c.TrustedProxyPrefixes()[0].Contains(netip.MustParseAddr("172.18.9.9")) {
		t.Fatal("172.18.0.0/16 must contain 172.18.9.9")
	}
}

func TestTrustedProxiesRejectsInvalid(t *testing.T) {
	for _, bad := range []string{
		`"not-an-ip"`, `"10.0.0.0/33"`, `"10.0.0.0/"`, `"10.0.0.0/8/8"`, `""`, `"::/129"`,
		`"0.0.0.0/0"`, `"::/0"`, `"::ffff:0:0/80"`, `"example.com"`, `"10.0.0.1:443"`,
	} {
		_, err := loadBody(t, "http:\n  trusted_proxies: ["+bad+"]\n")
		if err == nil || !strings.Contains(err.Error(), "http.trusted_proxies") {
			t.Errorf("%s accepted or wrong error: %v", bad, err)
		}
	}
}

// Behind a TLS-terminating proxy (public_url https, no tls block) an empty
// http.trusted_proxies is warned about at startup: every request would carry
// the proxy's address.
func TestTrustedProxiesEmptyBehindProxyWarns(t *testing.T) {
	const marker = "http.trusted_proxies rỗng"
	has := func(c *CA) bool { return strings.Contains(strings.Join(c.Warnings(), "\n"), marker) }
	mk := func(publicURL, tlsCert string, proxies ...string) *CA {
		c := &CA{PublicURL: publicURL}
		c.TLS.Cert = tlsCert
		c.HTTP.TrustedProxies = proxies
		return c
	}
	if c := mk("https://ca.example.test", ""); !has(c) {
		t.Errorf("https public_url, plain-HTTP listener, no proxies: no warning in %q", c.Warnings())
	}
	if c := mk("HTTPS://ca.example.test", ""); !has(c) {
		t.Errorf("scheme is case-insensitive: no warning in %q", c.Warnings())
	}
	for name, c := range map[string]*CA{
		"proxy listed":      mk("https://ca.example.test", "", "198.18.250.2/32"),
		"CA serves TLS":     mk("https://ca.example.test", "/etc/sshtrust/tls/tls.crt"),
		"no public_url":     mk("", ""),
		"http public_url":   mk("http://ca.example.test", ""),
		"dev loopback http": mk("http://127.0.0.1:8443", ""),
	} {
		if has(c) {
			t.Errorf("%s: unexpected warning in %q", name, c.Warnings())
		}
	}
}

// The prod example ships with the pinned Caddy address enabled (compose prod
// marks it mandatory) and so does its copy under deploy/prod.
func TestProdExampleTrustsPinnedCaddy(t *testing.T) {
	t.Setenv("SSHTRUST_DB_DSN", "postgres://x")
	for _, path := range []string{"../../configs/ca.prod.example.yaml", "../../deploy/prod/ca.prod.example.yaml"} {
		c, err := Load(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(c.HTTP.TrustedProxies) != 1 || c.HTTP.TrustedProxies[0] != "198.18.250.2/32" {
			t.Errorf("%s: trusted_proxies = %v", path, c.HTTP.TrustedProxies)
		}
		if ps := c.TrustedProxyPrefixes(); len(ps) != 1 || ps[0].String() != "198.18.250.2/32" {
			t.Errorf("%s: prefixes = %v", path, ps)
		}
	}
}
