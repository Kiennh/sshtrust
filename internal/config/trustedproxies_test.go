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
