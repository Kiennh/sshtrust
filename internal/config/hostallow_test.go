package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/config"
)

func TestHostAllowConfig(t *testing.T) {
	dev, err := config.Load(config.WithPortalClient(t, "../../configs/ca.dev.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(dev.Policy.HostAllow, []string{"*.dev.evg.internal", "localhost"}) {
		t.Errorf("dev host_allow %v", dev.Policy.HostAllow)
	}
	// The dev seed server (localhost, node client) is within host_allow.
	if err := dev.Policy.CheckServerHostname(dev.Seed.Servers[0].Hostname); err != nil {
		t.Errorf("dev seed server: %v", err)
	}
	t.Setenv("SSHTRUST_DB_DSN", "postgres://x")
	prod, err := config.Load("../../configs/ca.prod.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prod.Policy.HostAllow, []string{"*.prod.evg.internal"}) {
		t.Errorf("prod host_allow %v", prod.Policy.HostAllow)
	}
	for _, w := range prod.Warnings() {
		if strings.Contains(w, "host_allow") {
			t.Errorf("prod example must not warn about host_allow: %s", w)
		}
	}

	if _, err := config.Load(writeConfig(t, minimalValid+"policy:\n  required_acr: \"2\"\n  host_allow: [\"*.internal\"]\n")); err == nil ||
		!strings.Contains(err.Error(), "host_allow") {
		t.Errorf("too broad host_allow accepted: %v", err)
	}
	c, err := config.Load(writeConfig(t, minimalValid+"policy:\n  required_acr: \"2\"\n  host_allow: [\"*.evg.internal\", \"ads3\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(c.Warnings(), "\n"); !strings.Contains(w, `policy.host_allow[0] "*.evg.internal"`) {
		t.Errorf("broad pattern not warned: %s", w)
	}
}
