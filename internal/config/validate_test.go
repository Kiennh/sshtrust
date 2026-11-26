package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadBody(t *testing.T, body string) (*CA, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.yaml")
	if err := os.WriteFile(p, []byte("keycloak:\n  issuer: https://sso.example.test/realms/corp\n  audience: sshtrust-ca\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestAuditRetentionDays(t *testing.T) {
	ok := map[string]int{"": 0, "audit:\n  retention_days: 0\n": 0, "audit:\n  retention_days: 90\n": 90, "audit:\n  retention_days: 365\n": 365, "audit:\n  retention_days: 36500\n": 36500}
	for body, want := range ok {
		c, err := loadBody(t, body)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if c.Audit.RetentionDays != want {
			t.Fatalf("%q: got %d", body, c.Audit.RetentionDays)
		}
	}
	for _, d := range []string{"-1", "1", "89", "36501", "abc"} {
		if _, err := loadBody(t, "audit:\n  retention_days: "+d+"\n"); err == nil {
			t.Errorf("retention_days %s accepted", d)
		} else if d != "abc" && !strings.Contains(err.Error(), "audit.retention_days") {
			t.Errorf("retention_days %s: error should name the field, got %v", d, err)
		}
	}
}

func TestPolicyHostsValidatedOnLoad(t *testing.T) {
	c, err := loadBody(t, "policy:\n  hosts:\n    - client: sshtrust-node-prod\n      hostnames: [\"*.prod.evg.internal\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy.HostTTL != 30*24*time.Hour || len(c.Policy.Hosts) != 1 {
		t.Fatalf("policy %+v", c.Policy)
	}
	for _, body := range []string{
		"policy:\n  hosts:\n    - client: n\n      hostnames: [\"*\"]\n",
		"policy:\n  hosts:\n    - hostnames: [\"*.prod.evg.internal\"]\n",
		"policy:\n  host_ttl: 2160h1s\n",
		"policy:\n  require_attestation: maybe\n",
	} {
		if _, err := loadBody(t, body); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

// The shipped config files must stay loadable.
func TestShippedConfigsLoad(t *testing.T) {
	t.Setenv("SSHTRUST_DB_DSN", "postgres://x")
	files, _ := filepath.Glob("../../configs/*.yaml")
	if len(files) == 0 {
		t.Fatal("no configs found")
	}
	for _, f := range files {
		c, err := Load(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if c.Audit.RetentionDays == 0 {
			t.Errorf("%s: audit.retention_days should be set explicitly", f)
		}
	}
}

func TestKeycloakProvisioner(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil || c.NodeClientProvisioning() {
		t.Fatalf("default must be off: %v", err)
	}
	t.Setenv("PROV_SECRET_FILE", "/run/secrets/prov")
	c, err = loadBody(t, "  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: ${PROV_SECRET_FILE}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.NodeClientProvisioning() || c.Keycloak.Provisioner.ClientSecretFile != "/run/secrets/prov" {
		t.Fatalf("provisioner = %+v", c.Keycloak.Provisioner)
	}
	for _, body := range []string{
		"  provisioner:\n    client_id: sshtrust-provisioner\n",
		"  provisioner:\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: \"bad id\"\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: \"x;rm\"\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: sshtrust-ca\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: relative/prov\n",
		"  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: ${PROV_UNSET_VAR}\n",
	} {
		if _, err := loadBody(t, body); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
	// The provisioner secret travels to the issuer host: http only for loopback.
	for issuer, ok := range map[string]bool{
		"https://sso.example.test/realms/corp": true,
		"http://localhost:8080/realms/dev":     true,
		"http://keycloak:8080/realms/dev":      false,
		"https://sso.example.test/":            false,
	} {
		p := filepath.Join(t.TempDir(), "ca.yaml")
		os.WriteFile(p, []byte("keycloak:\n  issuer: "+issuer+"\n  audience: sshtrust-ca\n  provisioner:\n    client_id: p\n    client_secret_file: /s\n"), 0o600)
		if _, err := Load(p); (err == nil) != ok {
			t.Errorf("issuer %s: err=%v, want ok=%v", issuer, err, ok)
		}
	}
}

func TestKeycloakDirectory(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil || c.UserDirectory() {
		t.Fatalf("default must be off: %v", err)
	}
	t.Setenv("DIR_SECRET_FILE", "/run/secrets/dir")
	c, err = loadBody(t, "  directory:\n    client_id: sshtrust-directory\n    client_secret_file: ${DIR_SECRET_FILE}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.UserDirectory() || c.NodeClientProvisioning() || c.Keycloak.Directory.ClientID != "sshtrust-directory" ||
		c.Keycloak.Directory.ClientSecretFile != "/run/secrets/dir" {
		t.Fatalf("directory = %+v", c.Keycloak.Directory)
	}
	// Together with the provisioner: distinct clients and secret files.
	both := "  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: /run/secrets/prov\n"
	if c, err := loadBody(t, both+"  directory:\n    client_id: sshtrust-directory\n    client_secret_file: /run/secrets/dir\n"); err != nil || !c.UserDirectory() || !c.NodeClientProvisioning() {
		t.Fatalf("provisioner + directory: %v", err)
	}
	for body, wantInErr := range map[string]string{
		"  directory:\n    client_id: sshtrust-directory\n":                                                    "cần cả client_id và client_secret_file",
		"  directory:\n    client_secret_file: /run/secrets/dir\n":                                             "cần cả client_id và client_secret_file",
		"  directory:\n    client_id: \"bad id\"\n    client_secret_file: /run/secrets/dir\n":                  "client_id",
		"  directory:\n    client_id: sshtrust-ca\n    client_secret_file: /run/secrets/dir\n":                 "keycloak.audience",
		"  directory:\n    client_id: sshtrust-directory\n    client_secret_file: relative/dir\n":              "đường dẫn tuyệt đối",
		"  directory:\n    client_id: sshtrust-directory\n    client_secret_file: ${DIR_UNSET_VAR}\n":          "DIR_UNSET_VAR",
		both + "  directory:\n    client_id: sshtrust-provisioner\n    client_secret_file: /run/secrets/dir\n": "keycloak.provisioner.client_id",
		both + "  directory:\n    client_id: sshtrust-directory\n    client_secret_file: /run/secrets/prov\n":  "file secret của keycloak.provisioner",
	} {
		_, err := loadBody(t, body)
		if err == nil {
			t.Errorf("accepted %q", body)
		} else if !strings.Contains(err.Error(), wantInErr) {
			t.Errorf("%q: error %q should mention %q", body, err, wantInErr)
		}
	}
	// The directory secret travels to the issuer host: http only for loopback.
	for issuer, ok := range map[string]bool{
		"https://sso.example.test/realms/corp": true,
		"http://localhost:8080/realms/dev":     true,
		"http://keycloak:8080/realms/dev":      false,
		"https://sso.example.test/":            false,
	} {
		p := filepath.Join(t.TempDir(), "ca.yaml")
		os.WriteFile(p, []byte("keycloak:\n  issuer: "+issuer+"\n  audience: sshtrust-ca\n  directory:\n    client_id: d\n    client_secret_file: /s\n"), 0o600)
		if _, err := Load(p); (err == nil) != ok {
			t.Errorf("issuer %s: err=%v, want ok=%v", issuer, err, ok)
		}
	}
}

// L-2: the same secret file reached through another spelling, a symlink or
// a hard link is refused.
func TestKeycloakDirectorySecretDistinct(t *testing.T) {
	prov := "  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: /run/secrets/prov\n"
	for _, alias := range []string{"/run//secrets/prov", "/run/secrets/./prov", "/run/x/../secrets/prov", "/run/secrets/prov/"} {
		if _, err := loadBody(t, prov+"  directory:\n    client_id: sshtrust-directory\n    client_secret_file: "+alias+"\n"); err == nil ||
			!strings.Contains(err.Error(), "file secret của keycloak.provisioner") {
			t.Errorf("alias %q: err = %v", alias, err)
		}
	}

	dir := t.TempDir()
	provFile := filepath.Join(dir, "prov")
	if err := os.WriteFile(provFile, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "dir")
	os.WriteFile(other, []byte("s"), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(provFile, link); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(dir, "hard")
	if err := os.Link(provFile, hard); err != nil {
		t.Fatal(err)
	}
	cfg := func(dirFile string) *CA {
		c := &CA{}
		c.Keycloak.Provisioner.ClientID, c.Keycloak.Provisioner.ClientSecretFile = "p", provFile
		c.Keycloak.Directory.ClientID, c.Keycloak.Directory.ClientSecretFile = "d", dirFile
		return c
	}
	for _, same := range []string{link, hard} {
		if err := cfg(same).CheckSecretFilesDistinct(); err == nil {
			t.Errorf("%s: same file accepted", same)
		}
	}
	for _, ok := range []string{other, filepath.Join(dir, "missing")} {
		if err := cfg(ok).CheckSecretFilesDistinct(); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	// Only one feature on: nothing to compare.
	c := cfg(link)
	c.Keycloak.Provisioner.ClientID, c.Keycloak.Provisioner.ClientSecretFile = "", ""
	if err := c.CheckSecretFilesDistinct(); err != nil {
		t.Error(err)
	}
}
