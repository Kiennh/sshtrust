// Package config loads the CA server configuration (YAML + env overrides).
package config

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/policy"
)

type CA struct {
	Listen string `yaml:"listen"` // ":8443"
	TLS    struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"tls"`

	Keycloak struct {
		Issuer   string `yaml:"issuer"`   // https://sso.evgcorp.net/realms/<company-realm>
		Audience string `yaml:"audience"` // sshtrust-ca
		// Provisioner: optional dedicated Keycloak client (service account
		// with only realm-management/manage-clients) the CA uses to create
		// and delete the clients of sshtrust-node. Both fields empty =
		// feature off. The secret file is read on every token fetch.
		Provisioner struct {
			ClientID         string `yaml:"client_id"`
			ClientSecretFile string `yaml:"client_secret_file"`
		} `yaml:"provisioner"`
		// Directory: optional dedicated Keycloak client (service account
		// with only realm-management/view-users) the CA uses to search users
		// for the admin portal and to refuse user grants to usernames that do
		// not exist or are disabled. Both fields empty = feature off. Never
		// the provisioner client: manage-clients is far broader.
		Directory struct {
			ClientID         string `yaml:"client_id"`
			ClientSecretFile string `yaml:"client_secret_file"`
		} `yaml:"directory"`
	} `yaml:"keycloak"`

	Database struct {
		DSN string `yaml:"dsn"` // empty = in-memory (dev only)
	} `yaml:"database"`

	// Signer: "local" (dev, key files) or "vault" (production).
	Signer struct {
		Type  string `yaml:"type"`
		Local struct {
			UserCAKey string `yaml:"user_ca_key"`
			HostCAKey string `yaml:"host_ca_key"`
		} `yaml:"local"`
		Vault struct {
			Addr      string `yaml:"addr"`
			UserMount string `yaml:"user_mount"`
			UserRole  string `yaml:"user_role"`
			HostMount string `yaml:"host_mount"`
			HostRole  string `yaml:"host_role"`
			// Token comes from env SSHTRUST_VAULT_TOKEN (AppRole/K8s auth in prod).
		} `yaml:"vault"`
	} `yaml:"signer"`

	AdminGroup  string `yaml:"admin_group"`  // "/sshtrust/admins"
	AutoApprove bool   `yaml:"auto_approve"` // dev only — no MDM, so prod uses admin approval

	Audit struct {
		// RetentionDays: audit_events older than this are deleted, of every
		// kind (CA and node events), EXCEPT events whose serial belongs to a
		// user or host certificate still valid; issued_certs / host_certs rows
		// that expired more than RetentionDays ago are deleted too.
		// 0 = keep forever; otherwise MinAuditRetentionDays..MaxAuditRetentionDays.
		RetentionDays int `yaml:"retention_days"`
	} `yaml:"audit"`

	Policy policy.Config `yaml:"policy"`

	// CORSOrigins: exact browser origins (scheme://host[:port]) allowed to call
	// the API, e.g. the admin portal. Empty = CORS disabled. No wildcards.
	CORSOrigins []string `yaml:"cors_origins"`

	// PublicURL: public base URL of the CA (https, no trailing '/'), e.g.
	// "https://ca.evgcorp.net". It is embedded into the node install script
	// served at GET /install.sh and in the one-time install URLs
	// <public_url>/i/<token> (which also need keycloak.provisioner). Empty =
	// /install.sh, /i/* and /dl/* are disabled (404). http is accepted only
	// for localhost/127.0.0.1 (dev).
	PublicURL string `yaml:"public_url"`
	// NodeDistDir: absolute directory holding the files served at
	// GET /dl/{name} (sshtrust-node-linux-amd64, sshtrust-node-linux-arm64,
	// SHA256SUMS). Required when public_url is set.
	NodeDistDir string `yaml:"node_dist_dir"`

	// RateLimits: per-replica, per-client-IP limits (IPv6: per /64) of the
	// public node install routes. 0 = default, negative = disabled, else
	// 1..MaxRateLimitPerMinute. Keyed by the TCP peer address (no
	// X-Forwarded-For): behind a proxy that hides client IPs all clients
	// share one budget, so limit at the proxy/LB instead.
	RateLimits struct {
		// InstallPerMinute: GET /install.sh, /i/{token} and /dl/SHA256SUMS (default 120).
		InstallPerMinute int `yaml:"install_per_minute"`
		// NodeBinaryPerMinute: GET /dl/sshtrust-node-linux-{amd64,arm64} (default 10).
		NodeBinaryPerMinute int `yaml:"node_binary_per_minute"`
	} `yaml:"rate_limits"`

	// Seed: servers and grants created at startup if missing (dev only).
	Seed Seed `yaml:"seed"`
}

// Seed is applied idempotently at startup: existing servers (by name) and
// grants are left untouched. Entries are validated like admin API input.
// Dev only: it runs only with Enabled: true, and a config that has seed
// entries without Enabled is rejected, so a copied dev config cannot grant
// access in production by accident.
type Seed struct {
	Enabled bool         `yaml:"enabled"`
	Servers []SeedServer `yaml:"servers"`
	Grants  []SeedGrant  `yaml:"grants"`
}

type SeedServer struct {
	Name        string   `yaml:"name"`
	Hostname    string   `yaml:"hostname"`
	Port        int      `yaml:"port"`
	Env         string   `yaml:"env"`
	Description string   `yaml:"description"`
	Accounts    []string `yaml:"accounts"`
	NodeClient  string   `yaml:"node_client"`
}

type SeedGrant struct {
	Server      string `yaml:"server"` // server name
	Account     string `yaml:"account"`
	SubjectType string `yaml:"subject_type"` // user | group
	Subject     string `yaml:"subject"`
	Reason      string `yaml:"reason"`
}

func Load(path string) (*CA, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c CA
	// Parse first, then expand: env values can never become YAML structure.
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := c.expandEnv(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.Signer.Type == "" {
		c.Signer.Type = "local"
	}
	c.Policy.Defaults()
	if c.Keycloak.Issuer == "" || c.Keycloak.Audience == "" {
		return nil, fmt.Errorf("keycloak.issuer and keycloak.audience are required")
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// envRef matches ${NAME} only. Bare $NAME, $1, "$$" and lone '$' are left
// untouched, so secrets such as DSN passwords may contain '$'.
var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv substitutes ${VAR} in the allow-listed string fields below —
// deployment-specific addresses, paths and secrets. Policy and other fields
// are never expanded. Expansion is single-pass (a value containing "${X}" is
// not expanded again). A referenced variable that is unset is an error, so a
// missing SSHTRUST_DB_DSN cannot silently fall back to the in-memory store;
// a variable set to "" expands to "".
func (c *CA) expandEnv() error {
	fields := []struct {
		name string
		v    *string
	}{
		{"listen", &c.Listen},
		{"tls.cert", &c.TLS.Cert},
		{"tls.key", &c.TLS.Key},
		{"keycloak.issuer", &c.Keycloak.Issuer},
		{"keycloak.audience", &c.Keycloak.Audience},
		{"keycloak.provisioner.client_id", &c.Keycloak.Provisioner.ClientID},
		{"keycloak.provisioner.client_secret_file", &c.Keycloak.Provisioner.ClientSecretFile},
		{"keycloak.directory.client_id", &c.Keycloak.Directory.ClientID},
		{"keycloak.directory.client_secret_file", &c.Keycloak.Directory.ClientSecretFile},
		{"database.dsn", &c.Database.DSN},
		{"signer.local.user_ca_key", &c.Signer.Local.UserCAKey},
		{"signer.local.host_ca_key", &c.Signer.Local.HostCAKey},
		{"signer.vault.addr", &c.Signer.Vault.Addr},
		{"public_url", &c.PublicURL},
		{"node_dist_dir", &c.NodeDistDir},
	}
	for _, f := range fields {
		var missing []string
		*f.v = envRef.ReplaceAllStringFunc(*f.v, func(m string) string {
			name := m[2 : len(m)-1]
			val, ok := os.LookupEnv(name)
			if !ok {
				missing = append(missing, name)
			}
			return val
		})
		if len(missing) > 0 {
			return fmt.Errorf("%s: biến môi trường chưa đặt: %s", f.name, strings.Join(missing, ", "))
		}
	}
	return nil
}

// AuditRetention returns audit.retention_days as a duration; 0 = keep forever.
func (c *CA) AuditRetention() time.Duration {
	return time.Duration(c.Audit.RetentionDays) * 24 * time.Hour
}

// Warnings lists risky but permitted settings; the CA logs them at startup.
func (c *CA) Warnings() []string {
	w := c.Policy.HostWarnings()
	if c.PublicURL != "" {
		if u, err := url.Parse(c.Keycloak.Issuer); err == nil && u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
			w = append(w, "keycloak.issuer dùng http: script /install.sh sẽ cho node gửi client secret tới token URL không mã hóa — chỉ chấp nhận ở dev")
		}
		if c.RateLimits.InstallPerMinute < 0 || c.RateLimits.NodeBinaryPerMinute < 0 {
			w = append(w, "rate_limits: đã tắt giới hạn tần suất của /install.sh hoặc /dl/* — chỉ nên làm khi proxy/LB phía trước đã giới hạn")
		}
	}
	return w
}

// NodeClientProvisioning reports whether keycloak.provisioner is configured.
func (c *CA) NodeClientProvisioning() bool {
	return c.Keycloak.Provisioner.ClientID != "" || c.Keycloak.Provisioner.ClientSecretFile != ""
}

// provisionerClientRe: Keycloak client ID of the provisioner.
var provisionerClientRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (c *CA) validateProvisioner() error {
	p := c.Keycloak.Provisioner
	if !c.NodeClientProvisioning() {
		return nil
	}
	if p.ClientID == "" || p.ClientSecretFile == "" {
		return fmt.Errorf("keycloak.provisioner: cần cả client_id và client_secret_file (hoặc bỏ cả hai để tắt tính năng tự tạo client cho node)")
	}
	if !provisionerClientRe.MatchString(p.ClientID) {
		return fmt.Errorf("keycloak.provisioner.client_id %q không hợp lệ: cần khớp %s", p.ClientID, provisionerClientRe)
	}
	if p.ClientID == c.Keycloak.Audience {
		return fmt.Errorf("keycloak.provisioner.client_id không được trùng keycloak.audience: dùng một client riêng chỉ có quyền manage-clients")
	}
	if !filepath.IsAbs(p.ClientSecretFile) || strings.ContainsAny(p.ClientSecretFile, "\x00\n\r") {
		return fmt.Errorf("keycloak.provisioner.client_secret_file phải là đường dẫn tuyệt đối")
	}
	if _, err := keycloakadmin.AdminBaseURL(c.Keycloak.Issuer); err != nil {
		return fmt.Errorf("keycloak.issuer %q (bắt buộc hợp lệ khi bật keycloak.provisioner): %w", c.Keycloak.Issuer, err)
	}
	return nil
}

// UserDirectory reports whether keycloak.directory is configured.
func (c *CA) UserDirectory() bool {
	return c.Keycloak.Directory.ClientID != "" || c.Keycloak.Directory.ClientSecretFile != ""
}

func (c *CA) validateDirectory() error {
	d := c.Keycloak.Directory
	if !c.UserDirectory() {
		return nil
	}
	if d.ClientID == "" || d.ClientSecretFile == "" {
		return fmt.Errorf("keycloak.directory: cần cả client_id và client_secret_file (hoặc bỏ cả hai để tắt thư mục người dùng)")
	}
	if !provisionerClientRe.MatchString(d.ClientID) {
		return fmt.Errorf("keycloak.directory.client_id %q không hợp lệ: cần khớp %s", d.ClientID, provisionerClientRe)
	}
	if d.ClientID == c.Keycloak.Audience {
		return fmt.Errorf("keycloak.directory.client_id không được trùng keycloak.audience: dùng một client riêng chỉ có quyền view-users")
	}
	if d.ClientID == c.Keycloak.Provisioner.ClientID {
		return fmt.Errorf("keycloak.directory.client_id không được trùng keycloak.provisioner.client_id: provisioner có quyền manage-clients, quá rộng cho việc tra cứu người dùng; dùng một client riêng chỉ có quyền view-users")
	}
	if !filepath.IsAbs(d.ClientSecretFile) || strings.ContainsAny(d.ClientSecretFile, "\x00\n\r") {
		return fmt.Errorf("keycloak.directory.client_secret_file phải là đường dẫn tuyệt đối")
	}
	// Lexical check (L-2); symlinks/hard links are caught at startup by
	// CheckSecretFilesDistinct.
	if p := c.Keycloak.Provisioner.ClientSecretFile; p != "" && filepath.Clean(d.ClientSecretFile) == filepath.Clean(p) {
		return fmt.Errorf("keycloak.directory.client_secret_file không được trùng file secret của keycloak.provisioner")
	}
	if _, err := keycloakadmin.AdminBaseURL(c.Keycloak.Issuer); err != nil {
		return fmt.Errorf("keycloak.issuer %q (bắt buộc hợp lệ khi bật keycloak.directory): %w", c.Keycloak.Issuer, err)
	}
	return nil
}

// CheckSecretFilesDistinct fails if keycloak.directory and
// keycloak.provisioner point at the same secret file through symlinks, hard
// links or path tricks that validateDirectory cannot see (L-2). Missing
// files are not an error here (the CA warns about them separately).
func (c *CA) CheckSecretFilesDistinct() error {
	if !c.UserDirectory() || !c.NodeClientProvisioning() {
		return nil
	}
	a, errA := os.Stat(c.Keycloak.Directory.ClientSecretFile)
	b, errB := os.Stat(c.Keycloak.Provisioner.ClientSecretFile)
	if errA != nil || errB != nil {
		return nil
	}
	if os.SameFile(a, b) {
		return fmt.Errorf("keycloak.directory.client_secret_file và keycloak.provisioner.client_secret_file là cùng một file: hai client phải có secret riêng (directory chỉ view-users, provisioner có manage-clients)")
	}
	return nil
}

// TokenURL is the Keycloak token endpoint derived from keycloak.issuer.
func (c *CA) TokenURL() string {
	return strings.TrimSuffix(c.Keycloak.Issuer, "/") + "/protocol/openid-connect/token"
}

// ScriptSafe matches values that may be embedded into the install shell
// script verbatim: no quotes, '$', backticks, ';', '?', '#', whitespace or
// newlines. internal/server re-checks with the same pattern before serving.
var ScriptSafe = regexp.MustCompile(`^[A-Za-z0-9:/._+=-]+$`)

// validatePublicURL accepts "scheme://host[:port][/path]" without a trailing
// '/', only https (http for loopback hosts), and only ScriptSafe characters
// (so IPv6 literals such as [::1] are rejected: '[' is a shell glob char).
func validatePublicURL(raw string) error {
	if !ScriptSafe.MatchString(raw) {
		return fmt.Errorf("chỉ được chứa ký tự [A-Za-z0-9:/._+=-] (giá trị được nhúng vào script shell; không ?, #, khoảng trắng, dấu nháy, $, ;)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("phải là URL tuyệt đối dạng https://host[:port]")
	}
	if strings.HasSuffix(raw, "/") {
		return fmt.Errorf("không được kết thúc bằng '/'")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
	default:
		return fmt.Errorf("phải dùng https (http chỉ được phép với localhost/127.0.0.1 khi dev)")
	}
	return nil
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// LogWarnings writes every Warnings entry at WARN level.
func (c *CA) LogWarnings(log *slog.Logger) {
	for _, w := range c.Warnings() {
		log.Warn("config", "warning", w)
	}
}

const (
	// MinAuditRetentionDays: issued certs must outlive their validity (host
	// certs: up to policy.MaxHostTTL = 90 days) so incidents can be traced.
	MinAuditRetentionDays = 90
	// MaxAuditRetentionDays: ~100 years; larger values are almost certainly typos.
	MaxAuditRetentionDays = 36500
	// MaxRateLimitPerMinute: larger rate_limits values are almost certainly
	// typos (use a negative value to disable a limit).
	MaxRateLimitPerMinute = 100_000
)

// Validate checks semantic constraints after defaults are applied.
func (c *CA) Validate() error {
	if d := c.Audit.RetentionDays; d != 0 && (d < MinAuditRetentionDays || d > MaxAuditRetentionDays) {
		return fmt.Errorf("audit.retention_days phải là 0 (giữ vĩnh viễn) hoặc trong khoảng %d..%d, nhận %d",
			MinAuditRetentionDays, MaxAuditRetentionDays, d)
	}
	if err := c.Policy.Validate(); err != nil {
		return err
	}
	if err := c.validateProvisioner(); err != nil {
		return err
	}
	if err := c.validateDirectory(); err != nil {
		return err
	}
	if !c.Seed.Enabled && (len(c.Seed.Servers) > 0 || len(c.Seed.Grants) > 0) {
		return fmt.Errorf("seed: có servers/grants nhưng thiếu seed.enabled: true — seed chỉ dành cho dev; xóa mục seed hoặc bật rõ ràng")
	}
	// public_url empty = node install feature off; node_dist_dir is then ignored.
	if c.PublicURL != "" {
		if err := validatePublicURL(c.PublicURL); err != nil {
			return fmt.Errorf("public_url %q: %w", c.PublicURL, err)
		}
		if !ScriptSafe.MatchString(c.TokenURL()) {
			return fmt.Errorf("keycloak.issuer %q: khi bật public_url, issuer được nhúng vào script cài node nên chỉ được chứa ký tự [A-Za-z0-9:/._+=-]", c.Keycloak.Issuer)
		}
		if c.NodeDistDir == "" || !filepath.IsAbs(c.NodeDistDir) {
			return fmt.Errorf("node_dist_dir phải là đường dẫn tuyệt đối tới thư mục chứa sshtrust-node-linux-{amd64,arm64} và SHA256SUMS khi đặt public_url")
		}
	}
	for _, l := range []struct {
		name string
		v    int
	}{
		{"rate_limits.install_per_minute", c.RateLimits.InstallPerMinute},
		{"rate_limits.node_binary_per_minute", c.RateLimits.NodeBinaryPerMinute},
	} {
		if l.v > MaxRateLimitPerMinute {
			return fmt.Errorf("%s phải ≤ %d (0 = mặc định, số âm = tắt giới hạn), nhận %d", l.name, MaxRateLimitPerMinute, l.v)
		}
	}
	for i, o := range c.CORSOrigins {
		if err := validateOrigin(o); err != nil {
			return fmt.Errorf("cors_origins[%d] %q: %w", i, o, err)
		}
	}
	return nil
}

// validateOrigin accepts exactly "scheme://host[:port]" with scheme http or
// https: what browsers send in the Origin header. No wildcard, path, query,
// userinfo or trailing slash.
func validateOrigin(o string) error {
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		strings.ContainsAny(o, "*?# ") || o != strings.ToLower(u.Scheme)+"://"+u.Host {
		return fmt.Errorf("origin phải có dạng chính xác scheme://host[:port] (http/https), không wildcard, không path")
	}
	if u.Host != strings.ToLower(u.Host) {
		return fmt.Errorf("host của origin phải viết thường")
	}
	return nil
}
