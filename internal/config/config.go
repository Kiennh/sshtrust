// Package config loads the CA server configuration (YAML + env overrides).
package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/policy"
)

type CA struct {
	// dsnEnv: names of the environment variables database.dsn referenced
	// (filled by expandEnv); see DSNEnvVars.
	dsnEnv []string

	Listen string `yaml:"listen"` // ":8443"
	TLS    struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"tls"`

	// HTTP: settings of the HTTP listener behind a reverse proxy.
	HTTP struct {
		// TrustedProxies: CIDRs (or single IPs) of the reverse proxies / load
		// balancers directly in front of the CA, e.g. ["172.18.0.0/16"] for
		// the Docker network of Caddy. Only when the TCP peer is in this list
		// is X-Forwarded-For read, and then the rightmost entry NOT in the
		// list is the client (the left part is client-supplied and ignored).
		// That address keys the per-IP rate limits and is stored as
		// remote_addr in audit and issued_certs. Empty (default) = never
		// trust X-Forwarded-For: behind a proxy every request then shares
		// the proxy's address. Must list only proxies you control, and the
		// proxy must overwrite (not append to) X-Forwarded-For from untrusted
		// clients or be the only way to reach the CA (see docs/vi/dev/keys.md).
		TrustedProxies []string `yaml:"trusted_proxies"`
	} `yaml:"http"`

	Keycloak struct {
		Issuer   string `yaml:"issuer"`   // https://sso.evgcorp.net/realms/<company-realm>
		Audience string `yaml:"audience"` // sshtrust-ca
		// AdminAPI: the CA calls the Keycloak Admin REST API with the access
		// token of the admin making the request (no service account, no
		// secret): to create/delete/rotate the Keycloak clients of
		// sshtrust-node (admin needs realm-management/manage-clients) and to
		// search/look up users for grants (view-users). Default false.
		AdminAPI bool `yaml:"admin_api"`
		// AdminPortalClient: clientId (azp) of the admin portal. Required in
		// every configuration: every /v1/admin/* request needs a token whose
		// azp is this client or AdminElevatedClient; tokens of any other
		// client (e.g. the CLI sshtrust-client) are always refused.
		AdminPortalClient string `yaml:"admin_portal_client"`
		// AdminElevatedClient: clientId of the "elevated" admin client, whose
		// short-lived tokens (obtained only through a fresh login) carry
		// realm-management/manage-clients. When set, dangerous admin
		// operations need azp == this client in addition to a recent
		// auth_time. Required with admin_api, optional without it; must
		// differ from AdminPortalClient and keycloak.audience.
		AdminElevatedClient string `yaml:"admin_elevated_client"`
		// ClientID: clientId of the public (PKCE) OIDC client used by the
		// CLI and the macOS app to log in. Not a secret: served unauthenticated
		// at GET /v1/client-config so clients only need the CA URL. Default
		// DefaultClientID; must differ from keycloak.audience,
		// admin_portal_client and admin_elevated_client (a CLI token must
		// never be accepted as an admin token).
		ClientID string `yaml:"client_id"`
		// IOSClientID: clientId of the public (PKCE) OIDC client of the iOS
		// app (redirect sshtrust://callback), served at
		// GET /v1/client-config?platform=ios (API 0.12.0). Empty = use
		// ClientID (one Keycloak client that carries both redirect URIs).
		// Validated like ClientID; it may EQUAL ClientID but must differ
		// from audience, admin_portal_client and admin_elevated_client.
		IOSClientID string `yaml:"ios_client_id"`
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
	// AdminReauthMaxAge: dangerous admin operations (server.AdminReauthOps)
	// need the admin's last login (auth_time) to be at most this old.
	// Default DefaultAdminReauthMaxAge; MinAdminReauthMaxAge..MaxAdminReauthMaxAge.
	AdminReauthMaxAge time.Duration `yaml:"admin_reauth_max_age"`

	Audit struct {
		// RetentionDays: audit_events older than this are deleted, of every
		// kind (CA and node events), EXCEPT events whose serial belongs to a
		// user or host certificate still valid; issued_certs / host_certs rows
		// that expired more than RetentionDays ago are deleted too.
		// 0 = keep forever; otherwise MinAuditRetentionDays..MaxAuditRetentionDays.
		RetentionDays int `yaml:"retention_days"`
	} `yaml:"audit"`

	Policy policy.Config `yaml:"policy"`

	// Workload: SSH for CI runners and AI agents (docs/vi/dev/plans/agent-clients.md).
	// Holds only the trusted token issuers and the safety ceilings; access
	// entries and exec profiles live in the database and are edited by
	// administrators in the portal. Disabled by default. There is no option
	// to approve anything automatically, and unknown keys in this block are
	// refused so a mistyped or invented one cannot pass silently.
	Workload policy.WorkloadConfig `yaml:"workload"`

	// CORSOrigins: exact browser origins (scheme://host[:port]) allowed to call
	// the API, e.g. the admin portal. Empty = CORS disabled. No wildcards.
	CORSOrigins []string `yaml:"cors_origins"`

	// PublicURL: public base URL of the CA (https, no trailing '/'), e.g.
	// "https://ca.evgcorp.net". It is embedded into the node install script
	// served at GET /install.sh and in the one-time install URLs
	// <public_url>/i/<token> (which also need keycloak.admin_api). Empty =
	// /install.sh, /i/* and /dl/* are disabled (404). http is accepted only
	// for localhost/127.0.0.1 (dev).
	PublicURL string `yaml:"public_url"`
	// NodeDistDir: absolute directory holding the files served at
	// GET /dl/{name} (sshtrust-node-linux-amd64, sshtrust-node-linux-arm64,
	// SHA256SUMS). Required when public_url is set.
	NodeDistDir string `yaml:"node_dist_dir"`

	// RateLimits: per-replica, per-client-IP limits (IPv6: per /64) of the
	// public node install routes. 0 = default, negative = disabled, else
	// 1..MaxRateLimitPerMinute. Keyed by the TCP peer address, or by the
	// X-Forwarded-For client when the peer is in http.trusted_proxies: behind
	// a proxy without trusted_proxies all clients share one budget.
	RateLimits struct {
		// InstallPerMinute: GET /install.sh, /i/{token} and /dl/SHA256SUMS
		// (default 120).
		InstallPerMinute int `yaml:"install_per_minute"`
		// ClientConfigPerMinute: GET /v1/client-config, its own budget
		// separate from InstallPerMinute (default 120).
		ClientConfigPerMinute int `yaml:"client_config_per_minute"`
		// NodeBinaryPerMinute: GET /dl/sshtrust-node-linux-{amd64,arm64} (default 10).
		NodeBinaryPerMinute int `yaml:"node_binary_per_minute"`
		// KRLPerMinute: GET /v1/krl and /v1/krl/host together (default 120).
		KRLPerMinute int `yaml:"krl_per_minute"`
		// AuthFailedPerMinute: requests failing bearer authentication per
		// client IP, on every endpoint behind auth (default 120). Past it a
		// failed request gets 429 instead of 401; a valid token is never
		// refused (docs/vi/dev/keys.md section 12).
		AuthFailedPerMinute int `yaml:"auth_failed_per_minute"`
	} `yaml:"rate_limits"`

	// ExposeHostPattern: whether GET /v1/client-config (public, no token)
	// serves host_pattern, the list of every hostname/IP/glob the CA may
	// issue host certificates for (host_allow ∪ policy.hosts). Default true
	// (nil). false = the field is omitted: clients then write no
	// @cert-authority line and do not enforce host certificates (hosts
	// without a certificate are still handled by TOFU), at the price of the
	// zero-config first run. Turn it off when the host inventory itself is sensitive.
	ExposeHostPattern *bool `yaml:"expose_host_pattern"`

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
	SubjectType string `yaml:"subject_type"` // user | group | role (device: admin portal only)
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
	if err := rejectRemovedKeys(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := strictWorkloadKeys(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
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
	if c.Keycloak.ClientID == "" {
		c.Keycloak.ClientID = DefaultClientID
	}
	c.Policy.Defaults()
	c.Workload.Defaults()
	if c.AdminReauthMaxAge == 0 {
		c.AdminReauthMaxAge = DefaultAdminReauthMaxAge
	}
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
		{"keycloak.admin_portal_client", &c.Keycloak.AdminPortalClient},
		{"keycloak.admin_elevated_client", &c.Keycloak.AdminElevatedClient},
		{"keycloak.client_id", &c.Keycloak.ClientID},
		{"keycloak.ios_client_id", &c.Keycloak.IOSClientID},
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
			if f.name == "database.dsn" {
				c.dsnEnv = append(c.dsnEnv, name)
			}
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

// TrustedProxyPrefixes returns http.trusted_proxies parsed (Validate has
// already accepted it; an invalid entry is skipped here, never trusted).
func (c *CA) TrustedProxyPrefixes() []netip.Prefix {
	ps, err := ParseTrustedProxies(c.HTTP.TrustedProxies)
	if err != nil {
		return nil
	}
	return ps
}

// ParseTrustedProxies parses http.trusted_proxies: CIDRs ("10.0.0.0/8",
// "fd00::/8") or single IPs ("172.18.0.2" = /32, "::1" = /128). Prefixes are
// masked and IPv4-mapped IPv6 forms are folded to IPv4. A /0 is rejected
// (it would trust every peer, i.e. no proxy at all).
func ParseTrustedProxies(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for i, raw := range list {
		s := strings.TrimSpace(raw)
		var p netip.Prefix
		if strings.Contains(s, "/") {
			var err error
			if p, err = netip.ParsePrefix(s); err != nil {
				return nil, fmt.Errorf("http.trusted_proxies[%d] %q không phải CIDR hợp lệ (vd 172.18.0.0/16, fd00::/8)", i, raw)
			}
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("http.trusted_proxies[%d] %q không phải CIDR hoặc địa chỉ IP hợp lệ", i, raw)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		a := p.Addr().WithZone("")
		bits := p.Bits()
		if a.Is4In6() {
			a, bits = a.Unmap(), bits-96
			if bits < 0 {
				return nil, fmt.Errorf("http.trusted_proxies[%d] %q: tiền tố IPv4-mapped phải dài ít nhất /96", i, raw)
			}
		}
		if bits == 0 {
			return nil, fmt.Errorf("http.trusted_proxies[%d] %q: /0 sẽ tin mọi địa chỉ; chỉ liệt kê proxy do bạn kiểm soát", i, raw)
		}
		out = append(out, netip.PrefixFrom(a, bits).Masked())
	}
	return out, nil
}

// AuditRetention returns audit.retention_days as a duration; 0 = keep forever.
func (c *CA) AuditRetention() time.Duration {
	return time.Duration(c.Audit.RetentionDays) * 24 * time.Hour
}

// Warnings lists risky but permitted settings; the CA logs them at startup.
func (c *CA) Warnings() []string {
	w := c.Policy.Warnings()
	if c.AutoApprove {
		w = append(w, "auto_approve: true — thiết bị đăng ký xong là active ngay, không cần admin duyệt: bất kỳ ai đăng nhập Keycloak "+
			"đều có thiết bị dùng được để xin chứng chỉ (nhận mọi grant của mình); chỉ dùng ở dev, production phải để false")
	}
	// admin_portal_client is always required (Validate); admin_elevated_client
	// only with admin_api.
	if c.Keycloak.AdminElevatedClient == "" {
		w = append(w, "keycloak.admin_elevated_client chưa đặt: thao tác admin nguy hiểm chỉ cần đăng nhập gần đây, "+
			"không cần token của client nâng quyền; nên đặt")
	}
	if c.Signer.Type == "vault" && plainHTTPToRemote(c.Signer.Vault.Addr) {
		w = append(w, "signer.vault.addr dùng http tới host không phải loopback hay tên service một nhãn: token Vault và yêu cầu ký đi qua mạng không mã hóa — "+
			"chỉ chấp nhận trong mạng nội bộ tin cậy (vd compose); ngoài đó dùng https")
	}
	if c.PublicURL != "" {
		if u, err := url.Parse(c.Keycloak.Issuer); err == nil && u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
			w = append(w, "keycloak.issuer dùng http: script /install.sh sẽ cho node gửi client secret tới token URL không mã hóa — chỉ chấp nhận ở dev")
		}
		if c.RateLimits.InstallPerMinute < 0 || c.RateLimits.NodeBinaryPerMinute < 0 {
			w = append(w, "rate_limits: đã tắt giới hạn tần suất của /install.sh hoặc /dl/* — chỉ nên làm khi proxy/LB phía trước đã giới hạn")
		}
	}
	// Clients take no local override: host_pattern from /v1/client-config is
	// their only source, and the iOS app refuses a bare "*".
	if !c.HostPatternExposed() {
		w = append(w, "expose_host_pattern: false: /v1/client-config bỏ host_pattern; client không ghi @cert-authority và không ép host cert (host chưa có cert vẫn dùng TOFU), app iOS KHÔNG xác minh được host key bằng host cert; nên bật lại expose_host_pattern")
	} else if len(c.Policy.HostAllow) == 0 && !c.hasPolicyHostnames() {
		w = append(w, "policy.host_allow và policy.hosts đều rỗng: /v1/client-config không có host_pattern (trừ khi admin thêm mẫu qua /v1/admin/host-allow), app iOS sẽ không xác minh được host key")
	}
	// A public https URL while the CA itself serves plain HTTP (no tls
	// block) means a proxy terminates TLS in front of it. Without
	// http.trusted_proxies every request then carries the proxy's address:
	// the per-IP rate limits become one budget for the whole Internet and the
	// audit/cert remote_addr records only the proxy (docs/vi/dev/keys.md section 10).
	if len(c.HTTP.TrustedProxies) == 0 && c.TLS.Cert == "" && strings.HasPrefix(strings.ToLower(c.PublicURL), "https://") {
		w = append(w, "http.trusted_proxies rỗng trong khi public_url là https và CA không tự bật TLS (có reverse proxy phía trước): "+
			"CA không đọc X-Forwarded-For nên mọi request mang địa chỉ của proxy — giới hạn tần suất theo IP thành MỘT ngân sách chung cho cả Internet "+
			"(một người ngoài làm mọi node/client nhận 429) và remote_addr trong audit/chứng chỉ chỉ ghi IP proxy; đặt http.trusted_proxies = IP của proxy (docs/vi/dev/keys.md mục 11)")
	}
	if c.RateLimits.KRLPerMinute < 0 {
		w = append(w, "rate_limits.krl_per_minute: đã tắt giới hạn tần suất của /v1/krl và /v1/krl/host (công khai, mỗi lần dựng chạy ssh-keygen; có cache 5 giây) — chỉ nên làm khi proxy/LB phía trước đã giới hạn")
	}
	if c.RateLimits.ClientConfigPerMinute < 0 {
		w = append(w, "rate_limits.client_config_per_minute: đã tắt giới hạn tần suất của /v1/client-config (công khai) — chỉ nên làm khi proxy/LB phía trước đã giới hạn")
	}
	return w
}

// hasPolicyHostnames reports whether any policy.hosts rule lists a hostname.
func (c *CA) hasPolicyHostnames() bool {
	for _, r := range c.Policy.Hosts {
		if len(r.Hostnames) > 0 {
			return true
		}
	}
	return false
}

// removedKeycloakKeys were replaced by keycloak.admin_api: the CA no longer
// holds a Keycloak service account of its own.
var removedKeycloakKeys = []string{"provisioner", "directory"}

// rejectRemovedKeys refuses a config that still sets keycloak.provisioner or
// keycloak.directory (even empty): yaml.Unmarshal ignores unknown keys, and
// silently dropping them would turn the features off without notice.
func rejectRemovedKeys(b []byte) error {
	var probe struct {
		Keycloak map[string]yaml.Node `yaml:"keycloak"`
	}
	if err := yaml.Unmarshal(b, &probe); err != nil {
		return nil // shape errors are reported by the main parse
	}
	var found []string
	for _, k := range removedKeycloakKeys {
		if _, ok := probe.Keycloak[k]; ok {
			found = append(found, "keycloak."+k)
		}
	}
	if len(found) == 0 {
		return nil
	}
	return fmt.Errorf("%s không còn được hỗ trợ: CA không dùng service account riêng nữa mà gọi Keycloak Admin API bằng chính token của admin đang đăng nhập. "+
		"Xóa %s khỏi file cấu hình, đặt keycloak.admin_api: true, rồi trên Keycloak cấp cho nhóm admin (admin_group) các role của client realm-management: "+
		"manage-clients (tự tạo/xóa/xoay client node) và view-users (tra cứu người dùng); sau đó có thể xóa các client service account cũ (provisioner/directory) và file secret của chúng",
		strings.Join(found, ", "), strings.Join(found, ", "))
}

// strictWorkloadKeys decodes the `workload:` block with unknown keys refused
// (the rest of the file is read leniently, as before). A typo such as
// `sensitive_approval: 2` would otherwise silently leave the default in
// force, and an invented key like `auto_approve` must never look accepted.
func strictWorkloadKeys(b []byte) error {
	var probe struct {
		Workload yaml.Node `yaml:"workload"`
	}
	if err := yaml.Unmarshal(b, &probe); err != nil || probe.Workload.Kind == 0 {
		return nil // shape errors are reported by the main parse
	}
	raw, err := yaml.Marshal(&probe.Workload)
	if err != nil {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var w policy.WorkloadConfig
	if err := dec.Decode(&w); err != nil {
		return fmt.Errorf("workload: %w (khóa không tồn tại hoặc sai kiểu; không có tùy chọn tự duyệt)", err)
	}
	return nil
}

// validateWorkload fills keycloak issuers and checks the workload block. Its
// issuers use https only (also enforced by Validate in policy) and every kind
// that serves several organisations needs require_claims.
func (c *CA) validateWorkload() error {
	c.Workload.FillKeycloak(c.Keycloak.Issuer)
	if err := c.Workload.Validate(c.Keycloak.Issuer); err != nil {
		return err
	}
	// A workload token of kind keycloak is signed by the same realm as user
	// tokens; the audience is what tells them apart (L1).
	for _, is := range c.Workload.Issuers {
		if is.Kind == authn.IssuerKeycloak && is.Audience == c.Keycloak.Audience {
			return fmt.Errorf("workload.issuers[%s].audience không được trùng keycloak.audience (%s): "+
				"token người dùng sẽ được nhận như token workload", is.Name, c.Keycloak.Audience)
		}
	}
	return nil
}

// adminClientRe: Keycloak clientId shape (same as node clients).
var adminClientRe = regexp.MustCompile(keycloakadmin.ClientIDPattern)

// DefaultClientID is keycloak.client_id when left empty: the public OIDC
// client of the CLI / macOS app.
const DefaultClientID = "sshtrust-client"

// EffectiveClientID is keycloak.client_id, or DefaultClientID when empty
// (Load fills it in; this also covers a CA built without Load).
func (c *CA) EffectiveClientID() string {
	if c.Keycloak.ClientID == "" {
		return DefaultClientID
	}
	return c.Keycloak.ClientID
}

// EffectiveIOSClientID is keycloak.ios_client_id, or EffectiveClientID when
// empty (one Keycloak client serving both desktop and iOS redirect URIs).
func (c *CA) EffectiveIOSClientID() string {
	if c.Keycloak.IOSClientID == "" {
		return c.EffectiveClientID()
	}
	return c.Keycloak.IOSClientID
}

// HostPatternExposed reports whether /v1/client-config may serve host_pattern
// (expose_host_pattern, default true).
func (c *CA) HostPatternExposed() bool {
	return c.ExposeHostPattern == nil || *c.ExposeHostPattern
}

// validateClientID checks keycloak.client_id (empty = DefaultClientID) and
// keycloak.ios_client_id (empty = client_id): each a Keycloak clientId,
// distinct from the CA audience and from both admin clients, so that a token
// of the CLI/app client can never pass the admin azp check or be mistaken
// for the audience. ios_client_id may equal client_id.
func (c *CA) validateClientID() error {
	k := c.Keycloak
	for _, f := range []struct{ name, v string }{
		{"keycloak.client_id", c.EffectiveClientID()},
		{"keycloak.ios_client_id", c.EffectiveIOSClientID()},
	} {
		if !adminClientRe.MatchString(f.v) {
			return fmt.Errorf("%s %q không hợp lệ: cần khớp %s", f.name, f.v, adminClientRe)
		}
		for _, o := range []struct{ name, v string }{
			{"keycloak.audience", k.Audience},
			{"keycloak.admin_portal_client", k.AdminPortalClient},
			{"keycloak.admin_elevated_client", k.AdminElevatedClient},
		} {
			if o.v != "" && o.v == f.v {
				return fmt.Errorf("%s (%s) không được trùng %s: client đăng nhập của CLI/app là client công khai, token của nó không bao giờ được coi là token admin hay audience của CA", f.name, f.v, o.name)
			}
		}
	}
	return nil
}

// validateSigner checks signer.type (an unknown value must not fall back to
// the local dev signer) and that the user CA and host CA are different keys
// (separate Vault mounts / key files).
func (c *CA) validateSigner() error {
	switch c.Signer.Type {
	case "", "local":
		l := c.Signer.Local
		if l.UserCAKey != "" && l.HostCAKey != "" && filepath.Clean(l.UserCAKey) == filepath.Clean(l.HostCAKey) {
			return fmt.Errorf("signer.local.user_ca_key và host_ca_key trỏ cùng một file (%s): User CA và Host CA phải là hai khóa khác nhau", l.UserCAKey)
		}
	case "vault":
		v := c.Signer.Vault
		if v.UserMount != "" && strings.Trim(v.UserMount, "/") == strings.Trim(v.HostMount, "/") {
			return fmt.Errorf("signer.vault.user_mount và host_mount trùng nhau (%s): User CA và Host CA phải ở hai mount (hai khóa) khác nhau", v.UserMount)
		}
		return c.validateVault()
	default:
		return fmt.Errorf("signer.type phải là local | vault, nhận %q", c.Signer.Type)
	}
	return nil
}

// vaultMountRe: a Vault mount path (one or more segments); vaultRoleRe: a
// role name (one segment). Neither can hold '/', '..', '?', '#' or spaces
// that would change the request path the CA builds from them.
var (
	vaultMountRe = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
	vaultRoleRe  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// validateVault checks signer.vault (R4-02) when signer.type is vault: addr
// is an absolute http(s) URL with no userinfo, query, fragment or trailing
// '/' (the CA appends "/v1/<mount>/..."), the mounts and roles are plain path
// segments, and user_mount/user_role are set (host_mount is optional, but
// then needs host_role). Plain http to a remote host is only a warning
// (Warnings): the prod sample uses http inside the compose network.
func (c *CA) validateVault() error {
	v := c.Signer.Vault
	if v.Addr == "" {
		return fmt.Errorf("signer.vault.addr bắt buộc khi signer.type là vault (vd https://vault.example.net:8200)")
	}
	u, err := url.Parse(v.Addr)
	switch {
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "":
		return fmt.Errorf("signer.vault.addr %q không hợp lệ: cần URL tuyệt đối http(s)://host[:port]", redactAddr(v.Addr))
	case u.User != nil:
		return fmt.Errorf("signer.vault.addr không được chứa userinfo (user:mật-khẩu@): token Vault lấy từ SSHTRUST_VAULT_TOKEN")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(v.Addr, "?#"):
		return fmt.Errorf("signer.vault.addr %q không được có query hoặc fragment", v.Addr)
	case strings.HasSuffix(u.Path, "/"):
		return fmt.Errorf("signer.vault.addr %q không được kết thúc bằng '/': CA tự nối /v1/<mount>/...", v.Addr)
	}
	if v.UserMount == "" || v.UserRole == "" {
		return fmt.Errorf("signer.vault.user_mount và user_role bắt buộc khi signer.type là vault")
	}
	if v.HostMount != "" && v.HostRole == "" {
		return fmt.Errorf("signer.vault.host_role bắt buộc khi đặt signer.vault.host_mount")
	}
	for _, f := range []struct {
		name, v string
		re      *regexp.Regexp
	}{
		{"signer.vault.user_mount", v.UserMount, vaultMountRe},
		{"signer.vault.user_role", v.UserRole, vaultRoleRe},
		{"signer.vault.host_mount", v.HostMount, vaultMountRe},
		{"signer.vault.host_role", v.HostRole, vaultRoleRe},
	} {
		if f.v != "" && !f.re.MatchString(f.v) {
			return fmt.Errorf("%s %q không hợp lệ: chỉ gồm [A-Za-z0-9_-] (mount có thể nhiều đoạn cách nhau '/'), không có '..', '?', '#', khoảng trắng", f.name, f.v)
		}
	}
	return nil
}

// redactAddr drops anything before '@' so a malformed addr with embedded
// credentials never lands in an error message.
func redactAddr(a string) string {
	if i := strings.LastIndex(a, "@"); i >= 0 {
		return "…" + a[i:]
	}
	return a
}

// plainHTTPToRemote reports whether rawURL is http:// to a host that is
// neither loopback nor a single-label name (a compose/k8s service name such
// as "vault"): a dotted name or an IP address crosses a real network.
func plainHTTPToRemote(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	if h == "" || isLoopbackHost(h) {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return !ip.IsLoopback()
	}
	return strings.Contains(strings.TrimSuffix(h, "."), ".")
}

// DSNEnvVars lists the environment variables database.dsn referenced by
// ${VAR}: secrets main unsets after loading so child processes cannot inherit
// them (R4-03).
func (c *CA) DSNEnvVars() []string { return c.dsnEnv }

func (c *CA) validateAdminAPI() error {
	k := c.Keycloak
	// Admin endpoints never accept tokens of other clients (e.g. the CLI),
	// whatever admin_api says: without the portal client the CA cannot tell
	// them apart, so the setting is mandatory.
	if k.AdminPortalClient == "" {
		return fmt.Errorf("keycloak.admin_portal_client bắt buộc: chức năng admin (/v1/admin/*) chỉ dùng được qua admin portal, " +
			"CA chỉ nhận token admin có azp là client của admin portal (hoặc client nâng quyền), không bao giờ nhận token của CLI (sshtrust-client); " +
			"đặt admin_portal_client = clientId của admin portal trên Keycloak")
	}
	for _, f := range []struct{ name, v string }{
		{"keycloak.admin_portal_client", k.AdminPortalClient},
		{"keycloak.admin_elevated_client", k.AdminElevatedClient},
	} {
		if f.v == "" {
			if k.AdminAPI {
				return fmt.Errorf("%s bắt buộc khi bật keycloak.admin_api: token thường của admin portal không được mang quyền manage-clients; "+
					"đặt admin_portal_client = client của admin portal và admin_elevated_client = client nâng quyền (chỉ lấy token qua đăng nhập lại)", f.name)
			}
			continue
		}
		if !adminClientRe.MatchString(f.v) {
			return fmt.Errorf("%s %q không hợp lệ: cần khớp %s", f.name, f.v, adminClientRe)
		}
		if f.v == k.Audience {
			return fmt.Errorf("%s không được trùng keycloak.audience (%s)", f.name, k.Audience)
		}
	}
	if k.AdminPortalClient == k.AdminElevatedClient {
		return fmt.Errorf("keycloak.admin_portal_client và keycloak.admin_elevated_client phải là hai client khác nhau: quyền manage-clients chỉ được nằm trong token của client nâng quyền")
	}
	if !k.AdminAPI {
		return nil
	}
	if _, err := keycloakadmin.AdminBaseURL(k.Issuer); err != nil {
		return fmt.Errorf("keycloak.issuer %q (bắt buộc hợp lệ khi bật keycloak.admin_api): %w", k.Issuer, err)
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

// admin_reauth_max_age bounds and default.
const (
	DefaultAdminReauthMaxAge = 5 * time.Minute
	MinAdminReauthMaxAge     = time.Minute
	MaxAdminReauthMaxAge     = time.Hour
)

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
	if _, err := ParseTrustedProxies(c.HTTP.TrustedProxies); err != nil {
		return err
	}
	if err := c.validateSigner(); err != nil {
		return err
	}
	if err := c.Policy.ValidateRequiredACR(); err != nil {
		return err
	}
	if err := c.Policy.Validate(); err != nil {
		return err
	}
	if err := c.validateAdminAPI(); err != nil {
		return err
	}
	if err := c.validateWorkload(); err != nil {
		return err
	}
	if err := c.validateClientID(); err != nil {
		return err
	}
	if d := c.AdminReauthMaxAge; d < MinAdminReauthMaxAge || d > MaxAdminReauthMaxAge {
		return fmt.Errorf("admin_reauth_max_age phải trong khoảng %s..%s (mặc định %s), nhận %s",
			MinAdminReauthMaxAge, MaxAdminReauthMaxAge, DefaultAdminReauthMaxAge, d)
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
		{"rate_limits.client_config_per_minute", c.RateLimits.ClientConfigPerMinute},
		{"rate_limits.node_binary_per_minute", c.RateLimits.NodeBinaryPerMinute},
		{"rate_limits.krl_per_minute", c.RateLimits.KRLPerMinute},
		{"rate_limits.auth_failed_per_minute", c.RateLimits.AuthFailedPerMinute},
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
