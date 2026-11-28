package policy

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// RootAccount is sensitive on every server.
const RootAccount = "root"

// ServerAccess is one (server, account) an identity may log into through
// grants, after every policy check that does not depend on the device.
type ServerAccess struct {
	Server    registry.Server
	Account   string
	Principal string // api.ServerPrincipal(Server.Name, Account)
	// Via: "user", "device" (granted to the requesting device),
	// "group:<group>" or "role:<realm role>"; "user" wins, then "device",
	// then the lexically first "group:…", then "role:…".
	Via string
	// Subjects: every matched source of those grants ("user", "device",
	// "group:…", "role:…"), deduplicated and sorted (audit).
	Subjects []string
	// GrantIDs of every grant giving this access, sorted.
	GrantIDs []string
	// ExpiresAt is the latest expiry of those grants; nil = no expiry.
	ExpiresAt *time.Time
	// Sensitive: step-up MFA (RequiredACR) and SensitiveTTL apply.
	Sensitive bool
	// HardwareKeyRequired: never issued to software-key devices.
	HardwareKeyRequired bool
}

// Roles returns the group names of id: its Keycloak groups directly under
// GroupPrefix (e.g. "/ssh/dev-team" -> "dev-team"). Group grants match these
// names exactly, and they are also legacy principals. Realm roles are not
// here (see GrantRoles).
func (c *Config) Roles(id *authn.Identity) []string {
	set := map[string]bool{}
	for _, g := range id.Groups {
		if r, ok := strings.CutPrefix(g, c.GroupPrefix); ok && r != "" && !strings.Contains(r, "/") {
			set[r] = true
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// GrantRoles returns the realm roles of id that role grants may match:
// realm_access.roles that are well-formed (registry.ValidRoleName) and not
// given to every user by Keycloak (registry.ReservedRole), deduplicated and
// sorted. Realm roles are never legacy principals.
func (c *Config) GrantRoles(id *authn.Identity) []string {
	set := map[string]bool{}
	for _, r := range id.RealmRoles() {
		if registry.ValidRoleName(r) && !registry.ReservedRole(r) {
			set[r] = true
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// AccessSubjects returns the grant subjects of id for the store lookup
// (registry.AccessStore.AccessFor). deviceID "" = no device grants; callers
// pass a device only after checking it belongs to id (and, to sign, after
// the proof of possession).
func (c *Config) AccessSubjects(id *authn.Identity, deviceID string) registry.AccessSubjects {
	return registry.AccessSubjects{
		Username: id.PreferredUsername, Groups: c.Roles(id), Roles: c.GrantRoles(id), DeviceID: deviceID,
	}
}

// ServerSensitive reports whether the principal of (server, account) needs
// step-up MFA: prod servers, the root account anywhere, and anything matching
// the legacy Sensitive patterns.
func (c *Config) ServerSensitive(s *registry.Server, account string) bool {
	return s.Env == registry.EnvProd || account == RootAccount ||
		matches(api.ServerPrincipal(s.Name, account), c.Sensitive)
}

// ServerHardwareKeyRequired reports whether the principal of (server, account)
// is refused to software-key devices: prod servers, and anything matching the
// legacy SoftwareKeyDenied patterns.
func (c *Config) ServerHardwareKeyRequired(s *registry.Server, account string) bool {
	return s.Env == registry.EnvProd || matches(api.ServerPrincipal(s.Name, account), c.SoftwareKeyDenied)
}

// ServerAccess evaluates the user, group and role grants for id at now, without
// any device: device grants never match (see ServerAccessOn).
func (c *Config) ServerAccess(id *authn.Identity, grants []registry.Access, now time.Time) []ServerAccess {
	return c.ServerAccessOn(id, nil, grants, now)
}

// deviceGrantsApply reports whether device grants to d may count for id: d
// is id's own device and active. The caller must have proven possession of
// d's key (/v1/ssh/sign) or at least that d belongs to id (GET /v1/servers,
// display only).
func deviceGrantsApply(id *authn.Identity, d *registry.Device) bool {
	return d != nil && d.ID != "" && id.Subject != "" && d.OwnerSub == id.Subject && d.Status == registry.StatusActive
}

// ServerAccessOn evaluates grants for id at now, on device d (nil = no
// device). Grants are re-checked here even though the store pre-filters
// them: subject must match exactly (username, group, realm role, or d.ID,
// no globbing),
// the grant must not be expired, and the account must still exist on the
// server. A device grant matches only d itself, only when d belongs to id
// and is active; never another device of the same owner. Result is sorted
// by server name, then account.
func (c *Config) ServerAccessOn(id *authn.Identity, d *registry.Device, grants []registry.Access, now time.Time) []ServerAccess {
	groups, roles := c.Roles(id), c.GrantRoles(id)
	onDevice := deviceGrantsApply(id, d)
	byPrincipal := map[string]*ServerAccess{}
	for i := range grants {
		g, s := &grants[i].Grant, &grants[i].Server
		var via string
		switch {
		case g.SubjectType == registry.SubjectUser && id.PreferredUsername != "" && g.Subject == id.PreferredUsername:
			via = "user"
		case g.SubjectType == registry.SubjectDevice && onDevice && g.Subject == d.ID:
			via = "device"
		case g.SubjectType == registry.SubjectGroup && slices.Contains(groups, g.Subject):
			via = "group:" + g.Subject
		case g.SubjectType == registry.SubjectRole && slices.Contains(roles, g.Subject):
			via = "role:" + g.Subject
		default:
			continue
		}
		if !g.ActiveAt(now) || g.ServerID != s.ID || !s.HasAccount(g.Account) ||
			!api.ServerNameRe.MatchString(s.Name) || !api.AccountRe.MatchString(g.Account) {
			continue
		}
		p := api.ServerPrincipal(s.Name, g.Account)
		a, ok := byPrincipal[p]
		if !ok {
			a = &ServerAccess{
				Server: *s, Account: g.Account, Principal: p, Via: via, ExpiresAt: g.ExpiresAt,
				Sensitive:           c.ServerSensitive(s, g.Account),
				HardwareKeyRequired: c.ServerHardwareKeyRequired(s, g.Account),
			}
			byPrincipal[p] = a
		} else {
			if viaRank(via) < viaRank(a.Via) {
				a.Via = via
			}
			a.ExpiresAt = laterExpiry(a.ExpiresAt, g.ExpiresAt)
		}
		a.GrantIDs = append(a.GrantIDs, g.ID)
		if !slices.Contains(a.Subjects, via) {
			a.Subjects = append(a.Subjects, via)
		}
	}
	out := make([]ServerAccess, 0, len(byPrincipal))
	for _, a := range byPrincipal {
		sort.Strings(a.GrantIDs)
		sort.Strings(a.Subjects)
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server.Name != out[j].Server.Name {
			return out[i].Server.Name < out[j].Server.Name
		}
		return out[i].Account < out[j].Account
	})
	return out
}

// viaRank orders grant sources: "user" first, then "device" (lexically
// before "group:"), then groups lexically, then roles ("role:" after
// "group:").
func viaRank(v string) string {
	if v == "user" {
		return ""
	}
	return v
}

func laterExpiry(a, b *time.Time) *time.Time {
	if a == nil || b == nil {
		return nil
	}
	if b.After(*a) {
		return b
	}
	return a
}

// CheckNodeIdentity accepts only sshtrust-node service-account tokens. When
// policy.hosts pins a subject for the token's client, the token's sub must
// match it as well.
func (c *Config) CheckNodeIdentity(id *authn.Identity) error {
	if !IsServiceAccount(id) {
		return ErrNotNodeIdentity
	}
	for _, r := range c.Hosts {
		if r.Client == id.AuthorizedParty && r.Subject != "" && r.Subject != id.Subject {
			return ErrNodeSubject
		}
	}
	return nil
}

// ServerRevokePlan returns the accounts of before whose live certificates
// must be revoked when the server changes to after (accounts removed from
// the server are revoked by the store regardless):
//   - any env change revokes every account: a cert issued under dev rules
//     (no step-up, software key, long TTL) must not stay valid on prod, and
//     the reverse is revoked too for simplicity;
//   - otherwise an account is revoked when its sensitivity or hardware-key
//     requirement changes.
func (c *Config) ServerRevokePlan(before, after *registry.Server) []string {
	var out []string
	for _, a := range before.Accounts {
		if !after.HasAccount(a) {
			continue
		}
		if before.Env != after.Env ||
			c.ServerSensitive(before, a) != c.ServerSensitive(after, a) ||
			c.ServerHardwareKeyRequired(before, a) != c.ServerHardwareKeyRequired(after, a) {
			out = append(out, a)
		}
	}
	return out
}
