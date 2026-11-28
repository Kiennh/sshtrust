package policy

import (
	"errors"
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
	// Via is the winning grant source: its subject — "user", "device"
	// (granted to the requesting device), "group:<group>", "role:<realm
	// role>" or "everyone" — followed, for a grant that targets a server
	// group or a tag rather than the server itself, by "@server-group:<name>"
	// or "@tag:<tag>" (e.g. "role:ops@tag:web"). Ranking: subject first
	// ("user", "device", "group:…", "role:…", "everyone"), then target
	// (the server itself, then server groups, then tags), then lexical order.
	Via string
	// Subjects: every matched subject of those grants ("user", "device",
	// "group:…", "role:…", "everyone"), deduplicated and sorted (audit).
	Subjects []string
	// Targets: every target of those grants ("server", "server-group:<name>",
	// "tag:<tag>"), deduplicated and sorted (audit).
	Targets []string
	// ServerGroupIDs: IDs of the server groups targeted by those grants,
	// sorted (audit: names can be reused after a rename).
	ServerGroupIDs []string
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
		Everyone: everyoneApplies(id),
	}
}

// everyoneApplies reports whether "everyone" grants may match id: an
// authenticated human user (sub and preferred_username present, not a
// service account).
func everyoneApplies(id *authn.Identity) bool {
	return id != nil && id.Subject != "" && id.PreferredUsername != "" && !IsServiceAccount(id)
}

// ErrEveryoneSensitive: an "everyone" grant may never give a sensitive
// principal (prod server, root account, policy.sensitive pattern).
var ErrEveryoneSensitive = errors.New("policy: grant cho mọi người dùng (everyone) không được áp dụng cho principal nhạy cảm (server prod, account root, hoặc khớp policy.sensitive)")

// EveryoneAllowed reports whether an "everyone" grant may give
// '<s>:<account>': never a sensitive principal (ServerSensitive: prod
// servers, the root account, legacy Sensitive patterns). ServerAccessOn
// applies the same rule at evaluation time, so an env or pattern change
// after the grant was created never widens it.
func (c *Config) EveryoneAllowed(s *registry.Server, account string) error {
	if account == RootAccount || c.ServerSensitive(s, account) {
		return ErrEveryoneSensitive
	}
	return nil
}

// grantTarget returns the Via suffix / Targets entry of g's target: "" and
// "server" for a server grant, "server-group:<name>" or "tag:<tag>"
// otherwise.
func grantTarget(g *registry.Grant) (suffix, target string) {
	switch g.Target() {
	case registry.TargetServerGroup:
		name := g.GroupName
		if name == "" {
			name = g.GroupID
		}
		t := "server-group:" + name
		return "@" + t, t
	case registry.TargetTag:
		t := "tag:" + g.Tag
		return "@" + t, t
	}
	return "", "server"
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
// them: subject must match exactly (username, group, realm role, d.ID, or
// any authenticated human user for "everyone"; no globbing), the grant must
// not be expired, its target must cover the server (the server itself, a
// group the server is a member of, or a tag the server carries), and the
// account must exist on the server. A device grant matches only d itself,
// only when d belongs to id and is active; never another device of the
// same owner. An "everyone" grant never gives a sensitive principal
// (EveryoneAllowed). Result is sorted by server name, then account.
func (c *Config) ServerAccessOn(id *authn.Identity, d *registry.Device, grants []registry.Access, now time.Time) []ServerAccess {
	groups, roles := c.Roles(id), c.GrantRoles(id)
	onDevice := deviceGrantsApply(id, d)
	everyone := everyoneApplies(id)
	byPrincipal := map[string]*ServerAccess{}
	for i := range grants {
		g, s := &grants[i].Grant, &grants[i].Server
		var subject string
		switch {
		case g.SubjectType == registry.SubjectUser && id.PreferredUsername != "" && g.Subject == id.PreferredUsername:
			subject = "user"
		case g.SubjectType == registry.SubjectDevice && onDevice && g.Subject == d.ID:
			subject = "device"
		case g.SubjectType == registry.SubjectGroup && slices.Contains(groups, g.Subject):
			subject = "group:" + g.Subject
		case g.SubjectType == registry.SubjectRole && slices.Contains(roles, g.Subject):
			subject = "role:" + g.Subject
		case g.SubjectType == registry.SubjectEveryone && everyone && g.Subject == registry.EveryoneSubject:
			subject = "everyone"
		default:
			continue
		}
		if !g.ActiveAt(now) || !g.Covers(s) || !s.HasAccount(g.Account) ||
			!api.ServerNameRe.MatchString(s.Name) || !api.AccountRe.MatchString(g.Account) {
			continue
		}
		if g.SubjectType == registry.SubjectEveryone && c.EveryoneAllowed(s, g.Account) != nil {
			continue
		}
		suffix, target := grantTarget(g)
		via := subject + suffix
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
			if viaLess(via, a.Via) {
				a.Via = via
			}
			a.ExpiresAt = laterExpiry(a.ExpiresAt, g.ExpiresAt)
		}
		if !slices.Contains(a.GrantIDs, g.ID) {
			a.GrantIDs = append(a.GrantIDs, g.ID)
		}
		if !slices.Contains(a.Subjects, subject) {
			a.Subjects = append(a.Subjects, subject)
		}
		if !slices.Contains(a.Targets, target) {
			a.Targets = append(a.Targets, target)
		}
		if g.Target() == registry.TargetServerGroup && !slices.Contains(a.ServerGroupIDs, g.GroupID) {
			a.ServerGroupIDs = append(a.ServerGroupIDs, g.GroupID)
		}
	}
	out := make([]ServerAccess, 0, len(byPrincipal))
	for _, a := range byPrincipal {
		sort.Strings(a.GrantIDs)
		sort.Strings(a.Subjects)
		sort.Strings(a.Targets)
		sort.Strings(a.ServerGroupIDs)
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

// viaLess orders grant sources (see ServerAccess.Via): subject rank, then
// target rank, then lexical order.
func viaLess(a, b string) bool {
	sa, ta, _ := strings.Cut(a, "@")
	sb, tb, _ := strings.Cut(b, "@")
	if ra, rb := subjectRank(sa), subjectRank(sb); ra != rb {
		return ra < rb
	}
	if ra, rb := targetRank(ta), targetRank(tb); ra != rb {
		return ra < rb
	}
	return a < b
}

func subjectRank(s string) int {
	switch {
	case s == "user":
		return 0
	case s == "device":
		return 1
	case strings.HasPrefix(s, "group:"):
		return 2
	case strings.HasPrefix(s, "role:"):
		return 3
	}
	return 4 // everyone
}

func targetRank(t string) int {
	switch {
	case t == "":
		return 0
	case strings.HasPrefix(t, "server-group:"):
		return 1
	}
	return 2 // tag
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
