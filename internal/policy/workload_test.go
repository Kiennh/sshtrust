package policy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

var wlNow = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

const wlWorkflow = "evgcorp/app/.github/workflows/deploy.yml@refs/heads/main"

func wlCfg() *WorkloadConfig {
	c := &WorkloadConfig{Enabled: true, Issuers: []WorkloadIssuerConfig{
		{Name: "github", Kind: authn.IssuerGitHub, Issuer: "https://token.actions.githubusercontent.com", Audience: "sshtrust-ca",
			RequireClaims: map[string]string{"repository_owner": "evgcorp"}},
		{Name: "agents", Kind: authn.IssuerKeycloak, Issuer: "https://sso.example/realms/evg", Audience: "sshtrust-ca"},
	}}
	c.Defaults()
	return c
}

func wlPol() *Config {
	c := &Config{Sensitive: []string{"*:ops"}, SensitiveTTL: time.Hour, RequiredACR: "2"}
	c.Defaults()
	return c
}

type wlFix struct {
	wc    *WorkloadConfig
	pol   *Config
	in    WorkloadInput
	stg1  *registry.Server
	stg2  *registry.Server
	prod  *registry.Server
	group string
}

// newWL returns an approved, non-sensitive entry on dev server stg1, ready for
// DecideWorkload, with a token that matches.
func newWL(t *testing.T) *wlFix {
	t.Helper()
	f := &wlFix{wc: wlCfg(), pol: wlPol(), group: "g1"}
	f.stg1 = &registry.Server{ID: hexN(1), Name: "web-stg-1", Env: registry.EnvStaging, Accounts: []string{"deploy", "ops", "root"}, Tags: []string{"staging"}, GroupIDs: []string{"g1"}}
	f.stg2 = &registry.Server{ID: hexN(2), Name: "web-stg-2", Env: registry.EnvDev, Accounts: []string{"deploy"}, Tags: []string{"staging"}}
	f.prod = &registry.Server{ID: hexN(3), Name: "web-prod-1", Env: registry.EnvProd, Accounts: []string{"deploy"}, Tags: []string{"staging"}}
	rd := wlNow.Add(30 * 24 * time.Hour)
	w := &registry.Workload{ID: hexN(10), Name: "web-deploy", Kind: registry.WorkloadCI, Issuer: "github",
		Subject: "repo:evgcorp/app:ref:refs/heads/main", Claims: map[string]string{"job_workflow_ref": wlWorkflow},
		Status: registry.WorkloadActive, Origin: registry.OriginSelf, ReviewDue: &rd}
	prof := &registry.ExecProfile{Name: "deploy-web", Version: 2, Argv: []string{"/usr/local/bin/deploy", "{service}"},
		Params: map[string]registry.ExecParam{"service": {Enum: []string{"web", "api"}}}, MaxRuntime: 600}
	a := &registry.WorkloadAccess{ID: hexN(20), WorkloadID: w.ID, Name: "stg", TargetType: registry.TargetServer, ServerID: f.stg1.ID,
		Account: "deploy", Profile: "deploy-web", ProfileVersion: 2, TTLSecs: 300, Status: registry.AccessApproved}
	a.ApprovedDigest = ApprovedDigest(w, a, prof)
	tok := &authn.WorkloadIdentity{Issuer: "github", Kind: authn.IssuerGitHub, Subject: w.Subject, Claims: map[string]any{
		"repository_owner": "evgcorp", "job_workflow_ref": wlWorkflow, "sub": w.Subject}}
	f.in = WorkloadInput{Token: tok, Workload: w, Access: a, Servers: []*registry.Server{f.stg1}, Profile: prof, Now: wlNow}
	return f
}

func hexN(n int) string {
	const h = "0123456789abcdef"
	b := []byte(strings.Repeat("0", 32))
	for i := 31; n > 0 && i >= 0; i-- {
		b[i] = h[n%16]
		n /= 16
	}
	return string(b)
}

// reseal recomputes the approved digest after a test edits the entry on purpose
// (as an approval would have).
func (f *wlFix) reseal() {
	f.in.Access.ApprovedDigest = ApprovedDigest(f.in.Workload, f.in.Access, f.in.Profile)
}

func (f *wlFix) decide() (*WorkloadDecision, error) { return DecideWorkload(f.wc, f.pol, f.in) }

func TestDecideWorkloadHappyPath(t *testing.T) {
	f := newWL(t)
	d, err := f.decide()
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Principals) != 1 || d.Principals[0] != "web-stg-1:deploy" || d.Servers[0] != "web-stg-1" || d.TTL != 5*time.Minute {
		t.Fatalf("decision %+v", d)
	}
	if d.ForceCommand != "/usr/local/bin/sshtrust-node exec deploy-web@2" {
		t.Fatalf("force-command %q", d.ForceCommand)
	}
	if d.Extensions == nil || len(d.Extensions) != 0 {
		t.Fatalf("extensions %#v: a non-pty profile has none, and the map must not be nil (nil falls back to the signer defaults)", d.Extensions)
	}
	if d.SourceAddr != "" || d.Sensitive || len(d.Dropped) != 0 || d.Digest != f.in.Access.ApprovedDigest {
		t.Fatalf("decision %+v", d)
	}
}

func TestDecideWorkloadExtensionsAndCommand(t *testing.T) {
	f := newWL(t)
	f.in.Profile.PTY = true
	f.reseal()
	if d, err := f.decide(); err != nil || d.Extensions["permit-pty"] != "" || len(d.Extensions) != 1 {
		t.Fatalf("pty profile: %+v %v", d, err)
	}
	for _, ext := range []string{"permit-agent-forwarding", "permit-port-forwarding", "permit-X11-forwarding", "permit-user-rc"} {
		d, _ := f.decide()
		if _, has := d.Extensions[ext]; has {
			t.Fatalf("workload certificate carries %s", ext)
		}
	}
	// A free shell: no force-command, a terminal.
	f = newWL(t)
	f.in.Access.Profile, f.in.Access.ProfileVersion, f.in.Profile = "", 0, nil
	f.reseal()
	d, err := f.decide()
	if err != nil || d.ForceCommand != "" || len(d.Extensions) != 1 {
		t.Fatalf("shell entry: %+v %v", d, err)
	}
}

func TestDecideWorkloadTTLIsTheMinimum(t *testing.T) {
	cases := map[string]struct {
		mod  func(f *wlFix)
		want time.Duration
	}{
		"entry ttl":        {func(f *wlFix) {}, 5 * time.Minute},
		"workload.max_ttl": {func(f *wlFix) { f.wc.MaxTTL = 2 * time.Minute }, 2 * time.Minute},
		"entry expiry": {func(f *wlFix) {
			e := wlNow.Add(90 * time.Second)
			f.in.Access.ExpiresAt = &e
			f.reseal()
		}, 90 * time.Second},
		"review due": {func(f *wlFix) { r := wlNow.Add(45 * time.Second); f.in.Workload.ReviewDue = &r; f.reseal() }, 45 * time.Second},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWL(t)
			tc.mod(f)
			d, err := f.decide()
			if err != nil || d.TTL != tc.want {
				t.Fatalf("ttl %v err %v, want %v", d, err, tc.want)
			}
		})
	}
	// Ceilings never raise it.
	f := newWL(t)
	f.wc.MaxTTL = time.Hour
	f.in.Access.TTLSecs = 900
	f.reseal()
	if d, _ := f.decide(); d.TTL != 15*time.Minute {
		t.Fatalf("ttl %v", d.TTL)
	}
}

func TestDecideWorkloadRefusesInactiveWorkload(t *testing.T) {
	for _, st := range []registry.WorkloadStatus{registry.WorkloadPending, registry.WorkloadSuspended, registry.WorkloadRejected, ""} {
		f := newWL(t)
		f.in.Workload.Status = st
		if _, err := f.decide(); !errors.Is(err, ErrWorkloadNotActive) {
			t.Errorf("status %q: %v", st, err)
		}
	}
	f := newWL(t)
	f.in.Workload.ReviewDue = nil
	if _, err := f.decide(); !errors.Is(err, ErrWorkloadNotActive) {
		t.Errorf("active without review_due: %v", err)
	}
	f = newWL(t)
	past := wlNow.Add(-time.Second)
	f.in.Workload.ReviewDue = &past
	if _, err := f.decide(); !errors.Is(err, ErrWorkloadNotActive) {
		t.Errorf("review overdue: %v", err)
	}
	f = newWL(t)
	f.in.Workload.ReviewDue = &wlNow // exactly now is overdue too
	if _, err := f.decide(); !errors.Is(err, ErrWorkloadNotActive) {
		t.Errorf("review due now: %v", err)
	}
}

func TestDecideWorkloadRefusesWrongIdentity(t *testing.T) {
	cases := map[string]struct {
		mod  func(f *wlFix)
		want error
	}{
		"other subject":  {func(f *wlFix) { f.in.Token.Subject = "repo:evgcorp/app:ref:refs/heads/dev" }, ErrWorkloadIdentity},
		"other issuer":   {func(f *wlFix) { f.in.Token.Issuer = "agents" }, ErrWorkloadIdentity},
		"issuer removed": {func(f *wlFix) { f.wc.Issuers = f.wc.Issuers[1:] }, ErrWorkloadIdentity},
		"pinned claim off": {func(f *wlFix) {
			f.in.Token.Claims["job_workflow_ref"] = "evgcorp/app/.github/workflows/evil.yml@refs/heads/main"
		}, ErrWorkloadIdentity},
		"pinned missing":  {func(f *wlFix) { delete(f.in.Token.Claims, "job_workflow_ref") }, ErrWorkloadIdentity},
		"pinned an array": {func(f *wlFix) { f.in.Token.Claims["job_workflow_ref"] = []any{wlWorkflow} }, ErrWorkloadIdentity},
		"pinned a number": {func(f *wlFix) {
			f.in.Workload.Claims["run_id"] = "42"
			f.in.Token.Claims["run_id"] = float64(42)
			f.reseal()
		}, ErrWorkloadIdentity},
		"require_claims off":   {func(f *wlFix) { f.in.Token.Claims["repository_owner"] = "attacker" }, ErrWorkloadClaim},
		"require_claims gone":  {func(f *wlFix) { delete(f.in.Token.Claims, "repository_owner") }, ErrWorkloadClaim},
		"require_claims array": {func(f *wlFix) { f.in.Token.Claims["repository_owner"] = []any{"evgcorp"} }, ErrWorkloadClaim},
		"pull_request subject": {func(f *wlFix) {
			f.in.Workload.Subject = "repo:evgcorp/app:pull_request"
			f.in.Token.Subject = "repo:evgcorp/app:pull_request"
			f.reseal()
		}, ErrWorkloadSubject},
		"wildcard subject": {func(f *wlFix) {
			f.in.Workload.Subject = "repo:evgcorp/*"
			f.in.Token.Subject = "repo:evgcorp/*"
			f.reseal()
		}, ErrWorkloadSubject},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWL(t)
			tc.mod(f)
			if d, err := f.decide(); !errors.Is(err, tc.want) || d != nil {
				t.Fatalf("err %v, want %v (decision %+v)", err, tc.want, d)
			}
		})
	}
}

func TestDecideWorkloadRefusesEntryNotApprovedAsIs(t *testing.T) {
	cases := map[string]func(f *wlFix){
		"pending":  func(f *wlFix) { f.in.Access.Status = registry.AccessPending },
		"rejected": func(f *wlFix) { f.in.Access.Status = registry.AccessRejected },
		"revoked":  func(f *wlFix) { f.in.Access.Status = registry.AccessRevoked },
		"no digest": func(f *wlFix) {
			f.in.Access.ApprovedDigest = ""
		},
		"digest edited by hand": func(f *wlFix) { f.in.Access.ApprovedDigest = strings.Repeat("0", 64) },
		"expired": func(f *wlFix) {
			e := wlNow.Add(-time.Second)
			f.in.Access.ExpiresAt = &e
		},
		"expires now":       func(f *wlFix) { e := wlNow; f.in.Access.ExpiresAt = &e },
		"ttl changed in DB": func(f *wlFix) { f.in.Access.TTLSecs = 600 },
		"account changed": func(f *wlFix) {
			f.in.Access.Account = "ops"
			f.in.Servers[0].Accounts = append(f.in.Servers[0].Accounts, "ops")
		},
		"cidr added in DB":    func(f *wlFix) { f.in.Access.SourceCIDRs = []string{"10.0.0.0/8"} },
		"target moved":        func(f *wlFix) { f.in.Access.ServerID = hexN(2); f.in.Servers = []*registry.Server{f.stg2} },
		"workload cidr added": func(f *wlFix) { f.in.Workload.SourceCIDRs = []string{"10.0.0.0/8"} },
		"workload claim added": func(f *wlFix) {
			f.in.Workload.Claims["ref"] = "refs/heads/main"
			f.in.Token.Claims["ref"] = "refs/heads/main"
		},
		"sensitive flipped": func(f *wlFix) { f.in.Access.Sensitive = true },
		"profile gone":      func(f *wlFix) { f.in.Profile = nil },
		"other version":     func(f *wlFix) { f.in.Profile.Version = 3 },
		"profile content changed": func(f *wlFix) {
			f.in.Profile.Argv = []string{"/bin/sh", "-c", "{service}"}
		},
		"profile param widened": func(f *wlFix) {
			f.in.Profile.Params["service"] = registry.ExecParam{Regex: ".*"}
		},
		"profile pty changed":     func(f *wlFix) { f.in.Profile.PTY = true },
		"profile runtime changed": func(f *wlFix) { f.in.Profile.MaxRuntime = 3600 },
		"entry of another workload": func(f *wlFix) {
			f.in.Access.WorkloadID = hexN(99)
			f.reseal()
		},
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWL(t)
			mod(f)
			if d, err := f.decide(); err == nil || d != nil {
				t.Fatalf("issued: %+v", d)
			}
		})
	}
}

func TestDecideWorkloadServers(t *testing.T) {
	f := newWL(t)
	f.in.Servers = nil
	if _, err := f.decide(); !errors.Is(err, ErrServerNotCovered) {
		t.Errorf("no servers: %v", err)
	}
	f = newWL(t)
	f.in.Servers = []*registry.Server{f.stg1, f.stg1}
	if _, err := f.decide(); !errors.Is(err, ErrServerNotCovered) {
		t.Errorf("duplicate server: %v", err)
	}
	f = newWL(t)
	f.in.Servers = []*registry.Server{f.stg2} // entry targets stg1 only
	if _, err := f.decide(); !errors.Is(err, ErrServerNotCovered) {
		t.Errorf("server outside the target: %v", err)
	}
	f = newWL(t)
	f.stg1.Accounts = []string{"ops"}
	if _, err := f.decide(); !errors.Is(err, ErrServerNotCovered) {
		t.Errorf("account removed from the server: %v", err)
	}
	f = newWL(t)
	f.wc.MaxServers = 1
	f.in.Access.TargetType, f.in.Access.ServerID, f.in.Access.Tag = registry.TargetTag, "", "staging"
	f.in.Servers = []*registry.Server{f.stg1, f.stg2}
	f.reseal()
	if _, err := f.decide(); !errors.Is(err, ErrWorkloadTooManyServers) {
		t.Errorf("too many servers: %v", err)
	}
	// A tag entry covers every tagged server that has the account; principals are sorted.
	f = newWL(t)
	f.in.Access.TargetType, f.in.Access.ServerID, f.in.Access.Tag = registry.TargetTag, "", "staging"
	f.in.Servers = []*registry.Server{f.stg2, f.stg1}
	f.reseal()
	d, err := f.decide()
	if err != nil || strings.Join(d.Principals, ",") != "web-stg-1:deploy,web-stg-2:deploy" {
		t.Fatalf("tag entry: %+v %v", d, err)
	}
	// A group entry.
	f = newWL(t)
	f.in.Access.TargetType, f.in.Access.ServerID, f.in.Access.GroupID = registry.TargetServerGroup, "", "g1"
	f.reseal()
	if d, err := f.decide(); err != nil || len(d.Principals) != 1 {
		t.Fatalf("group entry: %+v %v", d, err)
	}
	f.in.Servers = []*registry.Server{f.stg2} // not in the group
	if _, err := f.decide(); !errors.Is(err, ErrServerNotCovered) {
		t.Errorf("server outside the group: %v", err)
	}
}

// A non-sensitive entry never yields a sensitive principal, decided at signing:
// when a server turns prod, a tag grows to cover prod or the account is root.
func TestDecideWorkloadNonSensitiveNeverGivesSensitivePrincipal(t *testing.T) {
	f := newWL(t)
	f.in.Access.TargetType, f.in.Access.ServerID, f.in.Access.Tag = registry.TargetTag, "", "staging"
	f.in.Servers = []*registry.Server{f.stg1, f.prod}
	f.reseal()
	d, err := f.decide()
	if err != nil || strings.Join(d.Principals, ",") != "web-stg-1:deploy" || strings.Join(d.Dropped, ",") != "web-prod-1" {
		t.Fatalf("tag grown to prod: %+v %v", d, err)
	}
	// The only requested server turned prod: nothing left, refused.
	f = newWL(t)
	f.stg1.Env = registry.EnvProd
	if d, err := f.decide(); !errors.Is(err, ErrServerNotCovered) || d != nil {
		t.Fatalf("server turned prod: %+v %v", d, err)
	}
	// root, and policy.sensitive patterns (*:ops).
	for _, acct := range []string{"root", "ops"} {
		f = newWL(t)
		f.in.Access.Account = acct
		f.in.Access.Profile, f.in.Access.ProfileVersion, f.in.Profile = "", 0, nil
		f.reseal()
		if d, err := f.decide(); !errors.Is(err, ErrServerNotCovered) || d != nil {
			t.Fatalf("account %s: %+v %v", acct, d, err)
		}
	}
}

func sensitiveFix(t *testing.T) *wlFix {
	t.Helper()
	f := newWL(t)
	f.stg1.Env = registry.EnvProd
	f.in.Access.Sensitive = true
	f.reseal()
	return f
}

func TestDecideWorkloadSensitiveEntry(t *testing.T) {
	f := sensitiveFix(t)
	d, err := f.decide()
	if err != nil || !d.Sensitive || d.SourceAddr != "" || len(d.Principals) != 1 {
		t.Fatalf("sensitive entry without source CIDRs must still issue (docs O3): %+v %v", d, err)
	}
	// With CIDRs they land in the certificate.
	f.in.Access.SourceCIDRs = []string{"203.0.113.0/24"}
	f.reseal()
	if d, err := f.decide(); err != nil || d.SourceAddr != "203.0.113.0/24" {
		t.Fatalf("with CIDR: %+v %v", d, err)
	}
	// TTL is held to sensitive_ttl.
	f = sensitiveFix(t)
	f.pol.SensitiveTTL = 5 * time.Minute
	if d, err := f.decide(); err != nil || d.TTL != 5*time.Minute {
		t.Fatalf("ttl at the limit: %+v %v", d, err)
	}
	f.pol.SensitiveTTL = 2 * time.Minute
	if _, err := f.decide(); !errors.Is(err, ErrAccessTooWeak) {
		t.Fatalf("entry ttl above sensitive_ttl: %v", err)
	}
}

func TestDecideWorkloadSensitiveShape(t *testing.T) {
	cases := map[string]func(f *wlFix){
		"tag target": func(f *wlFix) {
			f.in.Access.TargetType, f.in.Access.ServerID, f.in.Access.Tag = registry.TargetTag, "", "staging"
		},
		"group target": func(f *wlFix) {
			f.in.Access.TargetType, f.in.Access.ServerID, f.in.Access.GroupID = registry.TargetServerGroup, "", "g1"
		},
		"shell":       func(f *wlFix) { f.in.Access.Profile, f.in.Access.ProfileVersion, f.in.Profile = "", 0, nil },
		"pty profile": func(f *wlFix) { p := *f.in.Profile; p.PTY = true; f.in.Profile = &p },
		"workflow not pinned": func(f *wlFix) {
			delete(f.in.Workload.Claims, "job_workflow_ref")
		},
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			f := sensitiveFix(t)
			mod(f)
			f.reseal()
			f.in.Servers = []*registry.Server{f.stg1}
			if d, err := f.decide(); !errors.Is(err, ErrAccessTooWeak) || d != nil {
				t.Fatalf("err %v, decision %+v", err, d)
			}
		})
	}
	// Kinds without a workflow file (a Keycloak service account) are pinned by sub alone.
	f := sensitiveFix(t)
	f.in.Workload.Issuer, f.in.Workload.Subject, f.in.Workload.Claims = "agents", "sa-uuid", map[string]string{}
	f.in.Token = &authn.WorkloadIdentity{Issuer: "agents", Kind: authn.IssuerKeycloak, Subject: "sa-uuid", Claims: map[string]any{"azp": "agent-1"}}
	f.reseal()
	if _, err := f.decide(); err != nil {
		t.Fatalf("service-account workload: %v", err)
	}
}

func TestDecideWorkloadKeycloakClientMustNotBeReserved(t *testing.T) {
	mk := func(azp any) *wlFix {
		f := newWL(t)
		f.in.Workload.Issuer, f.in.Workload.Subject, f.in.Workload.Claims = "agents", "sa-uuid", map[string]string{}
		claims := map[string]any{}
		if azp != nil {
			claims["azp"] = azp
		}
		f.in.Token = &authn.WorkloadIdentity{Issuer: "agents", Kind: authn.IssuerKeycloak, Subject: "sa-uuid", Claims: claims}
		f.reseal()
		return f
	}
	if _, err := mk("agent-1").decide(); err != nil {
		t.Fatalf("ordinary client: %v", err)
	}
	for _, role := range []string{"node", "host", "admin", "user"} {
		f := mk("reserved-client")
		f.in.Reserved = map[string]string{"reserved-client": role}
		if _, err := f.decide(); !errors.Is(err, ErrWorkloadClientReserved) {
			t.Errorf("%s client: %v", role, err)
		}
	}
	if _, err := mk(nil).decide(); !errors.Is(err, ErrWorkloadClientReserved) {
		t.Errorf("no azp: %v", err)
	}
	if _, err := mk(42.0).decide(); !errors.Is(err, ErrWorkloadClientReserved) {
		t.Errorf("azp not a string: %v", err)
	}
}

func TestDecideWorkloadSourceAddressIsTheIntersection(t *testing.T) {
	f := newWL(t)
	f.in.Workload.SourceCIDRs = []string{"10.0.0.0/8"}
	f.in.Access.SourceCIDRs = []string{"10.1.0.0/16", "192.0.2.0/24"}
	f.reseal()
	if d, err := f.decide(); err != nil || d.SourceAddr != "10.1.0.0/16" {
		t.Fatalf("intersection: %+v %v", d, err)
	}
	f.in.Access.SourceCIDRs = []string{"192.0.2.0/24"}
	f.reseal()
	if d, err := f.decide(); err == nil || d != nil {
		t.Fatalf("disjoint CIDRs must refuse, never issue an unrestricted certificate: %+v", d)
	}
	// One side only.
	f.in.Access.SourceCIDRs = nil
	f.reseal()
	if d, err := f.decide(); err != nil || d.SourceAddr != "10.0.0.0/8" {
		t.Fatalf("workload CIDR alone: %+v %v", d, err)
	}
}

func TestIntersectCIDRs(t *testing.T) {
	cases := []struct {
		a, b []string
		want string
		ok   bool
	}{
		{nil, nil, "", true},
		{[]string{"10.0.0.0/8"}, nil, "10.0.0.0/8", true},
		{nil, []string{"10.0.0.0/8"}, "10.0.0.0/8", true},
		{[]string{"10.0.0.0/8"}, []string{"10.1.2.0/24"}, "10.1.2.0/24", true},
		{[]string{"10.1.2.0/24"}, []string{"10.0.0.0/8"}, "10.1.2.0/24", true},
		{[]string{"10.0.0.0/8"}, []string{"10.0.0.0/8"}, "10.0.0.0/8", true},
		{[]string{"10.0.0.0/8", "192.0.2.0/24"}, []string{"192.0.2.0/25", "172.16.0.0/12"}, "192.0.2.0/25", true},
		{[]string{"10.0.0.0/8"}, []string{"192.0.2.0/24"}, "", false},
		{[]string{"2001:db8::/32"}, []string{"2001:db8:1::/48"}, "2001:db8:1::/48", true},
		{[]string{"10.0.0.0/8"}, []string{"2001:db8::/32"}, "", false},
		{[]string{"nonsense"}, nil, "", false},
		{nil, []string{"nonsense"}, "", false},
		{[]string{"10.0.0.0/8", "nonsense"}, []string{"10.0.0.0/8"}, "", false},
	}
	for _, tc := range cases {
		got, ok := IntersectCIDRs(tc.a, tc.b)
		if ok != tc.ok || strings.Join(got, ",") != tc.want {
			t.Errorf("%v ∩ %v = %v,%v want %q,%v", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestClassifyWorkloadAccess(t *testing.T) {
	f := newWL(t)
	pol := f.pol
	if s, r := pol.ClassifyWorkloadAccess("deploy", []*registry.Server{f.stg1, f.stg2}); s || len(r) != 0 {
		t.Fatalf("dev/staging deploy: %v %v", s, r)
	}
	if s, r := pol.ClassifyWorkloadAccess("deploy", []*registry.Server{f.stg1, f.prod}); !s || strings.Join(r, ",") != "prod:web-prod-1" {
		t.Fatalf("prod: %v %v", s, r)
	}
	if s, r := pol.ClassifyWorkloadAccess("root", []*registry.Server{f.stg1}); !s || r[0] != "root" {
		t.Fatalf("root: %v %v", s, r)
	}
	if s, r := pol.ClassifyWorkloadAccess("ops", []*registry.Server{f.stg1}); !s || r[0] != "pattern:web-stg-1:ops" {
		t.Fatalf("pattern: %v %v", s, r)
	}
	// A prod server without the account does not make the entry sensitive.
	if s, _ := pol.ClassifyWorkloadAccess("ops", []*registry.Server{f.prod}); s {
		t.Fatal("server without the account counted")
	}
}

func TestApprovedDigestCoversEverything(t *testing.T) {
	base := func() (*registry.Workload, *registry.WorkloadAccess, *registry.ExecProfile) {
		f := newWL(t)
		return f.in.Workload, f.in.Access, f.in.Profile
	}
	w0, a0, p0 := base()
	want := ApprovedDigest(w0, a0, p0)
	if len(want) != 64 || want != ApprovedDigest(w0, a0, p0) {
		t.Fatalf("digest %q is not stable", want)
	}
	exp := wlNow.Add(time.Hour)
	mods := map[string]func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile){
		"workload id": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { w.ID = hexN(77) },
		"issuer":      func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { w.Issuer = "gitlab" },
		"subject":     func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { w.Subject += "x" },
		"claim value": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			w.Claims["job_workflow_ref"] += "x"
		},
		"claim added": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { w.Claims["ref"] = "r" },
		"workload cidrs": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			w.SourceCIDRs = []string{"10.0.0.0/8"}
		},
		"access id":   func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { a.ID = hexN(78) },
		"access name": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { a.Name = "other" },
		"server":      func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { a.ServerID = hexN(5) },
		"target type": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			a.TargetType, a.ServerID, a.Tag = registry.TargetTag, "", "t"
		},
		"account": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { a.Account = "ops" },
		"ttl":     func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { a.TTLSecs = 120 },
		"entry cidrs": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			a.SourceCIDRs = []string{"10.0.0.0/8"}
		},
		"sensitive":  func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { a.Sensitive = true },
		"expires_at": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { a.ExpiresAt = &exp },
		"profile name": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			a.Profile, p.Name = "other", "other"
		},
		"profile version": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			a.ProfileVersion, p.Version = 3, 3
		},
		"profile argv": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			p.Argv = append(p.Argv, "--force")
		},
		"profile param": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			p.Params["service"] = registry.ExecParam{Enum: []string{"web"}}
		},
		"profile param +": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			p.Params["x"] = registry.ExecParam{Regex: "^a$"}
		},
		"profile pty":     func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { p.PTY = true },
		"profile runtime": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) { p.MaxRuntime++ },
		"profile removed": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			a.Profile = "deploy-web"
		},
		"enum order": func(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) {
			p.Params["service"] = registry.ExecParam{Enum: []string{"api", "web"}}
		},
	}
	for name, mod := range mods {
		w, a, p := base()
		mod(w, a, p)
		if name == "profile removed" {
			p = nil
		}
		if got := ApprovedDigest(w, a, p); got == want {
			t.Errorf("changing %s does not change the digest", name)
		}
	}
	// Spelling that means the same thing hashes the same.
	w, a, p := base()
	a.SourceCIDRs = []string{"10.1.0.0/16", "10.0.0.0/8"}
	d1 := ApprovedDigest(w, a, p)
	a.SourceCIDRs = []string{"10.0.0.0/8", "10.1.0.0/16", "10.0.0.7/8"}
	if d2 := ApprovedDigest(w, a, p); d1 != d2 {
		t.Error("CIDR order/spelling changes the digest")
	}
	a.ExpiresAt = &exp
	d3 := ApprovedDigest(w, a, p)
	local := exp.In(time.FixedZone("x", 7*3600))
	a.ExpiresAt = &local
	if ApprovedDigest(w, a, p) != d3 {
		t.Error("the zone of expires_at changes the digest")
	}
	w.Claims = map[string]string{"b": "1", "a": "2"}
	d4 := ApprovedDigest(w, a, p)
	w.Claims = map[string]string{"a": "2", "b": "1"}
	if ApprovedDigest(w, a, p) != d4 {
		t.Error("claim order changes the digest")
	}
}

// The canonical form is frozen: a change here invalidates every approval ever
// given, so it must be deliberate (bump digestVersion and plan the migration).
func TestCanonicalApprovalIsFrozen(t *testing.T) {
	f := newWL(t)
	got := string(CanonicalApproval(f.in.Workload, f.in.Access, f.in.Profile))
	want := `{"v":"sshtrust-workload-approval-v1","workload_id":"0000000000000000000000000000000a","issuer":"github",` +
		`"subject":"repo:evgcorp/app:ref:refs/heads/main","claims":{"job_workflow_ref":"evgcorp/app/.github/workflows/deploy.yml@refs/heads/main"},` +
		`"workload_source_cidrs":[],"access_id":"00000000000000000000000000000014","access_name":"stg",` +
		`"target":{"type":"server","id":"00000000000000000000000000000001"},"account":"deploy",` +
		`"profile":{"name":"deploy-web","version":2,"argv":["/usr/local/bin/deploy","{service}"],"params":{"service":{"enum":["web","api"]}},"pty":false,"max_runtime":600},` +
		`"ttl_secs":300,"source_cidrs":[],"sensitive":false,"expires_at":null}`
	if got != want {
		t.Fatalf("canonical form changed:\n got: %s\nwant: %s", got, want)
	}
	// No profile: a null, not an empty object.
	f.in.Access.Profile, f.in.Access.ProfileVersion = "", 0
	if !strings.Contains(string(CanonicalApproval(f.in.Workload, f.in.Access, nil)), `"profile":null`) {
		t.Fatal("shell entry must have profile null")
	}
}

func TestNarrowOnly(t *testing.T) {
	exp := wlNow.Add(2 * time.Hour)
	later := wlNow.Add(3 * time.Hour)
	earlier := wlNow.Add(time.Hour)
	old := func() *registry.WorkloadAccess {
		return &registry.WorkloadAccess{TargetType: registry.TargetServer, ServerID: hexN(1), Account: "deploy",
			Profile: "p", ProfileVersion: 1, TTLSecs: 300, SourceCIDRs: []string{"10.0.0.0/8"}, ExpiresAt: &exp}
	}
	ok := map[string]func(a *registry.WorkloadAccess){
		"unchanged":     func(a *registry.WorkloadAccess) {},
		"lower ttl":     func(a *registry.WorkloadAccess) { a.TTLSecs = 60 },
		"earlier":       func(a *registry.WorkloadAccess) { a.ExpiresAt = &earlier },
		"narrower cidr": func(a *registry.WorkloadAccess) { a.SourceCIDRs = []string{"10.1.0.0/16", "10.2.0.0/16"} },
	}
	for name, mod := range ok {
		n := old()
		mod(n)
		if err := NarrowOnly(old(), n, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]func(a *registry.WorkloadAccess){
		"higher ttl":        func(a *registry.WorkloadAccess) { a.TTLSecs = 600 },
		"ttl below minimum": func(a *registry.WorkloadAccess) { a.TTLSecs = 30 },
		"later expiry":      func(a *registry.WorkloadAccess) { a.ExpiresAt = &later },
		"expiry removed":    func(a *registry.WorkloadAccess) { a.ExpiresAt = nil },
		"cidr widened":      func(a *registry.WorkloadAccess) { a.SourceCIDRs = []string{"10.0.0.0/7"} },
		"cidr added":        func(a *registry.WorkloadAccess) { a.SourceCIDRs = []string{"10.1.0.0/16", "192.0.2.0/24"} },
		"cidr removed":      func(a *registry.WorkloadAccess) { a.SourceCIDRs = nil },
		"other account":     func(a *registry.WorkloadAccess) { a.Account = "root" },
		"other server":      func(a *registry.WorkloadAccess) { a.ServerID = hexN(2) },
		"to a tag":          func(a *registry.WorkloadAccess) { a.TargetType, a.ServerID, a.Tag = registry.TargetTag, "", "staging" },
		"other profile":     func(a *registry.WorkloadAccess) { a.Profile = "q" },
		"other version":     func(a *registry.WorkloadAccess) { a.ProfileVersion = 2 },
		"profile dropped":   func(a *registry.WorkloadAccess) { a.Profile, a.ProfileVersion = "", 0 },
	}
	for name, mod := range bad {
		n := old()
		mod(n)
		if err := NarrowOnly(old(), n, true); !errors.Is(err, ErrNarrowWidens) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := NarrowOnly(old(), nil, true); !errors.Is(err, ErrNarrowWidens) {
		t.Errorf("nil: %v", err)
	}
	// Group/tag -> one covered server is narrowing; a server it does not cover is not.
	grp := func() *registry.WorkloadAccess {
		return &registry.WorkloadAccess{TargetType: registry.TargetServerGroup, GroupID: hexN(9), Account: "deploy", TTLSecs: 300}
	}
	one := grp()
	one.TargetType, one.GroupID, one.ServerID = registry.TargetServer, "", hexN(1)
	if err := NarrowOnly(grp(), one, true); err != nil {
		t.Errorf("group -> covered server: %v", err)
	}
	if err := NarrowOnly(grp(), one, false); !errors.Is(err, ErrNarrowWidens) {
		t.Errorf("group -> uncovered server: %v", err)
	}
	// A shell entry may be narrowed to a profile.
	sh := grp()
	sh.TargetType, sh.GroupID, sh.ServerID = registry.TargetServer, "", hexN(1)
	withProf := *sh
	withProf.Profile, withProf.ProfileVersion = "p", 1
	if err := NarrowOnly(sh, &withProf, false); err != nil {
		t.Errorf("shell -> profile: %v", err)
	}
	if err := NarrowOnly(&withProf, sh, false); !errors.Is(err, ErrNarrowWidens) {
		t.Errorf("profile -> shell: %v", err)
	}
}

func TestValidApprovalNote(t *testing.T) {
	good := "đã kiểm tra workflow và profile"
	for note, want := range map[string]bool{
		"":                       true, // non-sensitive: a note is optional
		"ok":                     true,
		good:                     true,
		"x‮y":                    false, // bidi override
		"a\x00b":                 false,
		"a\x1b[31mb":             false,
		"\xff\xfe":               false,
		strings.Repeat("a", 501): false,
		"line one\nline two":     true,
		"a​b":                    false, // zero width space (format char)
	} {
		if err := ValidApprovalNote(note, false); (err == nil) != want {
			t.Errorf("non-sensitive %q: %v", note, err)
		}
	}
	for note, want := range map[string]bool{
		"":                       false,
		"ok":                     false,
		"123456789":              false, // 9
		"1234567890":             true,
		"          ok          ": false, // padding does not count
		"..........":             false, // punctuation does not count
		good:                     true,
		"đã xem " + "‮" + "xyz":  false,
	} {
		if err := ValidApprovalNote(note, true); (err == nil) != want {
			t.Errorf("sensitive %q: %v", note, err)
		}
	}
}

func TestSanitizeSeenClaims(t *testing.T) {
	got := SanitizeSeenClaims(map[string]any{
		"repository": "evgcorp/app", "run_id": float64(1234567890123), "pipeline_id": float64(7),
		"ref":              "refs/heads/x‮\x00\ny​z" + strings.Repeat("a", 500),
		"actor":            []any{"nope"},
		"job_workflow_ref": "ok@refs/heads/main",
		"sub":              "not whitelisted", "email": "not@whitelisted", "preferred_username": "x",
		"sha": "\xff\xfe",
	})
	if got["repository"] != "evgcorp/app" || got["run_id"] != "1234567890123" || got["pipeline_id"] != "7" || got["job_workflow_ref"] != "ok@refs/heads/main" {
		t.Fatalf("kept values wrong: %v", got)
	}
	if _, ok := got["actor"]; ok {
		t.Error("non-string claim kept")
	}
	for _, k := range []string{"sub", "email", "preferred_username"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s is not whitelisted", k)
		}
	}
	ref := got["ref"]
	if len([]rune(ref)) > MaxSeenClaimLen || strings.ContainsAny(ref, "‮\x00\n​") || !strings.HasPrefix(ref, "refs/heads/xyz") {
		t.Errorf("ref not sanitised: %q", ref)
	}
	if v, ok := got["sha"]; ok && v != "" {
		t.Errorf("invalid utf8 survived: %q", v)
	}
}

func TestValidWorkloadSubject(t *testing.T) {
	cases := []struct {
		kind, sub string
		ok        bool
	}{
		{authn.IssuerGitHub, "repo:evgcorp/app:ref:refs/heads/main", true},
		{authn.IssuerGitHub, "repo:evgcorp/app:environment:production", true},
		{authn.IssuerGitHub, "repo:evgcorp/app:pull_request", false},
		{authn.IssuerGitHub, "repo:evgcorp/*", false},
		{authn.IssuerGitHub, "repo:evgcorp/app?", false},
		{authn.IssuerGitHub, "repo:evgcorp/[ab]", false},
		{authn.IssuerGitHub, "", false},
		{authn.IssuerGitHub, "a b", false},
		{authn.IssuerGitHub, "a\nb", false},
		{authn.IssuerGitHub, strings.Repeat("a", 513), false},
		{authn.IssuerGitHub, "repo:evgcorp/app\u202e:ref:refs/heads/main", false}, // bidi override (Cf)
		{authn.IssuerGitHub, "repo:evgcorp/app\u200b:ref:refs/heads/main", false}, // zero-width space (Cf)
		{authn.IssuerGitHub, "repo:evgcorp/app\u2028x", false},                    // line separator (Zl)
		{authn.IssuerGitHub, "repo:evgcorp/app\xff", false},                       // invalid UTF-8
		{authn.IssuerKubernetes, "system:serviceaccount:ci:runner", true},
		{authn.IssuerKubernetes, "x:pull_request", true}, // only GitHub has that rule
		{authn.IssuerKeycloak, "8f0c1a52-1111-4a2b-9c3d-000000000001", true},
	}
	for _, c := range cases {
		if err := ValidWorkloadSubject(c.kind, c.sub); (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.kind, c.sub, err)
		}
	}
}

func TestCheckWorkloadBinding(t *testing.T) {
	wc := wlCfg()
	res := map[string]string{"node-db1": "node"}
	if err := wc.CheckWorkloadBinding("github", "repo:evgcorp/app:ref:refs/heads/main", map[string]string{"ref": "x"}, "", res); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"unknown issuer": wc.CheckWorkloadBinding("nope", "s", nil, "", res),
		"bad subject":    wc.CheckWorkloadBinding("github", "repo:a/b:pull_request", nil, "", res),
		"reserved claim": wc.CheckWorkloadBinding("github", "s", map[string]string{"sub": "x"}, "", res),
		"empty claim":    wc.CheckWorkloadBinding("github", "s", map[string]string{"": "x"}, "", res),
		"node client":    wc.CheckWorkloadBinding("agents", "sa", nil, "node-db1", res),
		"no client":      wc.CheckWorkloadBinding("agents", "sa", nil, "", res),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := wc.CheckWorkloadBinding("agents", "sa", nil, "agent-1", res); err != nil {
		t.Errorf("ordinary agent client: %v", err)
	}
}

func TestWorkloadConfigValidate(t *testing.T) {
	good := func() *WorkloadConfig { return wlCfg() }
	const kc = "https://sso.example/realms/evg"
	if err := good().Validate(kc); err != nil {
		t.Fatal(err)
	}
	// Disabled and empty: nothing is checked.
	if err := (&WorkloadConfig{}).Validate(kc); err != nil {
		t.Fatalf("zero config: %v", err)
	}
	bad := map[string]func(c *WorkloadConfig){
		"enabled without issuers": func(c *WorkloadConfig) { c.Issuers = nil },
		"http issuer":             func(c *WorkloadConfig) { c.Issuers[0].Issuer = "http://token.actions.githubusercontent.com" },
		"issuer with query":       func(c *WorkloadConfig) { c.Issuers[0].Issuer += "?a=b" },
		"issuer with userinfo":    func(c *WorkloadConfig) { c.Issuers[0].Issuer = "https://u:p@token.example" },
		"issuer not a url":        func(c *WorkloadConfig) { c.Issuers[0].Issuer = "token" },
		"github no require":       func(c *WorkloadConfig) { c.Issuers[0].RequireClaims = nil },
		"gitlab no require": func(c *WorkloadConfig) {
			c.Issuers = append(c.Issuers, WorkloadIssuerConfig{Name: "gl", Kind: authn.IssuerGitLab, Issuer: "https://gitlab.example", Audience: "x"})
		},
		"oidc no require": func(c *WorkloadConfig) {
			c.Issuers = append(c.Issuers, WorkloadIssuerConfig{Name: "o", Kind: authn.IssuerOIDC, Issuer: "https://o.example", Audience: "x"})
		},
		"empty require value": func(c *WorkloadConfig) { c.Issuers[0].RequireClaims = map[string]string{"repository_owner": ""} },
		"require aud":         func(c *WorkloadConfig) { c.Issuers[0].RequireClaims = map[string]string{"aud": "x"} },
		"unknown kind":        func(c *WorkloadConfig) { c.Issuers[1].Kind = "saml" },
		"duplicate name":      func(c *WorkloadConfig) { c.Issuers[1].Name = "github" },
		"bad name":            func(c *WorkloadConfig) { c.Issuers[1].Name = "Agents" },
		"duplicate url": func(c *WorkloadConfig) {
			c.Issuers[1].Kind, c.Issuers[1].Issuer = authn.IssuerKubernetes, c.Issuers[0].Issuer
		},
		"keycloak other issuer": func(c *WorkloadConfig) { c.Issuers[1].Issuer = "https://other.example/realms/x" },
		"no audience":           func(c *WorkloadConfig) { c.Issuers[0].Audience = "" },
		"audience with space":   func(c *WorkloadConfig) { c.Issuers[0].Audience = "a b" },
		"max_ttl too long":      func(c *WorkloadConfig) { c.MaxTTL = time.Hour },
		"max_ttl too short":     func(c *WorkloadConfig) { c.MaxTTL = time.Second },
		"token age too long":    func(c *WorkloadConfig) { c.MaxTokenAge = 3 * time.Hour },
		"token age too short":   func(c *WorkloadConfig) { c.MaxTokenAge = time.Second },
		"max_servers 0":         func(c *WorkloadConfig) { c.MaxServers = -1 },
		"max_servers huge":      func(c *WorkloadConfig) { c.MaxServers = 1000 },
		"approvals negative":    func(c *WorkloadConfig) { c.SensitiveApprovals = -1 },
		"approvals huge":        func(c *WorkloadConfig) { c.SensitiveApprovals = 99 },
		"review days":           func(c *WorkloadConfig) { c.ReviewDays = 1000 },
		"max_pending":           func(c *WorkloadConfig) { c.MaxPending = -5 },
		"pending_ttl too short": func(c *WorkloadConfig) { c.PendingTTL = time.Second },
		"requests_per_minute":   func(c *WorkloadConfig) { c.RequestsPerMinute = 5000 },
	}
	for name, mod := range bad {
		t.Run(name, func(t *testing.T) {
			c := good()
			mod(c)
			if err := c.Validate(kc); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// Defaults: sensitive_approvals 0 becomes 1, never 0 or a warning.
	c := &WorkloadConfig{Enabled: true, Issuers: good().Issuers}
	c.Defaults()
	if c.SensitiveApprovals != 1 || c.MaxTTL != 15*time.Minute || c.MaxTokenAge != 10*time.Minute || c.ReviewDays != 90 ||
		c.MaxPending != 50 || c.PendingTTL != 7*24*time.Hour || c.MaxServers != 20 || c.RequestsPerMinute != 30 {
		t.Fatalf("defaults %+v", c)
	}
	if err := c.Validate(kc); err != nil {
		t.Fatal(err)
	}
	// sensitive_approvals 2 is accepted.
	c.SensitiveApprovals = 2
	if err := c.Validate(kc); err != nil {
		t.Fatal(err)
	}
	// FillKeycloak fills only an empty issuer of kind keycloak.
	k := &WorkloadConfig{Issuers: []WorkloadIssuerConfig{{Name: "a", Kind: authn.IssuerKeycloak}, {Name: "b", Kind: authn.IssuerKubernetes}}}
	k.FillKeycloak(kc)
	if k.Issuers[0].Issuer != kc || k.Issuers[1].Issuer != "" {
		t.Fatalf("FillKeycloak: %+v", k.Issuers)
	}
	if got := good().AuthnIssuers(); len(got) != 2 || got[0].Name != "github" || got[0].RequireClaims["repository_owner"] != "evgcorp" {
		t.Fatalf("AuthnIssuers: %+v", got)
	}
}

// There is no automatic approval to switch on: neither the configuration nor
// the issuer block has a knob about approving, and the policy package exposes
// nothing that turns a pending entry into an approved one.
func TestNoAutoApprovalKnobsInWorkloadConfig(t *testing.T) {
	var walk func(t reflect.Type, path string)
	walk = func(rt reflect.Type, path string) {
		for rt.Kind() == reflect.Slice || rt.Kind() == reflect.Ptr || rt.Kind() == reflect.Map {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			name := strings.ToLower(f.Name + " " + f.Tag.Get("yaml"))
			for _, banned := range []string{"auto", "approve", "bot", "skip", "bypass", "trust"} {
				// SensitiveApprovals is the one legitimate "approve" setting: a count >= 1.
				if strings.Contains(name, banned) && f.Name != "SensitiveApprovals" {
					t.Errorf("%s.%s looks like an approval shortcut", path, f.Name)
				}
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	walk(reflect.TypeOf(WorkloadConfig{}), "WorkloadConfig")
	if f, ok := reflect.TypeOf(WorkloadConfig{}).FieldByName("SensitiveApprovals"); !ok || f.Type.Kind() != reflect.Int {
		t.Fatal("SensitiveApprovals must stay a plain count")
	}
}

// M3 and L2: the pinned-claim comparison and the refusal of invisible
// characters in pinned values.
func TestMatchPinnedClaimsAndInvisibleCharacters(t *testing.T) {
	w := &registry.Workload{Claims: map[string]string{"job_workflow_ref": "a/b.yml@main"}}
	tok := func(v any) *authn.WorkloadIdentity {
		return &authn.WorkloadIdentity{Claims: map[string]any{"job_workflow_ref": v}}
	}
	if err := MatchPinnedClaims(w, tok("a/b.yml@main")); err != nil {
		t.Fatalf("same claim: %v", err)
	}
	for name, got := range map[string]any{"other": "a/c.yml@main", "not a string": 5, "absent": nil} {
		if err := MatchPinnedClaims(w, tok(got)); !errors.Is(err, ErrWorkloadIdentity) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := MatchPinnedClaims(w, &authn.WorkloadIdentity{Claims: map[string]any{}}); !errors.Is(err, ErrWorkloadIdentity) {
		t.Errorf("missing claim: %v", err)
	}
	wc := &WorkloadConfig{Issuers: []WorkloadIssuerConfig{{Name: "github", Kind: authn.IssuerGitHub}}}
	sub := "repo:evgcorp/app:ref:refs/heads/main"
	for name, v := range map[string]string{"bidi": "a‮b", "zero width": "a​b", "control": "a\x07b", "bad utf8": "a\xffb"} {
		if err := wc.CheckWorkloadBinding("github", sub, map[string]string{"job_workflow_ref": v}, "", nil); !errors.Is(err, ErrWorkloadIdentity) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := wc.CheckWorkloadBinding("github", sub, map[string]string{"job_workflow_ref": "a/b.yml@main"}, "", nil); err != nil {
		t.Errorf("plain value refused: %v", err)
	}
}

// W5-M3: permit-pty is never granted to a sensitive entry; a pty profile still
// works for a non-sensitive one.
func TestDecideWorkloadPTYOnlyForNonSensitive(t *testing.T) {
	f := newWL(t)
	p := *f.in.Profile
	p.PTY = true
	f.in.Profile = &p
	f.reseal()
	if d, err := f.decide(); err != nil {
		t.Fatalf("non-sensitive pty: %v", err)
	} else if _, ok := d.Extensions["permit-pty"]; !ok {
		t.Fatalf("non-sensitive pty profile lost permit-pty: %v", d.Extensions)
	}
	f = sensitiveFix(t)
	p = *f.in.Profile
	p.PTY = true
	f.in.Profile = &p
	f.reseal() // a hand-edited row with a consistent digest is still refused
	if d, err := f.decide(); !errors.Is(err, ErrAccessTooWeak) || d != nil {
		t.Fatalf("sensitive pty: %v %+v", err, d)
	}
}

func TestCheckSensitiveProfile(t *testing.T) {
	sens := &registry.WorkloadAccess{Sensitive: true}
	for name, tc := range map[string]struct {
		a    *registry.WorkloadAccess
		p    *registry.ExecProfile
		weak bool
	}{
		"sensitive nil profile": {sens, nil, true},
		"sensitive shell":       {sens, &registry.ExecProfile{}, true},
		"sensitive pty":         {sens, &registry.ExecProfile{Argv: []string{"/bin/true"}, PTY: true}, true},
		"sensitive fixed":       {sens, &registry.ExecProfile{Argv: []string{"/bin/true"}}, false},
		"plain pty":             {&registry.WorkloadAccess{}, &registry.ExecProfile{Argv: []string{"/bin/true"}, PTY: true}, false},
	} {
		if err := CheckSensitiveProfile(tc.a, tc.p); errors.Is(err, ErrAccessTooWeak) != tc.weak {
			t.Errorf("%s: err %v, weak want %v", name, err, tc.weak)
		}
	}
}
