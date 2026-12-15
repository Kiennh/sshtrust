package policy

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// wantErrorCodes lists every exported Err* of the package with the code it
// must map to. TestErrorCodeCoversEveryErr fails when the package declares an
// Err* that is not here, so a new refusal cannot ship without a stable code.
var wantErrorCodes = map[string]struct {
	err  error
	code string
}{
	"ErrNoPrincipals":           {ErrNoPrincipals, api.ErrCodeNoPrincipals},
	"ErrDeviceInactive":         {ErrDeviceInactive, api.ErrCodeDeviceNotActive},
	"ErrDeviceOwner":            {ErrDeviceOwner, api.ErrCodeDeviceNotOwned},
	"ErrNotAttested":            {ErrNotAttested, api.ErrCodeAttestationRequired},
	"ErrStepUp":                 {ErrStepUp, api.ErrCodeStepUpRequired},
	"ErrKeyType":                {ErrKeyType, api.ErrCodeKeyTypeNotAllowed},
	"ErrNotNodeIdentity":        {ErrNotNodeIdentity, api.ErrCodeNotNodeIdentity},
	"ErrNodeSubject":            {ErrNodeSubject, api.ErrCodeNodeSubjectMismatch},
	"ErrUnknownNode":            {ErrUnknownNode, api.ErrCodeNodeUnknown},
	"ErrNoHostnames":            {ErrNoHostnames, api.ErrCodeNoHostnames},
	"ErrTooManyHostnames":       {ErrTooManyHostnames, api.ErrCodeTooManyHostnames},
	"ErrBadHostname":            {ErrBadHostname, api.ErrCodeHostnameInvalid},
	"ErrHostNotAllowed":         {ErrHostNotAllowed, api.ErrCodeHostnameNotAllowed},
	"ErrNodeTokenRotated":       {ErrNodeTokenRotated, api.ErrCodeNodeTokenRotated},
	"ErrHostAllowOff":           {ErrHostAllowOff, api.ErrCodeHostAllowOff},
	"ErrServerHostname":         {ErrServerHostname, api.ErrCodeServerHostnameInvalid},
	"ErrServerHostNotAllowed":   {ErrServerHostNotAllowed, api.ErrCodeServerHostnameNotAllowed},
	"ErrServerHostShared":       {ErrServerHostShared, api.ErrCodeServerHostnameShared},
	"ErrServiceAccountToken":    {ErrServiceAccountToken, api.ErrCodeServiceAccountToken},
	"ErrNodeClientHostRule":     {ErrNodeClientHostRule, api.ErrCodeNodeClientHostRule},
	"ErrEveryoneSensitive":      {ErrEveryoneSensitive, api.ErrCodeEveryoneSensitive},
	"ErrWorkloadNotActive":      {ErrWorkloadNotActive, api.ErrCodeWorkloadNotActive},
	"ErrWorkloadIdentity":       {ErrWorkloadIdentity, api.ErrCodeWorkloadIdentityMismatch},
	"ErrWorkloadClaim":          {ErrWorkloadClaim, api.ErrCodeWorkloadClaimRequired},
	"ErrWorkloadSubject":        {ErrWorkloadSubject, api.ErrCodeWorkloadSubjectForbidden},
	"ErrWorkloadClientReserved": {ErrWorkloadClientReserved, api.ErrCodeWorkloadClientReserved},
	"ErrAccessNotApproved":      {ErrAccessNotApproved, api.ErrCodeWorkloadAccessNotApproved},
	"ErrAccessTooWeak":          {ErrAccessTooWeak, api.ErrCodeWorkloadAccessTooWeak},
	"ErrServerNotCovered":       {ErrServerNotCovered, api.ErrCodeWorkloadServerNotCovered},
	"ErrWorkloadTooManyServers": {ErrWorkloadTooManyServers, api.ErrCodeTooManyPrincipals},
	"ErrNarrowWidens":           {ErrNarrowWidens, api.ErrCodeApprovalNarrowingRefused},
	"ErrApprovalNote":           {ErrApprovalNote, api.ErrCodeApprovalNoteRequired},
}

func TestErrorCodeCoversEveryErr(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for name, pkg := range pkgs {
		if strings.HasSuffix(name, "_test") {
			continue
		}
		for fname, f := range pkg.Files {
			if strings.HasSuffix(fname, "_test.go") {
				continue
			}
			for _, d := range f.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, sp := range gd.Specs {
					for _, n := range sp.(*ast.ValueSpec).Names {
						if strings.HasPrefix(n.Name, "Err") && n.IsExported() {
							declared = append(declared, n.Name)
						}
					}
				}
			}
		}
	}
	if len(declared) == 0 {
		t.Fatal("no Err* found: the parser test is broken")
	}
	for _, name := range declared {
		w, ok := wantErrorCodes[name]
		if !ok {
			t.Errorf("policy.%s has no entry in wantErrorCodes: give it an api.ErrCode* in errcodes.go and add it here", name)
			continue
		}
		code, ok := ErrorCode(w.err)
		if !ok || code != w.code {
			t.Errorf("ErrorCode(%s) = %q, %v; want %q", name, code, ok, w.code)
		}
	}
	for name := range wantErrorCodes {
		if !slices.Contains(declared, name) {
			t.Errorf("wantErrorCodes has %s but the package declares no such variable", name)
		}
	}
	if len(errorCodes) != len(wantErrorCodes) {
		t.Errorf("errorCodes has %d entries, want %d", len(errorCodes), len(wantErrorCodes))
	}
}

func TestErrorCodesAreDeclaredAndDistinct(t *testing.T) {
	seen := map[string]string{}
	for name, w := range wantErrorCodes {
		code, _ := ErrorCode(w.err)
		if !slices.Contains(api.ErrorCodes, code) {
			t.Errorf("%s -> %q is not in api.ErrorCodes", name, code)
		}
		if prev, dup := seen[code]; dup {
			t.Errorf("%s and %s share the code %q", name, prev, code)
		}
		seen[code] = name
	}
}

func TestErrorCodeThroughWrappers(t *testing.T) {
	for name, w := range wantErrorCodes {
		for label, err := range map[string]error{
			"wrapped":  fmt.Errorf("%w: example.internal", w.err),
			"host":     &HostError{Source: SourceServerRegistry, Server: "db1", Err: w.err},
			"twolevel": fmt.Errorf("context: %w", &HostError{Source: SourcePolicyHosts, Err: fmt.Errorf("%w: x", w.err)}),
		} {
			if code, ok := ErrorCode(err); !ok || code != w.code {
				t.Errorf("%s (%s): got %q, %v; want %q", name, label, code, ok, w.code)
			}
		}
	}
}

func TestErrorCodeUnknownErrors(t *testing.T) {
	for _, err := range []error{nil, errors.New("policy: device is not active"), errors.New("anything"), fmt.Errorf("x: %w", errors.New("y"))} {
		if code, ok := ErrorCode(err); ok || code != "" {
			t.Errorf("ErrorCode(%v) = %q, %v; text must never decide the code", err, code, ok)
		}
	}
}

// The refusals DecideAccess really returns map to the codes clients render:
// the seven reasons an end user meets on POST /v1/ssh/sign.
func TestDecideAccessRefusalCodes(t *testing.T) {
	prod := srv("s1", "db1", registry.EnvProd, "app")
	dev1 := srv("s2", "sshd-1", registry.EnvDev, "deploy")
	grants := []registry.Access{
		grant("g1", prod, "app", registry.SubjectUser, "kien", nil),
		grant("g2", dev1, "deploy", registry.SubjectUser, "kien", nil),
	}
	owner := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "2"}
	noMFA := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "1"}
	stranger := &authn.Identity{Subject: "u2", PreferredUsername: "mallory", ACR: "2"}
	pending := hwDev(registry.KeyTPM)
	pending.Status = registry.StatusPending
	revoked := hwDev(registry.KeyTPM)
	revoked.Status = registry.StatusRevoked
	enforce := cfg()
	enforce.RequireAttestation = "enforce"

	for _, tc := range []struct {
		name string
		c    *Config
		id   *authn.Identity
		d    *registry.Device
		req  []string
		want string
	}{
		{"pending device", cfg(), owner, pending, nil, api.ErrCodeDeviceNotActive},
		{"revoked device", cfg(), owner, revoked, nil, api.ErrCodeDeviceNotActive},
		{"another user's device", cfg(), stranger, hwDev(registry.KeyTPM), nil, api.ErrCodeDeviceNotOwned},
		{"enforce without platform attestation", enforce, owner, dev(registry.KeyTPM), nil, api.ErrCodeAttestationRequired},
		{"sensitive principal without step-up", cfg(), noMFA, hwDev(registry.KeyTPM), []string{"db1:app"}, api.ErrCodeStepUpRequired},
		{"principal outside the grants", cfg(), owner, hwDev(registry.KeyTPM), []string{"other:root"}, api.ErrCodeNoPrincipals},
		{"software key asking a prod principal", cfg(), owner, dev(registry.KeySoftware), []string{"db1:app"}, api.ErrCodeNoPrincipals},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.c.DecideAccess(tc.id, tc.d, tc.req, grants, t0)
			if err == nil {
				t.Fatal("granted, want a refusal")
			}
			if code, ok := ErrorCode(err); !ok || code != tc.want {
				t.Fatalf("ErrorCode(%v) = %q, %v; want %q", err, code, ok, tc.want)
			}
		})
	}
}
