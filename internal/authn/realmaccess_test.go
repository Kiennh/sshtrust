package authn_test

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

// Security review L2: a malformed realm_access must not reject the whole
// token (availability for every client), must not grant any realm role
// (fail closed: the whole list is dropped), and must not disturb the other
// claims.
func TestVerifyMalformedRealmAccess(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	var logBuf bytes.Buffer
	v.SetLogger(slog.New(slog.NewTextHandler(&logBuf, nil)))
	key := mustKey(t, trustedKeyOnce)
	resource := map[string]any{"sshtrust-cli": map[string]any{"roles": []string{"x"}}}

	cases := []struct {
		name  string
		ra    any // nil = claim absent
		roles []string
		warn  bool
	}{
		{"absent", nil, nil, false},
		{"null", "__null__", nil, false},
		{"valid", map[string]any{"roles": []string{"ssh-ops", "dba"}}, []string{"ssh-ops", "dba"}, false},
		{"roles absent", map[string]any{"other": 1}, nil, false},
		{"roles null", map[string]any{"roles": nil}, nil, false},
		{"roles empty", map[string]any{"roles": []string{}}, nil, false},
		{"roles is string", map[string]any{"roles": "ssh-ops"}, nil, true},
		{"roles is object", map[string]any{"roles": map[string]any{"ssh-ops": true}}, nil, true},
		{"roles has number", map[string]any{"roles": []any{"ssh-ops", 1}}, nil, true},
		{"roles has null", map[string]any{"roles": []any{"ssh-ops", nil}}, nil, true},
		{"roles has object", map[string]any{"roles": []any{"ssh-ops", map[string]any{"n": "dba"}}}, nil, true},
		{"realm_access is string", "ssh-ops", nil, true},
		{"realm_access is array", []string{"ssh-ops"}, nil, true},
		{"realm_access is number", 7, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			extra := map[string]any{"resource_access": resource}
			switch tc.ra {
			case nil:
			case "__null__":
				extra["realm_access"] = nil
			default:
				extra["realm_access"] = tc.ra
			}
			id, err := v.Verify(context.Background(), signRS256(t, key, "k1", with(validClaims(srv.URL), extra)))
			if err != nil {
				t.Fatalf("token rejected: %v", err)
			}
			if !slices.Equal(id.RealmRoles(), tc.roles) && (len(tc.roles) != 0 || len(id.RealmRoles()) != 0) {
				t.Fatalf("RealmRoles = %q, want %q", id.RealmRoles(), tc.roles)
			}
			// Other claims are unaffected.
			if id.PreferredUsername != "alice" || id.Subject == "" || id.AuthorizedParty != "sshtrust-cli" ||
				strings.Join(id.Groups, ",") != "/ssh/prod-admin,/ssh/dev" || !id.HasClientRole("sshtrust-cli", "x") {
				t.Fatalf("other claims disturbed: %+v", id)
			}
			gotWarn := strings.Contains(logBuf.String(), "realm_access malformed")
			if gotWarn != tc.warn {
				t.Fatalf("warn logged = %v, want %v (log %q)", gotWarn, tc.warn, logBuf.String())
			}
			if tc.warn && strings.Contains(logBuf.String(), "ssh-ops") {
				t.Fatalf("log echoes claim content: %q", logBuf.String())
			}
		})
	}
}
