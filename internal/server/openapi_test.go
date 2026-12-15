package server

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
)

// Every route registered in Handler must be documented in api/openapi.yaml
// (the contract other clients code against), and vice versa.
func TestOpenAPICoversRoutes(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("openapi.yaml: %v", err)
	}
	// Routes are registered in server.go and, for workload access, workload.go.
	var src []byte
	for _, f := range []string{"server.go", "workload.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, b...)
	}
	re := regexp.MustCompile(`mux\.Handle(?:Func)?\("(GET|POST|PUT|DELETE) ([^"]+)"`)
	routes := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		routes[strings.ToLower(m[1])+" "+m[2]] = true
	}
	if len(routes) < 25 {
		t.Fatalf("found only %d routes in server.go", len(routes))
	}
	// documented: every operation; planned: those marked x-sshtrust-status: planned
	// (contract frozen ahead of the handlers, e.g. workload access in 0.18.0).
	documented, planned := map[string]bool{}, map[string]bool{}
	for path, ops := range doc.Paths {
		for method, op := range ops {
			if method == "parameters" {
				continue
			}
			documented[method+" "+path] = true
			if m, ok := op.(map[string]any); ok && m["x-sshtrust-status"] == "planned" {
				planned[method+" "+path] = true
			}
		}
	}
	for r := range routes {
		if !documented[r] {
			t.Errorf("route %q missing from openapi.yaml", r)
		}
		if planned[r] {
			t.Errorf("route %q is served but openapi.yaml still marks it x-sshtrust-status: planned", r)
		}
	}
	for r := range documented {
		if !routes[r] && !planned[r] {
			t.Errorf("openapi.yaml documents %q but Handler does not serve it", r)
		}
	}
}

// The error codes and features fields clients rely on are documented.
func TestOpenAPIErrorCodesMatchAPI(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum []string `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	got := doc.Components.Schemas["Error"].Properties["code"].Enum
	if !slices.Equal(got, api.ErrorCodes) {
		t.Fatalf("Error.code enum and api.ErrorCodes differ: openapi=%v api=%v", got, api.ErrorCodes)
	}
}

func TestOpenAPIDocumentsReauthContract(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string `yaml:"required"`
				Properties map[string]struct {
					Enum []string `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
			Responses map[string]struct {
				Headers map[string]any `yaml:"headers"`
			} `yaml:"responses"`
		} `yaml:"components"`
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	errSchema := doc.Components.Schemas["Error"]
	codes := strings.Join(errSchema.Properties["code"].Enum, ",")
	for _, c := range []string{api.ErrCodeReauthRequired, api.ErrCodeAuthTimeMissing, api.ErrCodeKeycloakForbidden,
		api.ErrCodePortalTokenOverprivileged} {
		if !strings.Contains(codes, c) {
			t.Errorf("Error.code enum lacks %s", c)
		}
	}
	for _, f := range []string{"max_age_seconds", "elevated"} {
		if _, ok := errSchema.Properties[f]; !ok {
			t.Errorf("Error.%s missing", f)
		}
	}
	if !slices.Contains(doc.Components.Schemas["Features"].Required, "reauth_max_age_seconds") {
		t.Error("Features.reauth_max_age_seconds not required")
	}
	if _, ok := doc.Components.Responses["ReauthRequired"].Headers["WWW-Authenticate"]; !ok {
		t.Error("ReauthRequired lacks WWW-Authenticate")
	}
	for _, op := range []struct{ path, method string }{
		{"/v1/admin/servers", "post"}, {"/v1/admin/servers/{id}", "put"}, {"/v1/admin/servers/{id}", "delete"},
		{"/v1/admin/servers/{id}/install-sessions", "post"}, {"/v1/admin/grants", "post"},
		{"/v1/admin/servers/{id}/node-client/rotate-secret", "post"},
		{"/v1/admin/devices/{id}/approve", "post"},
		{"/v1/admin/host-allow", "post"}, {"/v1/admin/host-allow", "delete"},
	} {
		var o struct {
			Responses map[string]struct {
				Ref string `yaml:"$ref"`
			} `yaml:"responses"`
		}
		n := doc.Paths[op.path][op.method]
		if err := n.Decode(&o); err != nil {
			t.Fatalf("%s %s: %v", op.method, op.path, err)
		}
		rs := o.Responses
		if rs["401"].Ref != "#/components/responses/ReauthRequired" || rs["403"].Ref != "#/components/responses/AdminForbidden" {
			t.Errorf("%s %s: 401=%q 403=%q", op.method, op.path, rs["401"].Ref, rs["403"].Ref)
		}
	}
}

// The 0.7.0 fields of the registry host-certificate model are documented.
func TestOpenAPIDocumentsHostAllow(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]yaml.Node `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ schema, field string }{
		{"Features", "host_allow"}, {"Server", "node_client_pinned"},
	} {
		if _, ok := doc.Components.Schemas[c.schema].Properties[c.field]; !ok {
			t.Errorf("%s.%s not documented", c.schema, c.field)
		}
	}
	if !strings.Contains(string(b), "server_registry | policy_hosts") {
		t.Error("hosts/sign audit sources not documented")
	}
}

// The 0.8.0 admin host_allow contract (schemas, error codes, audit actions)
// matches internal/api.
func TestOpenAPIDocumentsHostAllowAdmin(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Info       struct{ Version string } `yaml:"info"`
		Components struct {
			Schemas map[string]struct {
				Required   []string `yaml:"required"`
				Properties map[string]struct {
					Enum []string `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	// 0.8.0 introduced the contract; later versions keep it.
	if v := doc.Info.Version; v != "0.8.0" && v != "0.9.0" && v != "0.10.0" && v != "0.11.0" && v != "0.12.0" && v != "0.13.0" && v != "0.13.1" && v != "0.13.2" && v != "0.13.3" && v != "0.13.4" && v != "0.14.0" && v != "0.15.0" && v != "0.16.0" && v != "0.17.0" && v != "0.18.0" && v != "0.18.1" && v != "0.18.2" && v != "0.18.3" {
		t.Errorf("version %s", v)
	}
	sc := doc.Components.Schemas
	codes := sc["Error"].Properties["code"].Enum
	for _, c := range []string{api.ErrCodeHostAllowExists, api.ErrCodeHostAllowLimit, api.ErrCodeConfigManaged} {
		if !slices.Contains(codes, c) {
			t.Errorf("Error.code lacks %s", c)
		}
	}
	actions := sc["AuditEvent"].Properties["action"].Enum
	for _, a := range []string{api.ActionHostAllowAdd, api.ActionHostAllowRemove} {
		if !slices.Contains(actions, a) {
			t.Errorf("AuditEvent.action lacks %s", a)
		}
	}
	if !slices.Contains(sc["AuditEvent"].Properties["target_type"].Enum, "host_allow") {
		t.Error("AuditEvent.target_type lacks host_allow")
	}
	if src := sc["HostAllowEntry"].Properties["source"].Enum; !slices.Equal(src, []string{api.HostAllowSourceConfig, api.HostAllowSourceAdmin}) {
		t.Errorf("HostAllowEntry.source %v", src)
	}
	for schema, fields := range map[string][]string{
		"HostAllowRequest":        {"pattern"},
		"HostAllowEntry":          {"pattern", "source", "servers", "affected_if_removed"},
		"HostAllowResponse":       {"patterns", "admin_patterns", "max_admin_patterns"},
		"HostAllowDeleteResponse": {"pattern", "affected_servers"},
		"HostAllowServer":         {"id", "name", "hostname"},
	} {
		for _, f := range fields {
			if !slices.Contains(sc[schema].Required, f) {
				t.Errorf("%s.%s not required", schema, f)
			}
		}
	}
	for _, f := range []string{"created_by", "created_by_username", "created_at", "warning"} {
		if _, ok := sc["HostAllowEntry"].Properties[f]; !ok {
			t.Errorf("HostAllowEntry.%s missing", f)
		}
	}
	for _, m := range []string{"get", "post", "delete"} {
		if _, ok := doc.Paths["/v1/admin/host-allow"][m]; !ok {
			t.Errorf("%s /v1/admin/host-allow missing", m)
		}
	}
	if !strings.Contains(string(b), "CHỈ NGĂN CẤP MỚI") {
		t.Error("removal semantics (only stops new issuance) not documented")
	}
}
