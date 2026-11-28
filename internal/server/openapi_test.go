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
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`mux\.Handle(?:Func)?\("(GET|POST|PUT|DELETE) ([^"]+)"`)
	routes := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		routes[strings.ToLower(m[1])+" "+m[2]] = true
	}
	if len(routes) < 25 {
		t.Fatalf("found only %d routes in server.go", len(routes))
	}
	documented := map[string]bool{}
	for path, ops := range doc.Paths {
		for method := range ops {
			if method != "parameters" {
				documented[method+" "+path] = true
			}
		}
	}
	for r := range routes {
		if !documented[r] {
			t.Errorf("route %q missing from openapi.yaml", r)
		}
	}
	for r := range documented {
		if !routes[r] {
			t.Errorf("openapi.yaml documents %q but Handler does not serve it", r)
		}
	}
}

// The error codes and features fields clients rely on are documented.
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
