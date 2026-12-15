package server

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// The 0.10.0 contract (server groups, tags, everyone, grant targets) in
// openapi.yaml matches internal/api and the registry.
func TestOpenAPIDocumentsServerGroups(t *testing.T) {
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
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if v := doc.Info.Version; v != "0.10.0" && v != "0.11.0" && v != "0.12.0" && v != "0.13.0" && v != "0.13.1" && v != "0.13.2" && v != "0.13.3" && v != "0.13.4" && v != "0.14.0" && v != "0.15.0" && v != "0.16.0" && v != "0.17.0" && v != "0.18.0" && v != "0.18.1" && v != "0.18.2" && v != "0.18.3" {
		t.Errorf("version %s", doc.Info.Version)
	}
	sc := doc.Components.Schemas
	targets := []string{api.TargetServer, api.TargetServerGroup, api.TargetTag}
	for _, tt := range targets {
		if !registry.ValidTargetType(registry.TargetType(tt)) {
			t.Errorf("registry refuses target %q", tt)
		}
	}
	for _, s := range []string{"GrantRequest", "Grant"} {
		if got := sc[s].Properties["target_type"].Enum; !slices.Equal(got, targets) {
			t.Errorf("%s.target_type enum %v", s, got)
		}
	}
	if slices.Contains(sc["GrantRequest"].Required, "server_id") || slices.Contains(sc["GrantRequest"].Required, "subject") {
		t.Errorf("GrantRequest.required %v: server_id/subject are conditional", sc["GrantRequest"].Required)
	}
	for _, f := range []string{"server_group_id", "tag"} {
		if _, ok := sc["GrantRequest"].Properties[f]; !ok {
			t.Errorf("GrantRequest.%s missing", f)
		}
	}
	for _, f := range []string{"server_group_id", "server_group", "tag"} {
		if _, ok := sc["Grant"].Properties[f]; !ok {
			t.Errorf("Grant.%s missing", f)
		}
	}
	for _, f := range []string{"tags", "server_group_ids"} {
		if _, ok := sc["Server"].Properties[f]; !ok {
			t.Errorf("Server.%s missing", f)
		}
	}
	actions := sc["AuditEvent"].Properties["action"].Enum
	for _, a := range []string{api.ActionServerGroupCreate, api.ActionServerGroupUpdate, api.ActionServerGroupDelete,
		api.ActionServerGroupAddMembers, api.ActionServerGroupRemoveMember, api.ActionServerTags} {
		if !slices.Contains(actions, a) {
			t.Errorf("AuditEvent.action lacks %s", a)
		}
	}
	if !slices.Contains(sc["AuditEvent"].Properties["target_type"].Enum, "server_group") {
		t.Error("AuditEvent.target_type lacks server_group")
	}
	for schema, fields := range map[string][]string{
		"ServerGroup":                {"id", "name", "description", "servers", "grants", "created_by", "created_at", "updated_at"},
		"ServerGroupRequest":         {"name"},
		"ServerGroupMembersRequest":  {"server_ids"},
		"ServerGroupMembersResponse": {"group", "added"},
		"ServerGroupDeleteResponse":  {"deleted_grants", "revoked_certs"},
		"ServerTagsRequest":          {"tags"},
		"ServerTagsResponse":         {"server", "added", "removed", "revoked_certs"},
		"TagSummary":                 {"tag", "servers", "grants"},
		"ServerRef":                  {"id", "name", "env"},
	} {
		for _, f := range fields {
			if !slices.Contains(sc[schema].Required, f) {
				t.Errorf("%s.%s not required", schema, f)
			}
		}
	}
	// Granting operations answer 401 ReauthRequired / 403 AdminForbidden.
	for _, op := range []struct{ path, method string }{
		{"/v1/admin/server-groups/{id}/members", "post"}, {"/v1/admin/servers/{id}/tags", "put"},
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
		if o.Responses["401"].Ref != "#/components/responses/ReauthRequired" || o.Responses["403"].Ref != "#/components/responses/AdminForbidden" {
			t.Errorf("%s %s: %+v", op.method, op.path, o.Responses)
		}
	}
	var get struct {
		Parameters []struct {
			Name string `yaml:"name"`
		} `yaml:"parameters"`
	}
	n := doc.Paths["/v1/admin/grants"]["get"]
	if err := n.Decode(&get); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range get.Parameters {
		names = append(names, p.Name)
	}
	for _, p := range []string{"target_type", "server_group_id", "tag"} {
		if !slices.Contains(names, p) {
			t.Errorf("GET /v1/admin/grants lacks %s", p)
		}
	}
}
