package server

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Every subject_type enum of openapi.yaml lists exactly the types the CA
// accepts (0.9.0: role; 0.10.0: everyone).
func TestOpenAPISubjectTypes(t *testing.T) {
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
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var get struct {
		Parameters []struct {
			Name   string `yaml:"name"`
			Schema struct {
				Enum []string `yaml:"enum"`
			} `yaml:"schema"`
		} `yaml:"parameters"`
	}
	n := doc.Paths["/v1/admin/grants"]["get"]
	if err := n.Decode(&get); err != nil {
		t.Fatal(err)
	}
	want := []string{api.SubjectUser, api.SubjectGroup, api.SubjectRole, api.SubjectDevice, api.SubjectEveryone}
	for _, s := range want {
		if !registry.ValidSubjectType(registry.SubjectType(s)) {
			t.Errorf("registry refuses %q", s)
		}
	}
	if registry.ValidSubjectType("robot") {
		t.Error("registry accepts unknown subject type")
	}
	check := func(where string, got []string) {
		t.Helper()
		if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
			t.Errorf("%s subject_type enum = %v, want %v", where, got, want)
		}
	}
	for _, s := range []string{"GrantRequest", "Grant"} {
		check(s, doc.Components.Schemas[s].Properties["subject_type"].Enum)
	}
	var found bool
	for _, p := range get.Parameters {
		if p.Name == "subject_type" {
			found = true
			check("GET /v1/admin/grants", p.Schema.Enum)
		}
	}
	if !found {
		t.Error("GET /v1/admin/grants lacks subject_type parameter")
	}
}
