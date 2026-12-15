package server

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
)

// The 0.18.0 workload contract is frozen in api/openapi.yaml ahead of the
// handlers: routes, schemas, audit actions and the security rules clients rely on.
func TestOpenAPIDocumentsWorkloadContract(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string             `yaml:"required"`
				Properties map[string]yaml.Node `yaml:"properties"`
			} `yaml:"schemas"`
			SecuritySchemes map[string]any `yaml:"securitySchemes"`
		} `yaml:"components"`
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ path, method, sec string }{
		{"/v1/workload/enroll", "post", "workloadToken"}, {"/v1/workload/me", "get", "workloadToken"},
		{"/v1/workload/ssh/sign", "post", "workloadToken"},
		{"/v1/admin/workloads", "get", "keycloak"}, {"/v1/admin/workloads", "post", "keycloak"},
		{"/v1/admin/workloads/{id}", "get", "keycloak"}, {"/v1/admin/workloads/{id}", "put", "keycloak"},
		{"/v1/admin/workloads/{id}", "delete", "keycloak"},
		{"/v1/admin/workloads/{id}/suspend", "post", "keycloak"}, {"/v1/admin/workloads/{id}/resume", "post", "keycloak"},
		{"/v1/admin/workloads/{id}/revoke-certs", "post", "keycloak"}, {"/v1/admin/workloads/{id}/access", "post", "keycloak"},
		{"/v1/admin/workloads/{id}/access/{aid}/approve", "post", "keycloak"},
		{"/v1/admin/workloads/{id}/access/{aid}/reject", "post", "keycloak"},
		{"/v1/admin/workloads/{id}/access/{aid}", "delete", "keycloak"},
		{"/v1/admin/exec-profiles", "get", "keycloak"}, {"/v1/admin/exec-profiles/{name}", "get", "keycloak"},
		{"/v1/admin/exec-profiles/{name}/versions", "post", "keycloak"},
		{"/v1/node/exec-profiles", "get", "keycloakNode"},
	} {
		op, _ := doc.Paths[r.path][r.method].(map[string]any)
		if op == nil {
			t.Errorf("%s %s not documented", r.method, r.path)
			continue
		}
		if sec, _ := op["security"].([]any); len(sec) != 1 {
			t.Errorf("%s %s: needs exactly one security requirement", r.method, r.path)
		} else if m, _ := sec[0].(map[string]any); m[r.sec] == nil {
			t.Errorf("%s %s: security should be %s, got %v", r.method, r.path, r.sec, sec[0])
		}
		// A human endpoint must never accept a workload token, and vice versa.
		if strings.HasPrefix(r.path, "/v1/admin/") && r.sec != "keycloak" {
			t.Errorf("%s admin route must use the human token scheme", r.path)
		}
	}
	if doc.Components.SecuritySchemes["workloadToken"] == nil {
		t.Error("workloadToken security scheme missing")
	}
	sc := doc.Components.Schemas
	for _, c := range []string{"WorkloadAccessRequest", "WorkloadEnrollRequest", "WorkloadCreateRequest", "WorkloadApprovalResponse",
		"WorkloadAccessResponse", "WorkloadResponse", "WorkloadSignRequest", "WorkloadSignResponse", "WorkloadNarrowing",
		"WorkloadApproveRequest", "WorkloadRejectRequest", "WorkloadApproveResponse", "WorkloadDeleteResponse", "ExecParam",
		"ExecProfileRequest", "ExecProfileResponse", "NodeExecProfilesResponse"} {
		if _, ok := sc[c]; !ok {
			t.Errorf("schema %s missing", c)
		}
	}
	// There is no field a requester could use to claim sensitivity or approval.
	for _, c := range []string{"WorkloadAccessRequest", "WorkloadEnrollRequest", "WorkloadCreateRequest"} {
		for f := range sc[c].Properties {
			if strings.Contains(f, "sensitive") || strings.Contains(f, "approv") || f == "status" {
				t.Errorf("%s.%s lets a requester set what only the CA/admin decides", c, f)
			}
		}
	}
	for _, f := range []string{"workload_access", "workload_sensitive_approvals"} {
		if _, ok := sc["Features"].Properties[f]; !ok {
			t.Errorf("Features.%s missing", f)
		}
	}
	var audit struct {
		Enum []string `yaml:"enum"`
	}
	n := sc["AuditEvent"].Properties["action"]
	if err := n.Decode(&audit); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{api.ActionWorkloadEnroll, api.ActionWorkloadCreate, api.ActionWorkloadUpdate, api.ActionWorkloadSuspend,
		api.ActionWorkloadResume, api.ActionWorkloadDelete, api.ActionWorkloadRevokeCerts, api.ActionWorkloadAccessCreate,
		api.ActionWorkloadAccessApprove, api.ActionWorkloadAccessReject, api.ActionWorkloadAccessRevoke,
		api.ActionWorkloadAccessExpire, api.ActionExecProfileCreate} {
		if !slices.Contains(audit.Enum, a) {
			t.Errorf("AuditEvent.action lacks %s", a)
		}
	}
	if !strings.Contains(string(b), "sshtrust-workload-sign-v1") {
		t.Error("WorkloadSignMessage format not documented")
	}
}
