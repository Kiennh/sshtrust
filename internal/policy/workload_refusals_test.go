package policy

import (
	"errors"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// A GitLab workload of a sensitive entry must pin ci_config_ref_uri (the
// pipeline file), as a GitHub one pins job_workflow_ref. Covered here because
// workload_test.go only exercises GitHub and Keycloak.
func TestDecideWorkloadSensitiveGitLabNeedsPipelinePin(t *testing.T) {
	const pipeline = "gitlab.example/evgcorp/app//.gitlab-ci.yml@refs/heads/main"
	setup := func(claims map[string]string) *wlFix {
		f := sensitiveFix(t)
		f.wc.Issuers = append(f.wc.Issuers, WorkloadIssuerConfig{Name: "gitlab", Kind: authn.IssuerGitLab,
			Issuer: "https://gitlab.example", Audience: "sshtrust-ca", RequireClaims: map[string]string{"namespace_path": "evgcorp"}})
		f.in.Workload.Issuer, f.in.Workload.Subject = "gitlab", "project_path:evgcorp/app:ref_type:branch:ref:main"
		f.in.Workload.Claims = claims
		f.in.Token = &authn.WorkloadIdentity{Issuer: "gitlab", Kind: authn.IssuerGitLab, Subject: f.in.Workload.Subject,
			Claims: map[string]any{"namespace_path": "evgcorp", "ci_config_ref_uri": pipeline}}
		for k, v := range claims {
			f.in.Token.Claims[k] = v
		}
		f.reseal()
		return f
	}
	if _, err := setup(map[string]string{}).decide(); !errors.Is(err, ErrAccessTooWeak) {
		t.Fatalf("sensitive gitlab entry without a pipeline pin: %v", err)
	}
	if _, err := setup(map[string]string{"ci_config_ref_uri": ""}).decide(); !errors.Is(err, ErrAccessTooWeak) {
		t.Fatalf("empty pipeline pin: %v", err)
	}
	d, err := setup(map[string]string{"ci_config_ref_uri": pipeline}).decide()
	if err != nil || !d.Sensitive || d.TTL != 5*time.Minute {
		t.Fatalf("pinned gitlab entry: %+v %v", d, err)
	}
}

// Entries of a non-sensitive kind never carry a pipeline pin requirement: a
// dev entry of a GitLab workload issues without one.
func TestDecideWorkloadNonSensitiveGitLabNeedsNoPin(t *testing.T) {
	f := newWL(t)
	f.wc.Issuers = append(f.wc.Issuers, WorkloadIssuerConfig{Name: "gitlab", Kind: authn.IssuerGitLab,
		Issuer: "https://gitlab.example", Audience: "sshtrust-ca", RequireClaims: map[string]string{"namespace_path": "evgcorp"}})
	f.in.Workload.Issuer, f.in.Workload.Subject, f.in.Workload.Claims = "gitlab", "project_path:evgcorp/app:ref_type:branch:ref:main", map[string]string{}
	f.in.Token = &authn.WorkloadIdentity{Issuer: "gitlab", Kind: authn.IssuerGitLab, Subject: f.in.Workload.Subject,
		Claims: map[string]any{"namespace_path": "evgcorp"}}
	f.reseal()
	if d, err := f.decide(); err != nil || d.Sensitive {
		t.Fatalf("non-sensitive gitlab entry: %+v %v", d, err)
	}
}

// A sensitive entry is meant for the principals it names: on a prod server
// nothing is dropped (only a non-sensitive entry drops sensitive principals).
func TestDecideWorkloadSensitiveEntryNeverDropsPrincipals(t *testing.T) {
	f := sensitiveFix(t) // stg1 is prod here
	f.in.Servers = []*registry.Server{f.stg1}
	d, err := f.decide()
	if err != nil || len(d.Dropped) != 0 || len(d.Principals) != 1 {
		t.Fatalf("sensitive entry: %+v %v", d, err)
	}
}
