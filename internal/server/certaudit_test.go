package server

import (
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func auditStrings(t *testing.T, v any) []string {
	t.Helper()
	l, ok := v.([]any)
	if !ok {
		t.Fatalf("not a list: %#v", v)
	}
	out := make([]string, 0, len(l))
	for _, e := range l {
		out = append(out, e.(string))
	}
	return out
}

// Security review L3: cert.issue records where each principal comes from.
func TestCertIssueAuditSources(t *testing.T) {
	f := newRoleFixture(t)
	sv := f.createServer(t, sshd1)
	g1 := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops"})
	g2 := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectUser, Subject: "minh"})
	g3 := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: api.SubjectRole, Subject: "ssh-ops"})

	device, devID := f.enrollActive(t, "ops", registry.KeyTPM)
	if rec := f.sign(t, "ops", device, devID, nil); rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	ev := f.lastAudit(t, api.ActionCertIssue)
	if ev.Detail["key_id"] != "minh@"+devID {
		t.Fatalf("key_id %v", ev.Detail["key_id"])
	}
	via, ok := ev.Detail["via"].(map[string]any)
	if !ok || len(via) != 2 || via["sshd-1:deploy"] != "user" || via["sshd-1:ubuntu-dev"] != "role:ssh-ops" {
		t.Fatalf("via %#v", ev.Detail["via"])
	}
	wantIDs := []string{g1.ID, g2.ID, g3.ID}
	slices.Sort(wantIDs)
	if got := auditStrings(t, ev.Detail["grant_ids"]); !slices.Equal(got, wantIDs) {
		t.Fatalf("grant_ids %v, want %v", got, wantIDs)
	}
	// Only the filtered role that contributed: not offline_access /
	// default-roles-*.
	if got := auditStrings(t, ev.Detail["matched_roles"]); !slices.Equal(got, []string{"ssh-ops"}) {
		t.Fatalf("matched_roles %v", got)
	}
	if got := auditStrings(t, ev.Detail["matched_groups"]); len(got) != 0 {
		t.Fatalf("matched_groups %v", got)
	}
	for _, k := range []string{"via_truncated", "grant_ids_truncated", "matched_roles_truncated", "matched_groups_truncated"} {
		if _, ok := ev.Detail[k]; ok {
			t.Fatalf("%s set without truncation", k)
		}
	}
}

func TestCertSourceDetailCaps(t *testing.T) {
	dec := &policy.Decision{}
	for i := range maxAuditSourceItems + 5 {
		p := fmt.Sprintf("s%02d:a", i)
		dec.Principals = append(dec.Principals, p)
		dec.Sources = append(dec.Sources, policy.PrincipalSource{Principal: p, Via: fmt.Sprintf("role:r%02d", i),
			Subjects: []string{fmt.Sprintf("role:r%02d", i), fmt.Sprintf("group:g%02d", i)}, GrantIDs: []string{fmt.Sprintf("id%02d", i)}})
	}
	d := certSourceDetail(dec)
	if via := d["via"].(map[string]string); len(via) != maxAuditSourceItems || via["s00:a"] != "role:r00" {
		t.Fatalf("via %d entries", len(via))
	}
	for _, k := range []string{"grant_ids", "matched_groups", "matched_roles"} {
		if l := d[k].([]string); len(l) != maxAuditSourceItems || d[k+"_truncated"] != true {
			t.Fatalf("%s: %d entries, truncated %v", k, len(l), d[k+"_truncated"])
		}
	}
	if d["via_truncated"] != true {
		t.Fatal("via_truncated missing")
	}
	// Empty decision: empty lists, not null.
	d = certSourceDetail(&policy.Decision{})
	if l := d["grant_ids"].([]string); l == nil || len(l) != 0 {
		t.Fatalf("grant_ids %#v", d["grant_ids"])
	}
}
