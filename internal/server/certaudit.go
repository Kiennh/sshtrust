package server

import (
	"maps"
	"slices"
	"strings"

	"github.com/evgcorp/sshtrust/internal/policy"
)

// maxAuditSourceItems caps each list/map of cert.issue source details, so
// one certificate with many grants cannot bloat the audit log.
const maxAuditSourceItems = 32

// certSourceDetail returns the cert.issue audit fields explaining where the
// principals of dec come from (security review L3):
//   - via: principal -> winning source (policy.PrincipalSource.Via);
//   - grant_ids: every grant behind a principal, deduplicated and sorted;
//   - matched_groups / matched_roles: groups under group_prefix and filtered
//     realm roles that actually contributed a principal (not every group or
//     role of the token);
//   - matched_server_groups / matched_server_group_ids / matched_tags
//     (0.10.0): server groups (names and IDs: a name can be reused after a
//     rename) and tags targeted by the grants behind the principals.
//
// Each is capped at maxAuditSourceItems; "<key>_truncated": true marks a cut.
// Only names already known to admins (grant IDs, server principals, group
// and role names) are recorded, never token content.
func certSourceDetail(dec *policy.Decision) map[string]any {
	via := map[string]string{}
	grantSet, groupSet, roleSet := map[string]bool{}, map[string]bool{}, map[string]bool{}
	serverGroupSet, serverGroupIDSet, tagSet := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, s := range dec.Sources {
		via[s.Principal] = s.Via
		for _, g := range s.GrantIDs {
			grantSet[g] = true
		}
		for _, sub := range s.Subjects {
			if g, ok := strings.CutPrefix(sub, "group:"); ok {
				groupSet[g] = true
			} else if r, ok := strings.CutPrefix(sub, "role:"); ok {
				roleSet[r] = true
			}
		}
		for _, id := range s.ServerGroupIDs {
			serverGroupIDSet[id] = true
		}
		for _, t := range s.Targets {
			if g, ok := strings.CutPrefix(t, "server-group:"); ok {
				serverGroupSet[g] = true
			} else if tg, ok := strings.CutPrefix(t, "tag:"); ok {
				tagSet[tg] = true
			}
		}
	}
	out := map[string]any{}
	// Keep the via entries of the first principals in certificate order.
	if len(via) > maxAuditSourceItems {
		kept := map[string]string{}
		for _, s := range dec.Sources {
			if len(kept) == maxAuditSourceItems {
				break
			}
			kept[s.Principal] = s.Via
		}
		via = kept
		out["via_truncated"] = true
	}
	out["via"] = via
	for key, set := range map[string]map[string]bool{"grant_ids": grantSet, "matched_groups": groupSet, "matched_roles": roleSet,
		"matched_server_groups": serverGroupSet, "matched_server_group_ids": serverGroupIDSet, "matched_tags": tagSet} {
		list := slices.Sorted(maps.Keys(set))
		if len(list) > maxAuditSourceItems {
			list = list[:maxAuditSourceItems]
			out[key+"_truncated"] = true
		}
		if list == nil {
			list = []string{}
		}
		out[key] = list
	}
	return out
}
