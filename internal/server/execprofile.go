package server

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Exec profiles: the command a workload certificate may run. A profile
// version is immutable (a change is a new version); an access entry pins one
// version, and moving to another is a new approval. The CA only stores and
// validates profiles; sshtrust-node enforces them (force-command).

var (
	paramNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// enumValueRe is the token alphabet of SSH_ORIGINAL_COMMAND on the node
	// (docs 4.4): no shell metacharacters, no spaces.
	enumValueRe = regexp.MustCompile(`^[A-Za-z0-9._:/@=,+-]{1,128}$`)
)

const (
	maxProfileArgv     = 32
	maxProfileArgLen   = 256
	maxProfileParams   = 16
	maxProfileEnum     = 64
	maxProfileRegexLen = 256
)

// execProfileFromRequest validates a profile body and returns the (unversioned)
// profile. Argv is run by execve without a shell: argv[0] is an absolute path
// and never a placeholder, every other element is a literal or exactly one
// "{param}", and each declared parameter appears exactly once, so what the
// workload can vary is only what its constraints allow.
func execProfileFromRequest(name string, req *api.ExecProfileRequest, createdBy string) (*registry.ExecProfile, error) {
	if !api.WorkloadNameRe.MatchString(name) {
		return nil, bad("tên profile không hợp lệ: cần khớp %s", api.WorkloadNameRe)
	}
	if !validText(req.Description, 1000) {
		return nil, bad("description tối đa 1000 byte, không chứa ký tự điều khiển")
	}
	if req.MaxRuntime < 1 || req.MaxRuntime > 3600 {
		return nil, bad("max_runtime_seconds phải trong khoảng 1..3600")
	}
	if len(req.Params) > maxProfileParams {
		return nil, bad("tối đa %d tham số mỗi profile", maxProfileParams)
	}
	params := map[string]registry.ExecParam{}
	for pn, pc := range req.Params {
		if !paramNameRe.MatchString(pn) {
			return nil, bad("tên tham số %q không hợp lệ: cần khớp %s", cleanClaimText(pn, 40), paramNameRe)
		}
		if (len(pc.Enum) == 0) == (pc.Regex == "") {
			return nil, bad("tham số %s cần đúng một ràng buộc: enum hoặc regex", pn)
		}
		if len(pc.Enum) > maxProfileEnum {
			return nil, bad("tham số %s: tối đa %d giá trị enum", pn, maxProfileEnum)
		}
		for _, v := range pc.Enum {
			if !enumValueRe.MatchString(v) {
				return nil, bad("tham số %s: giá trị enum %q chứa ký tự không được phép (chỉ A-Za-z0-9._:/@=,+-)", pn, cleanClaimText(v, 40))
			}
		}
		if pc.Regex != "" {
			if len(pc.Regex) > maxProfileRegexLen || !validText(pc.Regex, maxProfileRegexLen) {
				return nil, bad("tham số %s: regex quá dài hoặc có ký tự điều khiển", pn)
			}
			if _, err := regexp.Compile("^(?:" + pc.Regex + ")$"); err != nil {
				return nil, bad("tham số %s: regex không hợp lệ", pn)
			}
		}
		params[pn] = registry.ExecParam{Enum: append([]string(nil), pc.Enum...), Regex: pc.Regex}
	}
	var argv []string
	if len(req.Argv) > 0 {
		if len(req.Argv) > maxProfileArgv {
			return nil, bad("argv tối đa %d phần tử", maxProfileArgv)
		}
		used := map[string]int{}
		for i, el := range req.Argv {
			if el == "" || len(el) > maxProfileArgLen || !validText(el, maxProfileArgLen) || strings.ContainsAny(el, "\n\t") {
				return nil, bad("argv[%d] rỗng, quá dài hoặc có ký tự điều khiển", i)
			}
			switch {
			case strings.HasPrefix(el, "{") && strings.HasSuffix(el, "}"):
				pn := el[1 : len(el)-1]
				if i == 0 {
					return nil, bad("argv[0] phải là đường dẫn tuyệt đối, không phải tham số")
				}
				if _, ok := params[pn]; !ok {
					return nil, bad("argv[%d] dùng tham số {%s} chưa khai báo trong params", i, cleanClaimText(pn, 40))
				}
				used[pn]++
			case strings.ContainsAny(el, "{}"):
				return nil, bad("argv[%d]: chỉ được là chuỗi nguyên văn hoặc đúng một {tham_số}", i)
			}
		}
		if !strings.HasPrefix(req.Argv[0], "/") {
			return nil, bad("argv[0] phải là đường dẫn tuyệt đối (lệnh chạy bằng execve, không qua shell và không tìm PATH)")
		}
		for pn := range params {
			if used[pn] != 1 {
				return nil, bad("tham số %s phải xuất hiện đúng một lần trong argv", pn)
			}
		}
		argv = append([]string(nil), req.Argv...)
	} else if len(params) > 0 {
		return nil, bad("profile shell (argv rỗng) không có tham số")
	}
	return &registry.ExecProfile{Name: name, Description: cleanClaimText(req.Description, 1000), Argv: argv, Params: params, PTY: req.PTY,
		MaxRuntime: req.MaxRuntime, CreatedBy: createdBy}, nil
}

// profileWarnings are stable hints about a profile: a regex that lets nearly
// anything through makes the profile close to a remote shell.
func profileWarnings(params map[string]registry.ExecParam) []string {
	var out []string
	names := make([]string, 0, len(params))
	for n := range params {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		re := params[n].Regex
		if re != "" && (strings.Contains(re, ".*") || strings.Contains(re, ".+") || strings.Contains(re, `\S`) || strings.Contains(re, `[^`)) {
			out = append(out, "broad_regex:"+n)
		}
	}
	return out
}

func toProfileResponse(p *registry.ExecProfile) api.ExecProfileResponse {
	params := map[string]api.ExecParam{}
	for k, v := range p.Params {
		params[k] = api.ExecParam{Enum: append([]string(nil), v.Enum...), Regex: v.Regex}
	}
	out := api.ExecProfileResponse{Name: p.Name, Version: p.Version, Description: p.Description, Argv: append([]string(nil), p.Argv...),
		Params: params, PTY: p.PTY, MaxRuntime: p.MaxRuntime, CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt, Warnings: profileWarnings(p.Params)}
	if len(p.Argv) == 0 {
		out.Argv = nil
		out.Warnings = append(out.Warnings, "shell_profile")
	}
	return out
}

func (s *Server) adminListExecProfiles(w http.ResponseWriter, r *http.Request) {
	all, err := s.Store.ListExecProfiles(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	latest := map[string]*registry.ExecProfile{}
	for _, p := range all { // ordered by name, version
		latest[p.Name] = p
	}
	out := []api.ExecProfileResponse{}
	for _, p := range all {
		if latest[p.Name] == p {
			out = append(out, toProfileResponse(p))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

func (s *Server) adminGetExecProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	all, err := s.Store.ListExecProfiles(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	entries, err := s.Store.ListWorkloadAccess(r.Context(), registry.WorkloadAccessFilter{})
	if err != nil {
		s.internal(w, err)
		return
	}
	wls, err := s.Store.ListWorkloads(r.Context(), registry.WorkloadFilter{})
	if err != nil {
		s.internal(w, err)
		return
	}
	names := map[string]string{}
	for _, wl := range wls {
		names[wl.ID] = wl.Name
	}
	out := []api.ExecProfileResponse{}
	for _, p := range all {
		if p.Name != name {
			continue
		}
		resp := toProfileResponse(p)
		for _, a := range entries {
			if a.Profile == p.Name && a.ProfileVersion == p.Version {
				resp.UsedBy = append(resp.UsedBy, names[a.WorkloadID]+"/"+a.Name)
			}
		}
		sort.Strings(resp.UsedBy)
		out = append(out, resp)
	}
	if len(out) == 0 {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeExecProfileNotFound, "không tìm thấy profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

func (s *Server) adminCreateExecProfileVersion(w http.ResponseWriter, r *http.Request) {
	var req api.ExecProfileRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	_, admin := s.adminActor(r)
	p, err := execProfileFromRequest(r.PathValue("name"), &req, admin)
	if err != nil {
		badRequest(w, err)
		return
	}
	p.CreatedAt = s.Now()
	if err := s.Store.CreateExecProfileVersion(r.Context(), p); err != nil {
		if errors.Is(err, registry.ErrInvalidProfile) {
			badRequest(w, bad("profile không hợp lệ"))
			return
		}
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionExecProfileCreate, TargetType: "exec_profile", TargetID: p.Name}, err)
		s.internal(w, err)
		return
	}
	resp := toProfileResponse(p)
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionExecProfileCreate, TargetType: "exec_profile", TargetID: p.Name + "@" + strconv.Itoa(p.Version),
		Detail: map[string]any{"name": p.Name, "version": p.Version, "argv": p.Argv, "params": len(p.Params), "pty": p.PTY,
			"max_runtime_seconds": p.MaxRuntime, "warnings": resp.Warnings}})
	writeJSON(w, http.StatusOK, resp)
}

// nodeExecProfiles is GET /v1/node/exec-profiles: the profile versions that
// approved, unexpired entries pin on the servers of the calling node (token
// service account, node_client of the server = azp), and nothing else: a node
// learns only the commands it may be asked to run.
func (s *Server) nodeExecProfiles(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	if err := s.Policy.CheckNodeIdentity(id); err != nil {
		writeErrCause(w, http.StatusForbidden, err)
		return
	}
	svs, err := s.Store.ListServers(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	var owned []*registry.Server
	for _, sv := range svs {
		if !policy.NodeOwnsServer(id, sv) {
			continue
		}
		if policy.NodeTokenPredatesRotation(id, sv) {
			writeErrCause(w, http.StatusForbidden, policy.ErrNodeTokenRotated)
			return
		}
		owned = append(owned, sv)
	}
	out := api.NodeExecProfilesResponse{Profiles: []api.ExecProfileResponse{}}
	if len(owned) == 0 {
		writeJSON(w, http.StatusOK, out)
		return
	}
	entries, err := s.Store.ListWorkloadAccess(r.Context(), registry.WorkloadAccessFilter{Status: registry.AccessApproved})
	if err != nil {
		s.internal(w, err)
		return
	}
	now := s.Now()
	type key struct {
		name    string
		version int
	}
	wanted := map[key]bool{}
	for _, a := range entries {
		if a.Profile == "" || !a.ActiveAt(now) {
			continue
		}
		for _, sv := range owned {
			if a.Covers(sv) && sv.HasAccount(a.Account) {
				wanted[key{a.Profile, a.ProfileVersion}] = true
				break
			}
		}
	}
	keys := make([]key, 0, len(wanted))
	for k := range wanted {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].name != keys[j].name {
			return keys[i].name < keys[j].name
		}
		return keys[i].version < keys[j].version
	})
	for _, k := range keys {
		p, err := s.Store.GetExecProfile(r.Context(), k.name, k.version)
		if errors.Is(err, registry.ErrNotFound) {
			continue
		} else if err != nil {
			s.internal(w, err)
			return
		}
		resp := toProfileResponse(p)
		resp.Warnings = nil
		out.Profiles = append(out.Profiles, resp)
	}
	writeJSON(w, http.StatusOK, out)
}
