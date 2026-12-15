package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/evgcorp/sshtrust/internal/api"
)

// DefaultExecDir holds the exec profiles this node may run: one file per
// profile version (name@version.json), written by the sync from
// GET /v1/node/exec-profiles and read by `sshtrust-node exec`.
const DefaultExecDir = "/etc/sshtrust/exec.d"

const (
	maxExecProfilesBody = 1 << 20
	maxExecProfileFile  = 64 << 10
	// The limits mirror internal/server/execprofile.go. The CA checks them first;
	// the node checks them again because the file it reads is what runs as the account.
	maxProfileArgv     = 32
	maxProfileArgLen   = 256
	maxProfileParams   = 16
	maxProfileEnum     = 64
	maxProfileRegexLen = 256
	maxProfileRuntime  = 3600
	maxParamValueLen   = 256
)

var (
	paramNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	enumValueRe   = regexp.MustCompile(`^[A-Za-z0-9._:/@=,+-]{1,128}$`)
	placeholderRe = regexp.MustCompile(`^\{([a-z][a-z0-9_]{0,31})\}$`)
	execFileRe    = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,40})@([1-9][0-9]{0,8})\.json$`)
)

// ErrProfileNotFound: no file for name@version in the exec directory.
var ErrProfileNotFound = errors.New("profile not found on this node")

// ErrProfileInvalid: the profile file or the CA's entry fails a check.
var ErrProfileInvalid = errors.New("profile is not valid on this node")

// ExecParam mirrors api.ExecParam: exactly one of Enum or Regex.
type ExecParam struct {
	Enum  []string `json:"enum,omitempty"`
	Regex string   `json:"regex,omitempty"`
}

// ExecProfile is one immutable profile version. A nil or empty Argv is a
// shell profile: exec never runs those.
type ExecProfile struct {
	Name       string               `json:"name"`
	Version    int                  `json:"version"`
	Argv       []string             `json:"argv"`
	Params     map[string]ExecParam `json:"params,omitempty"`
	PTY        bool                 `json:"pty"`
	MaxRuntime int                  `json:"max_runtime_seconds"`
}

// FileName is the name of the profile's file in the exec directory.
func (p ExecProfile) FileName() string {
	return p.Name + "@" + strconv.Itoa(p.Version) + ".json"
}

// CompiledProfile is a profile that passed every check, with its anchored
// regular expressions and the parameters in argv order.
type CompiledProfile struct {
	Profile ExecProfile
	order   []string                  // parameter names in argv order, each once
	match   map[string]*regexp.Regexp // anchored regex of each regex parameter
}

// printable reports whether s has no control characters (bytes < 0x20 or DEL).
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// CompileExecProfile checks p the way the CA does and returns it ready to bind.
// Every failure wraps ErrProfileInvalid with a static reason.
func CompileExecProfile(p ExecProfile) (*CompiledProfile, error) {
	bad := func(format string, a ...any) (*CompiledProfile, error) {
		return nil, fmt.Errorf("%w: %s", ErrProfileInvalid, fmt.Sprintf(format, a...))
	}
	if !api.WorkloadNameRe.MatchString(p.Name) {
		return bad("name")
	}
	if p.Version < 1 {
		return bad("version")
	}
	if p.MaxRuntime < 1 || p.MaxRuntime > maxProfileRuntime {
		return bad("max_runtime_seconds must be 1..%d", maxProfileRuntime)
	}
	if len(p.Argv) == 0 {
		return bad("no argv: shell profiles are not run by exec")
	}
	if len(p.Argv) > maxProfileArgv || len(p.Params) > maxProfileParams {
		return bad("too many argv elements or parameters")
	}
	cp := &CompiledProfile{Profile: p, match: map[string]*regexp.Regexp{}}
	for name, pc := range p.Params {
		if !paramNameRe.MatchString(name) {
			return bad("parameter name")
		}
		if (len(pc.Enum) == 0) == (pc.Regex == "") {
			return bad("parameter %s needs exactly one of enum or regex", name)
		}
		if len(pc.Enum) > maxProfileEnum {
			return bad("parameter %s: too many enum values", name)
		}
		for _, v := range pc.Enum {
			if !enumValueRe.MatchString(v) {
				return bad("parameter %s: enum value has characters not allowed", name)
			}
		}
		if pc.Regex == "" {
			continue
		}
		if len(pc.Regex) > maxProfileRegexLen || !printable(pc.Regex) {
			return bad("parameter %s: regex too long or has control characters", name)
		}
		// The standalone compile rejects an unbalanced pattern that would
		// otherwise slip past the wrapping group and break the anchors.
		if _, err := regexp.Compile(pc.Regex); err != nil {
			return bad("parameter %s: regex does not compile", name)
		}
		re, err := regexp.Compile("^(?:" + pc.Regex + ")$")
		if err != nil {
			return bad("parameter %s: regex does not compile", name)
		}
		cp.match[name] = re
	}
	used := map[string]int{}
	for i, el := range p.Argv {
		if el == "" || len(el) > maxProfileArgLen || !printable(el) {
			return bad("argv[%d] empty, too long or has control characters", i)
		}
		if m := placeholderRe.FindStringSubmatch(el); m != nil {
			if i == 0 {
				return bad("argv[0] must be an absolute path, not a parameter")
			}
			if _, ok := p.Params[m[1]]; !ok {
				return bad("argv[%d] uses an undeclared parameter", i)
			}
			used[m[1]]++
			cp.order = append(cp.order, m[1])
			continue
		}
		if strings.ContainsAny(el, "{}") {
			return bad("argv[%d]: a placeholder must be a whole element", i)
		}
	}
	if !strings.HasPrefix(p.Argv[0], "/") {
		return bad("argv[0] must be an absolute path (execve, no PATH lookup)")
	}
	for name := range p.Params {
		if used[name] != 1 {
			return bad("parameter %s must appear exactly once in argv", name)
		}
	}
	return cp, nil
}

// Bind checks the parameter tokens of one forced command, one per parameter in
// argv order, and returns the argv to run. A value starting with '-' is refused
// even when the pattern would allow it, so no value can pass as an option.
func (c *CompiledProfile) Bind(tokens []string) ([]string, error) {
	if len(tokens) > len(c.order) {
		return nil, ErrTooManyParams
	}
	if len(tokens) < len(c.order) {
		return nil, ErrTooFewParams
	}
	values := make(map[string]string, len(c.order))
	for i, name := range c.order {
		v := tokens[i]
		if v == "" || len(v) > maxParamValueLen {
			return nil, fmt.Errorf("%w: %s", ErrParamValue, name)
		}
		if v[0] == '-' {
			return nil, fmt.Errorf("%w: %s", ErrParamDash, name)
		}
		var ok bool
		if re := c.match[name]; re != nil {
			ok = re.MatchString(v)
		} else {
			ok = slices.Contains(c.Profile.Params[name].Enum, v)
		}
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrParamValue, name)
		}
		values[name] = v
	}
	argv := make([]string, len(c.Profile.Argv))
	for i, el := range c.Profile.Argv {
		if m := placeholderRe.FindStringSubmatch(el); m != nil {
			argv[i] = values[m[1]]
		} else {
			argv[i] = el
		}
	}
	return argv, nil
}

// ParseExecProfiles reads a GET /v1/node/exec-profiles body. An entry that fails
// CompileExecProfile is returned as a problem and left out, so its file is
// removed (fail closed). Shell entries (no argv) are skipped silently. A body
// without the "profiles" key is an error: the files then stay as they are.
func ParseExecProfiles(body []byte) (profiles []ExecProfile, problems []error, err error) {
	var resp struct {
		Profiles *[]ExecProfile `json:"profiles"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil, fmt.Errorf("decoding exec profiles: %w", err)
	}
	if resp.Profiles == nil {
		return nil, nil, errors.New("exec profiles: response has no profiles list")
	}
	seen := map[string]bool{}
	for _, p := range *resp.Profiles {
		if len(p.Argv) == 0 {
			continue
		}
		if _, err := CompileExecProfile(p); err != nil {
			problems = append(problems, fmt.Errorf("%s@%d: %w", trunc(p.Name, 64), p.Version, err))
			continue
		}
		if seen[p.FileName()] {
			problems = append(problems, fmt.Errorf("%s@%d: listed twice", trunc(p.Name, 64), p.Version))
			continue
		}
		seen[p.FileName()] = true
		profiles = append(profiles, p)
	}
	return profiles, problems, nil
}

// ExecApplyResult counts what ApplyExecProfiles did.
type ExecApplyResult struct{ Written, Removed, Unchanged int }

// ApplyExecProfiles makes dir hold exactly the given profiles. Files are written
// atomically and only when their content changes. Only files named like
// name@version.json are ever removed, so anything an operator put there stays.
func ApplyExecProfiles(dir string, profiles []ExecProfile) (ExecApplyResult, error) {
	var res ExecApplyResult
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return res, err
	}
	want := make(map[string][]byte, len(profiles))
	for _, p := range profiles {
		b, err := json.Marshal(p)
		if err != nil {
			return res, err
		}
		want[p.FileName()] = append(b, '\n')
	}
	var errs []error
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		changed, err := WriteFileAtomic(filepath.Join(dir, n), want[n], 0o644)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
			continue
		}
		if changed {
			res.Written++
		} else {
			res.Unchanged++
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return res, errors.Join(append(errs, err)...)
	}
	for _, e := range entries {
		n := e.Name()
		if _, keep := want[n]; keep || !execFileRe.MatchString(n) {
			continue
		}
		p := filepath.Join(dir, n)
		st, err := os.Lstat(p)
		switch {
		case err != nil:
			errs = append(errs, err)
		case !st.Mode().IsRegular():
			errs = append(errs, fmt.Errorf("%s: not a regular file, left alone", p))
		default:
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			} else {
				res.Removed++
			}
		}
	}
	return res, errors.Join(errs...)
}

// ExecStore reads the profile files in Dir. With RequireRootOwner (the daemon
// and `exec` on a real node) the directory and each file must be owned by root
// and not writable by group or others: the profile decides which argv runs as
// the login account, so that account must not be able to change it.
type ExecStore struct {
	Dir              string
	RequireRootOwner bool
}

// checkTrusted applies the ownership rule to one path.
func (s ExecStore) checkTrusted(path string, fi os.FileInfo) error {
	if !s.RequireRootOwner {
		return nil
	}
	uid, ok := ownerUID(fi)
	if !ok || uid != 0 {
		return fmt.Errorf("%s: not owned by root", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by group or others", path)
	}
	return nil
}

// Load returns the compiled profile name@version, or ErrProfileNotFound.
func (s ExecStore) Load(name string, version int) (*CompiledProfile, error) {
	dirInfo, err := os.Lstat(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrProfileNotFound
	}
	if err != nil {
		return nil, err
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrProfileInvalid, s.Dir)
	}
	if err := s.checkTrusted(s.Dir, dirInfo); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProfileInvalid, err)
	}
	// The parent must not let the account rename the directory away: root-owned,
	// and not writable by others unless sticky (like /tmp).
	if parent, err := os.Lstat(filepath.Dir(filepath.Clean(s.Dir))); err == nil && s.RequireRootOwner {
		if uid, ok := ownerUID(parent); !ok || uid != 0 || (parent.Mode().Perm()&0o022 != 0 && parent.Mode()&os.ModeSticky == 0) {
			return nil, fmt.Errorf("%w: parent of %s is not root-owned or is writable by others", ErrProfileInvalid, s.Dir)
		}
	}
	path := filepath.Join(s.Dir, name+"@"+strconv.Itoa(version)+".json")
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrProfileNotFound
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrProfileInvalid, path)
	}
	if err := s.checkTrusted(path, fi); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProfileInvalid, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxExecProfileFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxExecProfileFile {
		return nil, fmt.Errorf("%w: file too large", ErrProfileInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p ExecProfile
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: decoding file", ErrProfileInvalid)
	}
	if p.Name != name || p.Version != version {
		return nil, fmt.Errorf("%w: file does not match its name", ErrProfileInvalid)
	}
	return CompileExecProfile(p)
}

// ExecProfilesSyncer keeps Dir in sync with GET /v1/node/exec-profiles. Any
// network, HTTP or decoding failure leaves the existing files untouched.
type ExecProfilesSyncer struct {
	CA  *CAClient
	Log *slog.Logger
	URL string // full URL of /v1/node/exec-profiles
	Dir string // exec directory, normally DefaultExecDir
}

// Run syncs once. A 404 is an answer, not an outage: the CA has workload access
// off (workload.enabled) or does not have the route, so no profile may run here
// and the files are removed. Any other failure keeps the files as they are.
func (e *ExecProfilesSyncer) Run(ctx context.Context) error {
	body, err := e.CA.do(ctx, "GET", e.URL, nil, maxExecProfilesBody)
	var he *HTTPError
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		body, err = []byte(`{"profiles":[]}`), nil
	}
	if err != nil {
		return fmt.Errorf("fetching exec profiles: %w", err)
	}
	profiles, problems, err := ParseExecProfiles(body)
	if err != nil {
		return err
	}
	for _, pr := range problems {
		e.Log.Error("exec profiles: invalid entry ignored", "err", pr)
	}
	res, err := ApplyExecProfiles(e.Dir, profiles)
	if res.Written+res.Removed > 0 {
		e.Log.Info("exec profiles updated", "written", res.Written, "removed", res.Removed, "unchanged", res.Unchanged)
	}
	if err != nil {
		return fmt.Errorf("applying exec profiles: %w", err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("exec profiles: %d invalid entries ignored", len(problems))
	}
	return nil
}
