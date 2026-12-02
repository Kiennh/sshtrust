package main

// Profiles: the CAs this client talks to, one profile each (docs/vi/dev/plans/multi-ca.md).
//
//	~/.sshtrust/profiles.json            {"version":1,"default":"trust","profiles":[{"name":"trust","ca_url":"..."}]}
//	~/.sshtrust/profiles/<name>/...      all the state of one CA (config.json, tokens, keys, certs/, caches)
//	~/.sshtrust/ssh_config               generated from every profile
//
// A profile's directory is the state dir the rest of the client works on, so
// each CA keeps its own token, device key, certificates and Host CA record.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/evgcorp/sshtrust/internal/agent"
)

const (
	profilesFile    = "profiles.json"
	profilesVersion = 1
	profilesDirName = "profiles"
	// stagingDirName holds the legacy state while it is moved into a profile
	// (see migrate.go); it exists only during a migration.
	stagingDirName = ".migrating"
	envCA          = "SSHTRUST_CA"     // name or URL of the CA to use
	envCAURL       = "SSHTRUST_CA_URL" // URL of a CA: selects a listed profile, never creates one
)

// profile is one CA. Name is its handle in the CLI (--ca) and its directory
// name; CAURL is stored exactly as the user gave it (trailing "/" removed),
// because the caches of the CA state compare it byte for byte.
type profile struct {
	Name  string `json:"name"`
	CAURL string `json:"ca_url"`
}

// profileFile is profiles.json.
type profileFile struct {
	Version  int       `json:"version"`
	Default  string    `json:"default,omitempty"`
	Profiles []profile `json:"profiles"`
}

var profileNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// tokenStoreFor is the token store of a state dir. A variable so that tests
// run against files instead of the OS keychain.
var tokenStoreFor = agent.DefaultTokenStore

// errNoCA is the answer of a command that needs a CA when there is none.
var errNoCA = errUsage{"Thiếu cấu hình: chưa có CA nào — thêm bằng `sshtrust ca add <ca_url>` (hoặc đặt SSHTRUST_CA_URL)"}

func profilesPath(home string) string { return filepath.Join(home, profilesFile) }

// profileDir is the state dir of the profile called name.
func profileDir(home, name string) string { return filepath.Join(home, profilesDirName, name) }

// canonicalCAURL is the form used to tell two profiles apart: lower-case
// scheme and host, default port dropped, no trailing "/". It is never stored.
func canonicalCAURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if err := agent.CheckCAURL(raw); err != nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/"), nil
}

// deriveProfileName proposes a name from the first label of the CA's host:
// https://trust-dev.wpublishing.io -> trust-dev.
func deriveProfileName(canon string) string {
	u, err := url.Parse(canon)
	label := ""
	if err == nil {
		label = strings.Split(strings.ToLower(u.Hostname()), ".")[0]
	}
	var b strings.Builder
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if len(name) > 32 {
		name = strings.Trim(name[:32], "-")
	}
	if name == "" {
		return "ca"
	}
	return name
}

// uniqueProfileName returns base, or base-2, base-3... when taken.
func (pf *profileFile) uniqueName(base string) string {
	if pf.find(base) == nil {
		return base
	}
	if len(base) > 28 {
		base = strings.Trim(base[:28], "-")
	}
	for i := 2; ; i++ {
		if cand := fmt.Sprintf("%s-%d", base, i); pf.find(cand) == nil {
			return cand
		}
	}
}

// find returns the profile called name, or nil.
func (pf *profileFile) find(name string) *profile {
	for i := range pf.Profiles {
		if pf.Profiles[i].Name == name {
			return &pf.Profiles[i]
		}
	}
	return nil
}

// findURL returns the profile of the CA at raw (any spelling), or nil.
func (pf *profileFile) findURL(raw string) *profile {
	canon, err := canonicalCAURL(raw)
	if err != nil {
		return nil
	}
	for i := range pf.Profiles {
		if c, err := canonicalCAURL(pf.Profiles[i].CAURL); err == nil && c == canon {
			return &pf.Profiles[i]
		}
	}
	return nil
}

// lookup resolves a --ca value: a profile name, or a CA URL (any spelling).
func (pf *profileFile) lookup(sel string) (profile, error) {
	sel = strings.TrimSpace(sel)
	var p *profile
	if strings.Contains(sel, "://") {
		p = pf.findURL(sel)
	} else {
		p = pf.find(strings.ToLower(sel))
	}
	if p == nil {
		return profile{}, errUsage{fmt.Sprintf("không có CA %q (xem `sshtrust ca list`)", agent.Clean(sel))}
	}
	return *p, nil
}

// choose picks the CA of a command that acts on one CA: the selector when
// given (--ca, SSHTRUST_CA, SSHTRUST_CA_URL), else the default, else the only
// profile. Several profiles and no default is an error that lists them.
func (pf *profileFile) choose(sel string) (profile, error) {
	if sel != "" {
		return pf.lookup(sel)
	}
	if pf.Default != "" {
		if p := pf.find(pf.Default); p != nil {
			return *p, nil
		}
	}
	switch len(pf.Profiles) {
	case 0:
		return profile{}, errNoCA
	case 1:
		return pf.Profiles[0], nil
	}
	return profile{}, errUsage{fmt.Sprintf("có %d CA mà chưa chọn: thêm --ca <tên> hoặc đặt mặc định bằng `sshtrust ca default <tên>` (%s)", len(pf.Profiles), pf.names())}
}

// names lists the profile names, for messages.
func (pf *profileFile) names() string {
	ns := make([]string, len(pf.Profiles))
	for i, p := range pf.Profiles {
		ns[i] = agent.Clean(p.Name)
	}
	return strings.Join(ns, ", ")
}

func (pf *profileFile) validate() error {
	if pf.Version != profilesVersion {
		return fmt.Errorf("phiên bản %d không được hỗ trợ (cần %d)", pf.Version, profilesVersion)
	}
	names, urls := map[string]bool{}, map[string]string{}
	for _, p := range pf.Profiles {
		if !profileNameRe.MatchString(p.Name) {
			return fmt.Errorf("tên CA %q không hợp lệ (chữ thường, số, '-'; tối đa 32 ký tự)", agent.Clean(p.Name))
		}
		if names[p.Name] {
			return fmt.Errorf("tên CA %q bị trùng", p.Name)
		}
		names[p.Name] = true
		canon, err := canonicalCAURL(p.CAURL)
		if err != nil {
			return fmt.Errorf("CA %s: %w", p.Name, err)
		}
		if other, dup := urls[canon]; dup {
			return fmt.Errorf("hai CA %s và %s cùng một địa chỉ", other, p.Name)
		}
		urls[canon] = p.Name
	}
	if pf.Default != "" && !names[pf.Default] {
		return fmt.Errorf("CA mặc định %q không có trong danh sách", agent.Clean(pf.Default))
	}
	return nil
}

// readProfiles returns profiles.json, or nil when there is none.
func readProfiles(home string) (*profileFile, error) {
	b, err := os.ReadFile(profilesPath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("không đọc được %s: %w", profilesPath(home), err)
	}
	var pf profileFile
	if err := json.Unmarshal(b, &pf); err != nil {
		return nil, fmt.Errorf("%s hỏng: %w", profilesPath(home), err)
	}
	if err := pf.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", profilesPath(home), err)
	}
	return &pf, nil
}

// writeProfiles replaces profiles.json atomically (0600).
func writeProfiles(home string, pf *profileFile) error {
	if err := agent.EnsurePrivateDir(home); err != nil {
		return err
	}
	if pf.Profiles == nil {
		pf.Profiles = []profile{}
	}
	pf.Version = profilesVersion
	b, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return err
	}
	return agent.WriteFileAtomic(profilesPath(home), append(b, '\n'), 0o600)
}

// stateLockName is the lock file of a state root.
const stateLockName = ".lock"

// withStateLock runs fn while holding the exclusive lock of the state root, so
// that two sshtrust processes never migrate or rewrite profiles.json together.
func withStateLock(home string, fn func() error) error {
	if err := agent.EnsurePrivateDir(home); err != nil {
		return err
	}
	unlock, err := agent.LockState(filepath.Join(home, stateLockName))
	if err != nil {
		return fmt.Errorf("không khóa được thư mục trạng thái %s: %w (tiến trình sshtrust khác đang chạy?)", home, err)
	}
	defer unlock()
	return fn()
}

// openState brings the state dir to the profile layout (migrating a one-CA
// state from before profiles, see migrate.go) under the state lock, and returns
// the profiles. It never creates a profile: SSHTRUST_CA_URL only selects one.
// Notices go to warn.
func openState(home string, warn io.Writer) (*profileFile, error) {
	var pf *profileFile
	err := withStateLock(home, func() error {
		var err error
		pf, err = prepareProfilesLocked(home, warn)
		return err
	})
	return pf, err
}

// readStateNoMigrate returns profiles.json without changing anything: nil when
// there is none (never migrated). Completion and the background refresh use it,
// so that they cannot start a migration.
func readStateNoMigrate(home string) (*profileFile, error) {
	return readProfiles(home)
}

// newProfile builds a profile for the CA at raw. name "" derives it from the
// host and makes it unique. It checks the URL and the name, not the network.
func newProfile(pf *profileFile, raw, name string) (profile, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	canon, err := canonicalCAURL(raw)
	if err != nil {
		return profile{}, errUsage{err.Error()}
	}
	if p := pf.findURL(canon); p != nil {
		return profile{}, errUsage{fmt.Sprintf("CA %s đã có trong profile %q", agent.Clean(raw), p.Name)}
	}
	if name == "" {
		name = pf.uniqueName(deriveProfileName(canon))
	} else if !profileNameRe.MatchString(name) {
		return profile{}, errUsage{fmt.Sprintf("tên CA %q không hợp lệ: chỉ chữ thường, số và '-', tối đa 32 ký tự", agent.Clean(name))}
	} else if pf.find(name) != nil {
		return profile{}, errUsage{fmt.Sprintf("đã có CA tên %q", name)}
	}
	return profile{Name: name, CAURL: raw}, nil
}

// openProfile returns the app that works on one profile's state dir. Its
// ca_url is the profile's, whatever config.json or the environment says.
func openProfile(home string, p profile, out, errw io.Writer) (*app, error) {
	if err := agent.CheckCAURL(p.CAURL); err != nil {
		return nil, fmt.Errorf("CA %s: %w (đặt ca_url https; http chỉ dùng cho localhost)", agent.Clean(p.Name), err)
	}
	dir := profileDir(home, p.Name)
	cfg := readConfig(dir)
	cfg.CAURL = p.CAURL
	a := newApp(dir, cfg, out, errw)
	a.name = p.Name
	a.home = home
	return a, nil
}

// setPeers records the other profiles of the state: their host_pattern takes
// part in the overlap check (hostPatternClash).
func (a *app) setPeers(pf *profileFile) {
	a.peers = nil
	for _, p := range pf.Profiles {
		if p.Name != a.name {
			a.peers = append(a.peers, p)
		}
	}
}

// cachedHostPattern is the host_pattern a profile last learned from its CA,
// from the discovery cache or the Host CA record of the same ca_url. It never
// touches the network; "" when nothing is known.
func cachedHostPattern(dir, caURL string) string {
	if c, err := agent.LoadDiscoveryCache(dir, caURL); err == nil && c != nil {
		return c.HostPattern
	}
	if st := agent.LoadHostCAState(dir); st != nil && st.CAURL == caURL {
		return st.HostPattern
	}
	return ""
}

// clash is one peer CA whose host_pattern overlaps this CA's pattern.
type clash struct {
	peer  profile
	own   string
	other string
	x, y  string // the overlapping pair of tokens
}

// clashes lists every peer whose host_pattern overlaps this CA's (the pattern
// in force). Unknown patterns do not clash.
func (a *app) clashes() []clash { return a.clashesWith(a.caHostPattern()) }

// clashesWith is clashes for a given pattern of this CA (ca add uses it before
// anything is stored).
func (a *app) clashesWith(own string) []clash {
	if own == "" || a.home == "" {
		return nil
	}
	var out []clash
	for _, p := range a.peers {
		pat := cachedHostPattern(profileDir(a.home, p.Name), p.CAURL)
		if pat == "" {
			continue
		}
		if x, y, ok := agent.HostPatternOverlap(own, pat); ok {
			out = append(out, clash{peer: p, own: own, other: pat, x: x, y: y})
		}
	}
	return out
}

// clashMessage says what overlaps, naming both CAs.
func (a *app) clashMessage(c clash) string {
	return fmt.Sprintf("host_pattern của CA %s (%s) và CA %s (%s) chồng nhau (%s, %s): không ghi @cert-authority cho phần chồng; đổi host_allow của một trong hai CA",
		agent.Clean(a.label()), agent.Clean(c.own), agent.Clean(c.peer.Name), agent.Clean(c.other), agent.Clean(c.x), agent.Clean(c.y))
}

// hostPatternClash refuses a Host CA written for a host_pattern that overlaps
// the pattern of another profile: then two CAs could certify the same host
// (docs/vi/dev/plans/multi-ca.md, "Nguyên tắc" 3).
func (a *app) hostPatternClash() error {
	if cs := a.clashes(); len(cs) > 0 {
		return errors.New(a.clashMessage(cs[0]))
	}
	return nil
}

// label names the CA of this app in messages ("này" when it has no profile).
func (a *app) label() string {
	if a.name == "" {
		return "này"
	}
	return a.name
}

// configHome is where ssh_config lives: the state root when there is one.
func (a *app) configHome() string {
	if a.home != "" {
		return a.home
	}
	return a.dir
}
