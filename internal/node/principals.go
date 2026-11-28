package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maxPrincipalsBody       = 4 << 20
	maxPrincipalAccounts    = 4096
	maxPrincipalsPerAccount = 1024

	// managedFile lists the accounts whose principals file this node created.
	// Only those files are ever replaced or deleted. It starts with '.', which
	// no valid account name does, so it can never collide with a principals file.
	managedFile = ".managed"
)

var (
	// accountRE is the login account name; it becomes a file name, so this is
	// also the path-traversal guard (no '/', no '.', no leading '-').
	accountRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	// principalRE is "<server>:<account>" with the server name pattern from
	// the API (api/openapi.yaml, ServerInput.name) and the account pattern above.
	principalRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}:[a-z_][a-z0-9_-]{0,31}$`)
)

// ValidAccount reports whether s is an acceptable login account name.
func ValidAccount(s string) bool { return accountRE.MatchString(s) }

// ValidPrincipal reports whether s is an acceptable "<server>:<account>" principal.
func ValidPrincipal(s string) bool { return principalRE.MatchString(s) }

type principalsServer struct {
	Name string `json:"name"`
	// Hostname (CA >= 0.7.0; absent on older CAs) is the server's hostname in the
	// CA registry: the one name its node may get a host certificate for.
	Hostname string              `json:"hostname"`
	Accounts map[string][]string `json:"accounts"`
}

type principalsResponse struct {
	Servers *[]principalsServer `json:"servers"`
}

// selectServer picks the one server a node serves out of a non-empty list (see
// BuildPrincipals for the rules). Never merges servers.
func selectServer(servers []principalsServer, server string) (*principalsServer, error) {
	idx := -1
	switch {
	case server == "":
		if len(servers) > 1 {
			names := make([]string, 0, len(servers))
			for _, s := range servers {
				names = append(names, trunc(s.Name, 40))
			}
			return nil, fmt.Errorf("principals: the CA lists %d servers for this node (%s) but -server / SSHTRUST_SERVER is not set; principals of different servers are never merged, set it to the server this host is. Existing files left untouched", len(servers), strings.Join(names, ", "))
		}
		idx = 0
	default:
		for i, s := range servers {
			if s.Name != server {
				continue
			}
			if idx >= 0 {
				return nil, fmt.Errorf("principals: server %q listed twice, refusing to merge. Existing files left untouched", server)
			}
			idx = i
		}
		if idx < 0 {
			names := make([]string, 0, len(servers))
			for _, s := range servers {
				names = append(names, trunc(s.Name, 40))
			}
			return nil, fmt.Errorf("principals: -server / SSHTRUST_SERVER is %q but the CA lists only [%s] for this client (typo, or an admin reassigned node_client to another server). "+
				"Principals are NOT being updated and revocations at the CA do NOT reach this host until this is fixed: set -server to the right name, or have an admin put node_client back on this server. Existing principals files are left untouched",
				server, strings.Join(names, ", "))
		}
	}
	return &servers[idx], nil
}

// ServerHostname returns the hostname the CA registry holds for this node's
// server in a GET /v1/node/principals body (same server selection as
// BuildPrincipals), normalized. It returns "" with a nil error when the CA
// cannot say: no servers listed, or no/empty hostname (a CA older than 0.7.0);
// the caller decides on a fallback. An invalid hostname, an unselectable server
// or a body that is not the expected document are errors.
func ServerHostname(body []byte, server string) (string, error) {
	var resp principalsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("principals: invalid JSON: %w", err)
	}
	if resp.Servers == nil {
		return "", errors.New("principals: response has no \"servers\" field")
	}
	if len(*resp.Servers) == 0 {
		return "", nil
	}
	s, err := selectServer(*resp.Servers, server)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(s.Hostname) == "" {
		return "", nil
	}
	h, err := normalizeHostname(s.Hostname)
	if err != nil {
		return "", fmt.Errorf("the CA gave server %q an unusable hostname: %w", trunc(s.Name, 40), err)
	}
	return h, nil
}

// BuildPrincipals turns a GET /v1/node/principals body into account ->
// sorted, de-duplicated principals for ONE server. Principals of different
// servers are never merged: a principal "<server>:<account>" is what binds a
// certificate to a server, and a file that accepted several servers' principals
// would let a cert for one server log in on another.
//
//   - server != "": only the entry with that name is used. If the answer lists
//     other servers but not this one, that is a configuration mistake or a
//     CA-side surprise: error, files stay as they are. An answer with no
//     servers at all is a legitimate "this node serves nothing" and yields an
//     empty result (all managed files are removed: revocation must take effect).
//   - server == "": exactly one server is accepted. Several servers are an
//     error (set -server), and so are duplicate entries for one name. An empty
//     answer yields an empty result.
//
// Invalid input never reaches the file system: an invalid account name skips
// the account, an invalid principal (bad characters, or not prefixed with the
// server's own name) skips that line. Such problems are returned in problems;
// the valid remainder is still returned (a skipped entry can only mean less
// access than the CA granted, never more). A body that is not the expected
// document at all returns an error and no result. Accounts with an empty list
// are omitted from the result.
func BuildPrincipals(body []byte, server string) (want map[string][]string, problems []error, err error) {
	var resp principalsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil, fmt.Errorf("principals: invalid JSON: %w", err)
	}
	if resp.Servers == nil {
		return nil, nil, errors.New("principals: response has no \"servers\" field")
	}
	servers := *resp.Servers
	want = map[string][]string{}
	if len(servers) == 0 {
		return want, nil, nil
	}
	sel, err := selectServer(servers, server)
	if err != nil {
		return nil, nil, err
	}
	s := *sel
	if len(s.Accounts) > maxPrincipalAccounts {
		return nil, nil, fmt.Errorf("principals: more than %d accounts", maxPrincipalAccounts)
	}
	prefix := s.Name + ":"
	for acct, list := range s.Accounts {
		if !ValidAccount(acct) {
			problems = append(problems, fmt.Errorf("server %q: skipping invalid account name %q", s.Name, trunc(acct, 40)))
			continue
		}
		if len(list) > maxPrincipalsPerAccount {
			problems = append(problems, fmt.Errorf("server %q account %q: %d principals (max %d), skipped", s.Name, acct, len(list), maxPrincipalsPerAccount))
			continue
		}
		set := map[string]struct{}{}
		for _, p := range list {
			if !ValidPrincipal(p) {
				problems = append(problems, fmt.Errorf("server %q account %q: skipping invalid principal %q", s.Name, acct, trunc(p, 80)))
				continue
			}
			if !strings.HasPrefix(p, prefix) {
				problems = append(problems, fmt.Errorf("server %q account %q: skipping principal %q of another server", s.Name, acct, trunc(p, 80)))
				continue
			}
			set[p] = struct{}{}
		}
		if len(set) == 0 {
			continue
		}
		out := make([]string, 0, len(set))
		for p := range set {
			out = append(out, p)
		}
		sort.Strings(out)
		want[acct] = out
	}
	return want, problems, nil
}

func trunc(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ApplyResult counts what ApplyPrincipals did.
type ApplyResult struct{ Written, Removed, Unchanged int }

// ApplyPrincipals makes dir match want (account -> principals; accounts with
// no principals count as absent) for the files this node manages:
//
//   - a file is written (atomic) only if its account is in the manifest dir/.managed
//     or does not exist yet (then it is claimed in the manifest BEFORE it is
//     created, so a crash cannot leave an unowned file behind);
//   - an existing file that is not in the manifest (operator-made) is never
//     overwritten or deleted, and neither is anything that is not a regular file;
//   - managed accounts missing from want have their file deleted, so revoking
//     access takes effect.
//
// Account names in want must already be valid (BuildPrincipals); they are
// re-checked here because they become file names. Errors on single accounts do
// not stop the others; they are joined in the returned error.
func ApplyPrincipals(dir string, want map[string][]string) (ApplyResult, error) {
	var res ApplyResult
	var errs []error
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return res, err
	}
	managed, err := readManifest(dir)
	if err != nil {
		return res, err
	}

	accts := make([]string, 0, len(want))
	for a, list := range want {
		if len(list) == 0 {
			continue
		}
		if !ValidAccount(a) {
			errs = append(errs, fmt.Errorf("refusing invalid account name %q", trunc(a, 40)))
			continue
		}
		accts = append(accts, a)
	}
	sort.Strings(accts)
	wanted := map[string]bool{}

	// Phase 1: decide which accounts we may write, claim new ones.
	claimed := map[string]bool{}
	for a := range managed {
		claimed[a] = true
	}
	var writable []string
	for _, a := range accts {
		p := filepath.Join(dir, a)
		st, err := os.Lstat(p)
		switch {
		case err == nil && !st.Mode().IsRegular():
			errs = append(errs, fmt.Errorf("%s: exists and is not a regular file, left alone", p))
			continue
		case err == nil && !managed[a]:
			errs = append(errs, fmt.Errorf("%s: exists and was not created by sshtrust-node, left alone (remove it to let the node manage the account)", p))
			continue
		case err != nil && !errors.Is(err, os.ErrNotExist):
			errs = append(errs, err)
			continue
		}
		claimed[a] = true
		wanted[a] = true
		writable = append(writable, a)
	}
	if !sameSet(claimed, managed) {
		if err := writeManifest(dir, claimed); err != nil {
			return res, errors.Join(append(errs, err)...)
		}
	}

	// Phase 2: write.
	for _, a := range writable {
		content := []byte(strings.Join(want[a], "\n") + "\n")
		changed, err := WriteFileAtomic(filepath.Join(dir, a), content, 0o644)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a, err))
			continue
		}
		if changed {
			res.Written++
		} else {
			res.Unchanged++
		}
	}

	// Phase 3: delete managed files the CA no longer lists.
	final := map[string]bool{}
	for a := range claimed {
		if wanted[a] {
			final[a] = true
			continue
		}
		if _, listed := want[a]; listed && len(want[a]) > 0 {
			// Wanted but skipped above (conflict): not ours to delete.
			final[a] = managed[a]
			continue
		}
		if !managed[a] {
			continue
		}
		p := filepath.Join(dir, a)
		st, err := os.Lstat(p)
		switch {
		case errors.Is(err, os.ErrNotExist):
			// already gone
		case err != nil:
			errs = append(errs, err)
			final[a] = true
		case !st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0:
			errs = append(errs, fmt.Errorf("%s: not a regular file, left alone", p))
			final[a] = true
		default:
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
				final[a] = true
			} else {
				res.Removed++
			}
		}
	}
	if !sameSet(final, claimed) {
		if err := writeManifest(dir, final); err != nil {
			errs = append(errs, err)
		}
	}
	return res, errors.Join(errs...)
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func readManifest(dir string) (map[string]bool, error) {
	set := map[string]bool{}
	b, err := os.ReadFile(filepath.Join(dir, managedFile))
	if errors.Is(err, os.ErrNotExist) {
		return set, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", managedFile, err)
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		if a := strings.TrimSpace(string(line)); ValidAccount(a) {
			set[a] = true
		}
	}
	return set, nil
}

func writeManifest(dir string, set map[string]bool) error {
	names := make([]string, 0, len(set))
	for a, ok := range set {
		if ok {
			names = append(names, a)
		}
	}
	sort.Strings(names)
	data := "# files created by sshtrust-node; only these are ever replaced or deleted\n"
	if len(names) > 0 {
		data += strings.Join(names, "\n") + "\n"
	}
	_, err := WriteFileAtomic(filepath.Join(dir, managedFile), []byte(data), 0o644)
	if err != nil {
		return fmt.Errorf("writing %s: %w", managedFile, err)
	}
	return nil
}

// PrincipalsSyncer keeps dir in sync with GET /v1/node/principals.
type PrincipalsSyncer struct {
	CA     *CAClient
	Log    *slog.Logger
	URL    string // full URL of /v1/node/principals
	Dir    string // principals directory, e.g. /etc/ssh/sshtrust/principals
	Server string // optional: only this server's accounts
}

// Run syncs once. On any network, HTTP or JSON failure the existing files are
// left exactly as they are (like the KRL); only a successfully parsed answer
// can change them, and then it is authoritative: an account the CA no longer
// lists (or lists with no principals) loses its file.
func (p *PrincipalsSyncer) Run(ctx context.Context) error {
	body, err := p.CA.do(ctx, "GET", p.URL, nil, maxPrincipalsBody)
	if err != nil {
		return fmt.Errorf("fetching principals: %w", err)
	}
	want, problems, err := BuildPrincipals(body, p.Server)
	if err != nil {
		return err
	}
	for _, pr := range problems {
		p.Log.Error("principals: invalid entry ignored", "err", pr)
	}
	res, err := ApplyPrincipals(p.Dir, want)
	if res.Written+res.Removed > 0 {
		p.Log.Info("principals updated", "written", res.Written, "removed", res.Removed, "unchanged", res.Unchanged)
	}
	if err != nil {
		return fmt.Errorf("applying principals: %w", err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("principals: %d invalid entries ignored", len(problems))
	}
	return nil
}
