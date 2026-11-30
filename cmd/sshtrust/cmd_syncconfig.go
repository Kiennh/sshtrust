package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// certifiedServer returns the first valid server whose host the CA's pattern
// certifies.
func certifiedServer(servers []api.MyServer, pat string) (api.MyServer, bool) {
	for _, s := range servers {
		if agent.ValidServer(s) == nil && agent.HostCertified(s.Hostname, pat) {
			return s, true
		}
	}
	return api.MyServer{}, false
}

// includePath renders path as ~/relative when it lives under home.
func includePath(path, home string) string {
	if home != "" {
		if rel, err := filepath.Rel(home, path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return path
}

// hasInclude reports whether config already contains the exact Include line.
func hasInclude(config []byte, line string) bool {
	for _, l := range strings.Split(string(config), "\n") {
		if strings.TrimSpace(strings.TrimSuffix(l, "\r")) == line {
			return true
		}
	}
	return false
}

// installInclude prepends line to ~/.ssh/config after confirmation, keeping a
// timestamped backup of the previous file.
func (a *app) installInclude(line string, aliases []string, yes bool) error {
	home := userHome()
	if home == "" {
		return fmt.Errorf("không xác định được thư mục home")
	}
	sshDir := filepath.Join(home, ".ssh")
	cfgPath := filepath.Join(sshDir, "config")
	old, err := os.ReadFile(cfgPath)
	mode := os.FileMode(0o600)
	switch {
	case err == nil:
		if st, serr := os.Stat(cfgPath); serr == nil {
			mode = st.Mode().Perm()
		}
	case os.IsNotExist(err):
		old = nil
	default:
		return err
	}
	if hasInclude(old, line) {
		fmt.Fprintf(a.out, "%s đã có dòng Include, không cần làm gì.\n", cfgPath)
		return nil
	}
	sc := conflictingHosts(old, sshDir, aliases)
	if len(sc.exact) > 0 {
		return fmt.Errorf("%s (kể cả các file Include) đã có Host/Match trùng alias của sshtrust (%s): từ chối chèn Include để không đổi hướng kết nối đang dùng — đổi tên khối đó hoặc server rồi thử lại", cfgPath, strings.Join(sc.exact, ", "))
	}
	if len(sc.wild) > 0 {
		fmt.Fprintf(a.errw, "cảnh báo: %s có mẫu Host/Match khớp alias sshtrust (%s); kiểm tra rằng chúng không đổi hướng kết nối ngoài ý muốn.\n", cfgPath, strings.Join(sc.wild, ", "))
	}
	for _, w := range sc.warn {
		fmt.Fprintf(a.errw, "cảnh báo: %s\n", agent.Clean(w))
	}
	if !yes && !a.confirm(fmt.Sprintf("Thêm `%s` vào đầu %s (bản cũ được sao lưu)?", line, cfgPath), false) {
		fmt.Fprintln(a.out, "Không thay đổi ~/.ssh/config.")
		return nil
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	if old != nil {
		bak := cfgPath + ".sshtrust-bak-" + a.now().Format("20060102-150405")
		if err := agent.WriteFileAtomic(bak, old, 0o600); err != nil {
			return fmt.Errorf("không sao lưu được %s: %w", cfgPath, err)
		}
		fmt.Fprintf(a.out, "Đã sao lưu: %s\n", bak)
	}
	next := append([]byte(line+"\n\n"), old...)
	if err := agent.WriteFileAtomic(cfgPath, next, mode); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Đã thêm Include vào %s.\n", cfgPath)
	return nil
}

// Limits for following Include directives while looking for alias clashes.
const (
	maxIncludeDepth = 5
	maxIncludeFiles = 64
)

// hostScan is the outcome of looking through an ssh config (and the files it
// includes) for patterns that could capture an sshtrust alias.
type hostScan struct {
	exact []string // aliases that some Host/Match pattern equals exactly
	wild  []string // wildcard patterns that match an alias (bare `*` ignored)
	warn  []string // things we could not read or follow
	files int
	seenE map[string]bool
	seenW map[string]bool
}

// conflictingHosts scans config (the content of ~/.ssh/config, located in
// sshDir) for `Host` and `Match host|originalhost` patterns, following
// `Include` recursively (globs, `~/`, paths relative to sshDir; depth and file
// count are bounded). Both `Host foo` and `Host=foo` / `Host = foo` spellings
// are understood. Negated patterns and a bare `*` are ignored.
func conflictingHosts(config []byte, sshDir string, aliases []string) hostScan {
	sc := hostScan{seenE: map[string]bool{}, seenW: map[string]bool{}}
	sc.scan(config, sshDir, aliases, 0)
	return sc
}

// splitDirective splits a config line into keyword and arguments; keyword and
// arguments may be separated by whitespace and/or '='.
func splitDirective(line string) (kw, args string) {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || line[0] == '#' {
		return "", ""
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), ""
	}
	return strings.ToLower(line[:i]), strings.TrimLeft(line[i:], " \t=")
}

func unquoteAll(fields []string) []string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.Trim(f, `"`); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (sc *hostScan) check(pat string, aliases []string) {
	if pat == "" || pat[0] == '!' || pat == "*" {
		return
	}
	for _, al := range aliases {
		switch {
		case strings.EqualFold(pat, al):
			if !sc.seenE[al] {
				sc.seenE[al] = true
				sc.exact = append(sc.exact, al)
			}
		case strings.ContainsAny(pat, "*?"):
			if ok, _ := path.Match(strings.ToLower(pat), strings.ToLower(al)); ok && !sc.seenW[pat] {
				sc.seenW[pat] = true
				sc.wild = append(sc.wild, pat)
			}
		}
	}
}

func (sc *hostScan) scan(config []byte, sshDir string, aliases []string, depth int) {
	for _, l := range strings.Split(string(config), "\n") {
		kw, args := splitDirective(l)
		switch kw {
		case "host":
			for _, pat := range unquoteAll(strings.Fields(args)) {
				sc.check(pat, aliases)
			}
		case "match":
			toks := unquoteAll(strings.Fields(strings.ReplaceAll(args, "=", " ")))
			for i := 0; i+1 < len(toks); i++ {
				if c := strings.ToLower(toks[i]); c == "host" || c == "originalhost" {
					for _, pat := range strings.Split(toks[i+1], ",") {
						sc.check(pat, aliases)
					}
				}
			}
		case "include":
			for _, ref := range unquoteAll(strings.Fields(args)) {
				sc.include(ref, sshDir, aliases, depth)
			}
		}
	}
}

func (sc *hostScan) include(ref, sshDir string, aliases []string, depth int) {
	if depth >= maxIncludeDepth {
		sc.warn = append(sc.warn, "Include lồng quá sâu, không đọc tiếp: "+ref)
		return
	}
	if strings.ContainsAny(ref, "$%") {
		sc.warn = append(sc.warn, "Include dùng biến/token, không kiểm tra được: "+ref)
		return
	}
	p := ref
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		p = filepath.Join(userHome(), strings.TrimPrefix(p, "~"))
	case !filepath.IsAbs(p):
		p = filepath.Join(sshDir, p)
	}
	matches, err := filepath.Glob(p)
	if err != nil {
		sc.warn = append(sc.warn, "Include có mẫu không hợp lệ: "+ref)
		return
	}
	for _, f := range matches {
		if sc.files >= maxIncludeFiles {
			sc.warn = append(sc.warn, "quá nhiều file Include, không đọc tiếp")
			return
		}
		sc.files++
		b, err := os.ReadFile(f)
		if err != nil {
			sc.warn = append(sc.warn, "không đọc được file Include "+f)
			continue
		}
		sc.scan(b, sshDir, aliases, depth+1)
	}
}

// cmdSyncConfig writes ssh_config in the state root (never ~/.ssh/config unless
// --install is given and confirmed). It covers every CA of the fleet: one group
// of Host blocks per CA, each with its own identity files and known_hosts. The
// same server name listed by two CAs gets no Host block (plain ssh would take
// the first one), and two CAs whose host_pattern overlap are refused.
func (a *app) cmdSyncConfig(ctx context.Context, p *agent.Parsed) error {
	members := a.members()
	multi := len(members) > 1
	for _, m := range members {
		if m.ks.Protection() == agent.ProtectionSecureEnclave {
			// The generated Host blocks name a private key file; a Secure Enclave
			// key has none and ssh would fail the login. ssh only gets signatures
			// from the agent that `sshtrust ssh` serves while it runs.
			return errors.New("khóa Secure Enclave không dùng được với `ssh <server>.sshtrust` thuần OpenSSH (ssh cần agent tạm do sshtrust mở): dùng `sshtrust ssh <server>`")
		}
	}
	// Every CA is checked before anything is refused, so that each overlapping CA
	// loses its Host CA line and each error is reported (F1).
	var clashes []error
	for _, m := range members {
		if err := m.overlapError(); err != nil {
			clashes = append(clashes, err)
		}
	}
	if len(clashes) > 0 {
		return errors.Join(clashes...)
	}
	sets, err := a.loadFleet(ctx, p.Bool("refresh"))
	if err != nil {
		return err
	}
	// A server name listed by several CAs cannot be a Host alias: plain ssh would
	// use the first block for both.
	count := map[string][]string{}
	for _, s := range sets {
		for _, srv := range s.servers {
			key := strings.ToLower(srv.Name)
			count[key] = append(count[key], s.app.name)
		}
	}
	var groups []agent.SSHConfigGroup
	var skipped []agent.SkippedServer
	var aliases []string
	written := 0
	for _, s := range sets {
		m := s.app
		var keep []api.MyServer
		for _, srv := range s.servers {
			if others := count[strings.ToLower(srv.Name)]; len(others) > 1 {
				skipped = append(skipped, agent.SkippedServer{Name: agent.Clean(srv.Name),
					Reason: fmt.Sprintf("trùng tên ở CA %s: không có Host trong ssh_config; dùng `sshtrust ssh --ca <CA> %s`", agent.Clean(strings.Join(others, ", ")), agent.Clean(srv.Name))})
				continue
			}
			keep = append(keep, srv)
		}
		kh, khErr := m.knownHostsPath()
		hosts := make([]string, 0, len(keep))
		for _, srv := range keep {
			if agent.ValidServer(srv) == nil {
				hosts = append(hosts, srv.Hostname)
			}
		}
		// Refuse before writing: a config that lets plain ssh TOFU a certified host
		// must not be produced silently (R3-01).
		if err := m.checkKnownHosts(m.errw, hosts, khErr); err != nil {
			return err
		}
		// Same rule for a certified host with no Host CA stored (R4-01): sync-config
		// has no certificate to fetch the Host CA with, so when the CA may hold one
		// the config is refused; when the record says the CA has none, the config is
		// written with a warning.
		if khErr == nil && kh == "" {
			if srv, ok := certifiedServer(keep, m.caHostPattern()); ok {
				if m.hostCAMayExist() {
					return fmt.Errorf("known_hosts của sshtrust không có Host CA mà CA có thể có: từ chối ghi ssh_config, vì ssh sẽ TOFU host %s (không chuyển sang TOFU); chạy `sshtrust cert -s %s` để lưu Host CA, rồi chạy lại", agent.Clean(srv.Hostname), agent.Clean(srv.Name))
				}
				fmt.Fprintln(a.errw, noHostCAWarning(srv.Hostname))
			}
		}
		krl := m.hostKRL.Refresh(ctx)
		// Plain ssh reads the KRL file without sshtrust, so an old file stays in use
		// until the next sshtrust run: say so when it is old (R2-02).
		if age, ok := m.hostKRL.CacheAge(); krl != "" && ok && age > agent.HostKRLStaleAfter {
			fmt.Fprintf(a.errw, "cảnh báo: KRL của Host CA trong ssh_config đã cũ %.0f giờ; ssh thuần (không qua sshtrust) sẽ dùng bản này cho tới lần chạy sshtrust kế tiếp\n", age.Hours())
		}
		label := ""
		if multi {
			label = m.name
		}
		groups = append(groups, agent.SSHConfigGroup{Label: label, Params: agent.SSHConfigParams{
			Servers: keep, Dir: m.dir, KeyPath: m.ks.UserKeyPath(), KnownHosts: kh, CAHostPattern: m.caHostPattern(),
			RevokedHostKeys: krl, Now: m.now(),
		}})
		written += len(keep)
		for _, srv := range keep {
			if agent.ValidServer(srv) == nil && len(agent.UsableAccounts(srv, m.now())) > 0 {
				aliases = append(aliases, agent.SSHAlias(srv.Name))
			}
		}
	}
	content, rendered, err := agent.RenderSSHConfigFleet(groups)
	if err != nil {
		return err
	}
	skipped = append(skipped, rendered...)
	path := filepath.Join(a.configHome(), "ssh_config")
	if err := agent.WriteFileAtomic(path, []byte(content), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Đã ghi %s (%d server).\n", path, written-len(rendered))
	for _, s := range skipped {
		fmt.Fprintf(a.errw, "bỏ qua server %q: %s\n", agent.Clean(s.Name), agent.Clean(s.Reason))
	}
	for _, m := range members {
		m.noteNoHostPattern(a.errw, "cảnh báo:")
	}
	line, err := agent.IncludeLine(includePath(path, userHome()))
	if err != nil {
		return err
	}
	if p.Bool("install") {
		return a.installInclude(line, aliases, p.Bool("yes"))
	}
	fmt.Fprintf(a.out, "\nThêm dòng sau vào ĐẦU ~/.ssh/config (hoặc chạy lại với --install):\n  %s\n", line)
	fmt.Fprintf(a.out, "Sau đó dùng alias có hậu tố %s, ví dụ `ssh %s` (tên server gốc không được dùng làm Host nên không thể đè lên host thật như github.com);\n", agent.AliasSuffix, agent.SSHAlias("<server>"))
	fmt.Fprintln(a.out, "chứng chỉ hết hạn thì chạy `sshtrust cert -s <server>` (hoặc dùng `sshtrust ssh <server>`).")
	return nil
}
