package main

// Routing of the commands to the CAs they act on, and the `ca` group
// (add, list, remove, default). See profiles.go for the layout.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// fleetCommands are the commands that read every CA together. Every other
// command acts on one CA, chosen with --ca (or the default).
var fleetCommands = map[string]bool{
	"servers": true, "connect": true, "ssh": true, "sync-config": true, "__refresh": true,
}

// runProfiles runs a command of the CA-bound tree: it picks the CA (or the
// fleet) and dispatches to the app of that CA.
//
// Selection: --ca, then SSHTRUST_CA (name or URL), then SSHTRUST_CA_URL. The
// fleet commands read every CA; --ca or SSHTRUST_CA restricts them to one, and
// SSHTRUST_CA_URL restricts them too (F6). sync-config always covers every CA
// and refuses a selector (F5). The environment never creates a profile (L5).
func runProfiles(ctx context.Context, home string, path []string, p *agent.Parsed, out, errw io.Writer) error {
	name := strings.Join(path, " ")
	if path[0] == "ca" {
		return cmdCA(ctx, home, path, p, out, errw)
	}
	if name == "__refresh" {
		// The background refresh never migrates: without profiles.json it does nothing.
		pf, err := readStateNoMigrate(home)
		if err != nil || pf == nil {
			return err
		}
		return fleetDispatch(ctx, home, pf, pf.Profiles, path, p, out, errw)
	}
	pf, err := openState(home, errw)
	if err != nil {
		return err
	}
	flagSel := p.Str("ca")
	envCASel := strings.TrimSpace(os.Getenv(envCA))
	envURLSel := strings.TrimSpace(os.Getenv(envCAURL))
	if name == "sync-config" {
		if flagSel != "" || envCASel != "" {
			return errUsage{"sync-config ghi một ssh_config chung cho mọi CA: bỏ --ca / SSHTRUST_CA (lệnh này không thu hẹp được)"}
		}
		return fleetDispatch(ctx, home, pf, pf.Profiles, path, p, out, errw)
	}
	if name == "status" && flagSel == "" && envCASel == "" && envURLSel == "" && len(pf.Profiles) > 1 {
		return statusAll(ctx, home, pf, p, out, errw)
	}
	sel, fromURL := selector(flagSel, envCASel, envURLSel)
	if fleetCommands[name] {
		profs := pf.Profiles
		if sel != "" {
			one, err := pf.resolveSelector(sel, fromURL)
			if err != nil {
				return err
			}
			profs = []profile{one}
		}
		if len(profs) == 0 {
			return errNoCA
		}
		return fleetDispatch(ctx, home, pf, profs, path, p, out, errw)
	}
	var pr profile
	if sel != "" {
		pr, err = pf.resolveSelector(sel, fromURL)
	} else {
		pr, err = pf.choose("")
	}
	if err != nil {
		return err
	}
	a, err := openProfile(home, pr, out, errw)
	if err != nil {
		return err
	}
	a.setPeers(pf)
	return a.dispatch(ctx, path, p)
}

// selector is the CA selector in force: --ca, else SSHTRUST_CA, else
// SSHTRUST_CA_URL (fromURL set).
func selector(flagSel, envCASel, envURLSel string) (sel string, fromURL bool) {
	switch {
	case flagSel != "":
		return flagSel, false
	case envCASel != "":
		return envCASel, false
	}
	return envURLSel, envURLSel != ""
}

// resolveSelector finds the profile a selector names. A URL from the environment
// that is not listed gets the same hint as the one-CA path (F6).
func (pf *profileFile) resolveSelector(sel string, fromURL bool) (profile, error) {
	pr, err := pf.lookup(sel)
	if err != nil && fromURL {
		return profile{}, errUsage{"SSHTRUST_CA_URL trỏ tới CA chưa có trên máy: thêm bằng `sshtrust ca add " + agent.Clean(sel) + "`"}
	}
	return pr, err
}

// fleetDispatch runs a command over the given profiles: one app per CA, the
// first one carrying the fleet.
func fleetDispatch(ctx context.Context, home string, pf *profileFile, profs []profile, path []string, p *agent.Parsed, out, errw io.Writer) error {
	if len(profs) == 0 {
		return errNoCA
	}
	apps, err := openAll(home, pf, profs, out, errw)
	if err != nil {
		return err
	}
	root := apps[0]
	root.fleet = apps
	return root.dispatch(ctx, path, p)
}

// statusAll is `status` without --ca when there are several CAs: every CA's
// status, under its name. With --json it is one JSON array.
func statusAll(ctx context.Context, home string, pf *profileFile, p *agent.Parsed, out, errw io.Writer) error {
	if p.Bool("json") {
		list := []statusJSON{}
		for _, pr := range pf.Profiles {
			a, err := openProfile(home, pr, out, errw)
			if err != nil {
				writePrefixed(errw, "lỗi: "+agent.CleanLines(agent.Explain(err))+"\n", "["+agent.Clean(pr.Name)+"] ")
				continue
			}
			a.setPeers(pf)
			st, err := a.statusReport(ctx)
			if err != nil {
				writePrefixed(errw, "lỗi: "+agent.CleanLines(agent.Explain(err))+"\n", "["+agent.Clean(pr.Name)+"] ")
				continue
			}
			list = append(list, st)
		}
		return writeJSON(out, list)
	}
	for i, pr := range pf.Profiles {
		if i > 0 {
			fmt.Fprintln(out)
		}
		fmt.Fprintf(out, "== CA %s (%s) ==\n", agent.Clean(pr.Name), agent.Clean(pr.CAURL))
		a, err := openProfile(home, pr, out, errw)
		if err != nil {
			writePrefixed(errw, "lỗi: "+agent.CleanLines(agent.Explain(err))+"\n", "["+agent.Clean(pr.Name)+"] ")
			continue
		}
		a.setPeers(pf)
		if err := a.dispatch(ctx, []string{"status"}, p); err != nil {
			writePrefixed(errw, "lỗi: "+agent.CleanLines(agent.Explain(err))+"\n", "["+agent.Clean(pr.Name)+"] ")
		}
	}
	return nil
}

// withPF runs fn on the profiles while holding the state lock. The lock covers
// only this local read-modify-write: a command must not hold it while it waits
// for the network or for a prompt (F4).
func withPF(home string, errw io.Writer, fn func(pf *profileFile) error) error {
	return withStateLock(home, func() error {
		pf, err := prepareProfilesLocked(home, errw)
		if err != nil {
			return err
		}
		return fn(pf)
	})
}

// cmdCA runs `ca add|list|remove|default`.
func cmdCA(ctx context.Context, home string, path []string, p *agent.Parsed, out, errw io.Writer) error {
	if len(path) < 2 {
		return errUsage{"dùng: sshtrust ca add|list|remove|default (xem `sshtrust ca --help`)"}
	}
	switch path[1] {
	case "add":
		return caAdd(ctx, home, p, out, errw)
	case "list":
		return withPF(home, errw, func(pf *profileFile) error { return caList(home, pf, p, out) })
	case "remove":
		return caRemove(ctx, home, p, out, errw)
	case "default":
		return withPF(home, errw, func(pf *profileFile) error { return caDefault(home, pf, p, out) })
	}
	return fmt.Errorf("lệnh chưa được cài đặt: %s", strings.Join(path, " "))
}

// positional returns the one argument of a ca subcommand.
func positional(p *agent.Parsed, usage string) (string, error) {
	if len(p.Pos) != 1 || strings.TrimSpace(p.Pos[0]) == "" {
		return "", errUsage{"dùng: " + usage}
	}
	return strings.TrimSpace(p.Pos[0]), nil
}

// caAdd adds a CA. The CA is asked for its host_pattern without the lock (the
// answer may take a while) and refused, with nothing stored, when that pattern
// overlaps another CA's. Then the profile is written under the lock, after
// checking that the list did not change meanwhile (F4). A CA that does not
// answer is added anyway; its host_pattern is checked at the next login.
func caAdd(ctx context.Context, home string, p *agent.Parsed, out, errw io.Writer) error {
	raw, err := positional(p, "sshtrust ca add <ca_url> [--name TÊN]")
	if err != nil {
		return err
	}
	var snapshot profileFile
	var np profile
	if err := withPF(home, errw, func(pf *profileFile) error {
		snapshot = *pf
		snapshot.Profiles = append([]profile(nil), pf.Profiles...)
		np, err = newProfile(pf, raw, p.Str("name"))
		return err
	}); err != nil {
		return err
	}

	// Without the lock: learn the host_pattern and compare it with the others.
	own := ""
	if d, err := agent.FetchClientConfig(ctx, np.CAURL, nil); err != nil {
		fmt.Fprintf(errw, "cảnh báo: chưa lấy được cấu hình từ CA (%s); host_pattern sẽ được kiểm tra khi đăng nhập\n", agent.CleanLines(agent.Explain(err)))
	} else {
		own = d.HostPattern
	}
	checker := &app{home: home, name: np.Name}
	checker.setPeers(&snapshot)
	if cs := checker.clashesWith(own); len(cs) > 0 {
		return errUsage{checker.clashMessage(cs[0])}
	}

	dir := profileDir(home, np.Name)
	isDefault := false
	err = withPF(home, errw, func(pf *profileFile) error {
		if pf.find(np.Name) != nil || pf.findURL(np.CAURL) != nil {
			return errUsage{fmt.Sprintf("CA %s đã có trong profile khi đang chờ CA trả lời: chạy lại lệnh", agent.Clean(np.CAURL))}
		}
		if pathExists(dir) {
			return errUsage{fmt.Sprintf("thư mục của CA %q còn sót từ lần trước (%s): xóa thư mục đó rồi thử lại", agent.Clean(np.Name), agent.Clean(dir))}
		}
		// A token keyed by this directory (left by a removed CA) is not reused.
		_ = tokenStoreFor(dir).Delete()
		prevProfiles, prevDefault := pf.Profiles, pf.Default
		pf.Profiles = append(append([]profile(nil), pf.Profiles...), np)
		isDefault = pf.Default == ""
		if isDefault {
			pf.Default = np.Name
		}
		restore := func() { pf.Profiles, pf.Default = prevProfiles, prevDefault }
		if err := writeProfiles(home, pf); err != nil {
			restore()
			return err
		}
		if err := saveConfig(dir, &clientConfig{CAURL: np.CAURL}); err != nil {
			restore()
			if rerr := writeProfiles(home, pf); rerr != nil {
				return errors.Join(err, fmt.Errorf("không khôi phục được profiles.json: %w", rerr))
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Đã thêm CA %s (%s).", agent.Clean(np.Name), agent.Clean(np.CAURL))
	if isDefault {
		fmt.Fprint(out, " CA này là mặc định.")
	}
	fmt.Fprintf(out, "\nĐăng nhập: sshtrust login --ca %s\n", agent.Clean(np.Name))
	return nil
}

// caListRow is one line of `ca list` (and of its JSON).
type caListRow struct {
	Name     string `json:"name"`
	CAURL    string `json:"ca_url"`
	Default  bool   `json:"default"`
	Enrolled bool   `json:"enrolled"`
}

// caList shows the profiles. Enrolled means this machine has a device at that CA.
func caList(home string, pf *profileFile, p *agent.Parsed, out io.Writer) error {
	rows := make([]caListRow, 0, len(pf.Profiles))
	for _, pr := range pf.Profiles {
		cfg := readConfig(profileDir(home, pr.Name))
		rows = append(rows, caListRow{Name: pr.Name, CAURL: pr.CAURL, Default: pr.Name == pf.Default, Enrolled: cfg.DeviceID != ""})
	}
	if p.Bool("json") {
		return writeJSON(out, rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(out, "Chưa có CA nào. Thêm bằng `sshtrust ca add <ca_url>`.")
		return nil
	}
	fmt.Fprintf(out, "%-16s %-8s %-10s %s\n", "TÊN", "MẶC ĐỊNH", "THIẾT BỊ", "CA")
	for _, r := range rows {
		def, dev := "", "chưa"
		if r.Default {
			def = "*"
		}
		if r.Enrolled {
			dev = "đã đăng ký"
		}
		fmt.Fprintf(out, "%-16s %-8s %-10s %s\n", agent.Clean(r.Name), def, dev, agent.Clean(r.CAURL))
	}
	return nil
}

// caRemove removes a CA from this machine: like `unenroll` (the device is
// revoked at the CA first, unless --local), then its token, its state dir and its
// profile. Nothing is removed when the CA cannot revoke the device. The prompt
// and the CA's answer come without the state lock (F4).
func caRemove(ctx context.Context, home string, p *agent.Parsed, out, errw io.Writer) error {
	name, err := positional(p, "sshtrust ca remove <tên> [--local] [--yes]")
	if err != nil {
		return err
	}
	var pr profile
	if err := withPF(home, errw, func(pf *profileFile) error {
		f := pf.find(name)
		if f == nil {
			return errUsage{fmt.Sprintf("không có CA %q (xem `sshtrust ca list`)", agent.Clean(name))}
		}
		pr = *f
		return nil
	}); err != nil {
		return err
	}
	a, err := openProfile(home, pr, out, errw)
	if err != nil {
		return err
	}
	local := p.Bool("local")
	if !p.Bool("yes") {
		if !a.interactive() {
			return errUsage{"không có terminal tương tác để xác nhận; thêm --yes để xóa CA này khỏi máy"}
		}
		if !a.confirm(fmt.Sprintf("Xóa CA %s khỏi máy này (khóa, chứng chỉ, token, cache)?", agent.Clean(pr.Name)), false) {
			return agent.ErrCancelled
		}
	}
	if err := a.unenroll(ctx, local, true); err != nil {
		return err
	}
	if err := a.login.Logout(ctx, true); err != nil {
		return err
	}
	agent.RemoveCaches(a.dir)
	err = withPF(home, errw, func(pf *profileFile) error {
		if err := os.RemoveAll(a.dir); err != nil {
			return fmt.Errorf("không xóa được thư mục của CA %s: %w", agent.Clean(pr.Name), err)
		}
		kept := make([]profile, 0, len(pf.Profiles))
		for _, q := range pf.Profiles {
			if q.Name != pr.Name {
				kept = append(kept, q)
			}
		}
		pf.Profiles = kept
		if pf.Default == pr.Name {
			pf.Default = ""
		}
		return writeProfiles(home, pf)
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Đã xóa CA %s khỏi máy này.\n", agent.Clean(pr.Name))
	if pathExists(filepath.Join(home, "ssh_config")) {
		fmt.Fprintln(out, "ssh_config vẫn có nhóm của CA đã xóa: chạy `sshtrust sync-config` để cập nhật.")
	}
	return nil
}

// caDefault sets the CA that commands use when --ca is not given.
func caDefault(home string, pf *profileFile, p *agent.Parsed, out io.Writer) error {
	name, err := positional(p, "sshtrust ca default <tên>")
	if err != nil {
		return err
	}
	pr := pf.find(strings.ToLower(name))
	if pr == nil {
		return errUsage{fmt.Sprintf("không có CA %q (xem `sshtrust ca list`)", agent.Clean(name))}
	}
	pf.Default = pr.Name
	if err := writeProfiles(home, pf); err != nil {
		return err
	}
	fmt.Fprintf(out, "CA mặc định: %s\n", agent.Clean(pr.Name))
	return nil
}
