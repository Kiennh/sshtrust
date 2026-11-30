package main

// Routing of the commands to the CAs they act on, and the `ca` group
// (add, list, remove, default). See profiles.go for the layout.

import (
	"context"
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
// Selection: --ca, then SSHTRUST_CA (name or URL). The fleet commands read every
// CA, and --ca or SSHTRUST_CA restricts them to one. SSHTRUST_CA_URL only selects
// (for the commands that act on one CA); it never creates a profile (M3, L5).
func runProfiles(ctx context.Context, home string, path []string, p *agent.Parsed, out, errw io.Writer) error {
	name := strings.Join(path, " ")
	if path[0] == "ca" {
		return withStateLock(home, func() error {
			pf, err := prepareProfilesLocked(home, errw)
			if err != nil {
				return err
			}
			return cmdCA(ctx, home, pf, path, p, out, errw)
		})
	}
	if name == "__refresh" {
		// The background refresh never migrates: without profiles.json it does nothing.
		pf, err := readStateNoMigrate(home)
		if err != nil || pf == nil {
			return err
		}
		apps, err := openAll(home, pf, pf.Profiles, out, errw)
		if err != nil {
			return err
		}
		apps[0].fleet = apps
		return apps[0].dispatch(ctx, path, p)
	}
	pf, err := openState(home, errw)
	if err != nil {
		return err
	}
	flagSel := p.Str("ca")
	envCASel := strings.TrimSpace(os.Getenv(envCA))
	envURLSel := strings.TrimSpace(os.Getenv(envCAURL))
	if name == "status" && flagSel == "" && envCASel == "" && envURLSel == "" && len(pf.Profiles) > 1 {
		return statusAll(ctx, home, pf, p, out, errw)
	}
	if fleetCommands[name] {
		sel := flagSel
		if sel == "" {
			sel = envCASel
		}
		profs := pf.Profiles
		if sel != "" {
			one, err := pf.lookup(sel)
			if err != nil {
				return err
			}
			profs = []profile{one}
		}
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
	sel := flagSel
	if sel == "" {
		sel = envCASel
	}
	if sel == "" && envURLSel != "" {
		if _, err := pf.lookup(envURLSel); err != nil {
			return errUsage{"SSHTRUST_CA_URL trỏ tới CA chưa có trên máy: thêm bằng `sshtrust ca add " + agent.Clean(envURLSel) + "`"}
		}
		sel = envURLSel
	}
	pr, err := pf.choose(sel)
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

// cmdCA runs `ca add|list|remove|default`.
func cmdCA(ctx context.Context, home string, pf *profileFile, path []string, p *agent.Parsed, out, errw io.Writer) error {
	if len(path) < 2 {
		return errUsage{"dùng: sshtrust ca add|list|remove|default (xem `sshtrust ca --help`)"}
	}
	switch path[1] {
	case "add":
		return caAdd(ctx, home, pf, p, out, errw)
	case "list":
		return caList(home, pf, p, out)
	case "remove":
		return caRemove(ctx, home, pf, p, out, errw)
	case "default":
		return caDefault(home, pf, p, out)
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

// caAdd adds a CA. Its host_pattern is learned when the CA answers; a
// host_pattern that overlaps another CA's is refused and nothing is kept. A CA
// that does not answer is added anyway (it is checked at the next login).
func caAdd(ctx context.Context, home string, pf *profileFile, p *agent.Parsed, out, errw io.Writer) error {
	raw, err := positional(p, "sshtrust ca add <ca_url> [--name TÊN]")
	if err != nil {
		return err
	}
	np, err := newProfile(pf, raw, p.Str("name"))
	if err != nil {
		return err
	}
	dir := profileDir(home, np.Name)
	if pathExists(dir) {
		return errUsage{fmt.Sprintf("thư mục của CA %q còn sót từ lần trước (%s): xóa thư mục đó rồi thử lại", agent.Clean(np.Name), agent.Clean(dir))}
	}
	// A token keyed by this directory (left by a removed CA) is not reused.
	_ = tokenStoreFor(dir).Delete()
	a, err := openProfile(home, np, out, errw)
	if err != nil {
		return err
	}
	a.setPeers(pf)
	// The profile is committed first: a crash after this leaves a listed CA whose
	// directory is created on first use, never a directory that the next run
	// would mistake for an interrupted migration.
	prev := append([]profile(nil), pf.Profiles...)
	prevDefault := pf.Default
	pf.Profiles = append(pf.Profiles, np)
	isDefault := pf.Default == ""
	if isDefault {
		pf.Default = np.Name
	}
	rollback := func() {
		pf.Profiles, pf.Default = prev, prevDefault
	}
	if err := writeProfiles(home, pf); err != nil {
		rollback()
		return err
	}
	if err := saveConfig(dir, &clientConfig{CAURL: np.CAURL}); err != nil {
		rollback()
		_ = writeProfiles(home, pf)
		return err
	}
	if err := a.ensureConfig(ctx, false); err != nil {
		fmt.Fprintf(errw, "cảnh báo: chưa lấy được cấu hình từ CA (%s); host_pattern sẽ được kiểm tra khi đăng nhập\n", agent.CleanLines(agent.Explain(err)))
	} else if err := a.hostPatternClash(); err != nil {
		rollback()
		_ = os.RemoveAll(dir)
		_ = writeProfiles(home, pf)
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
// profile. Nothing is removed when the CA cannot revoke the device.
func caRemove(ctx context.Context, home string, pf *profileFile, p *agent.Parsed, out, errw io.Writer) error {
	name, err := positional(p, "sshtrust ca remove <tên> [--local] [--yes]")
	if err != nil {
		return err
	}
	pr := pf.find(name)
	if pr == nil {
		return errUsage{fmt.Sprintf("không có CA %q (xem `sshtrust ca list`)", agent.Clean(name))}
	}
	a, err := openProfile(home, *pr, out, errw)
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
	if err := os.RemoveAll(a.dir); err != nil {
		return fmt.Errorf("không xóa được thư mục của CA %s: %w", agent.Clean(pr.Name), err)
	}
	kept := pf.Profiles[:0:0]
	for _, q := range pf.Profiles {
		if q.Name != pr.Name {
			kept = append(kept, q)
		}
	}
	pf.Profiles = kept
	if pf.Default == pr.Name {
		pf.Default = ""
	}
	if err := writeProfiles(home, pf); err != nil {
		return err
	}
	fmt.Fprintf(out, "Đã xóa CA %s khỏi máy này.\n", agent.Clean(pr.Name))
	if pathExists(filepath.Join(home, "ssh_config")) {
		fmt.Fprintln(out, "ssh_config vẫn có nhóm của CA đã xóa: chạy `sshtrust sync-config` để cập nhật.")
	}
	if pf.Default == "" && len(pf.Profiles) > 0 {
		fmt.Fprintf(out, "Chưa có CA mặc định: chọn bằng `sshtrust ca default <tên>` (%s).\n", pf.names())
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
