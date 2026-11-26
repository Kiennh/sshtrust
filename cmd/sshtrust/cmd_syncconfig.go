package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// cmdSyncConfig writes ~/.sshtrust/ssh_config (never ~/.ssh/config unless
// --install is given and confirmed).
func (a *app) cmdSyncConfig(ctx context.Context, p *agent.Parsed) error {
	servers, err := a.loadServers(ctx, p.Bool("refresh"))
	if err != nil {
		return err
	}
	kh := filepath.Join(a.dir, "known_hosts")
	if _, err := os.Stat(kh); err != nil {
		kh = ""
	}
	content, skipped, err := agent.RenderSSHConfig(agent.SSHConfigParams{
		Servers: servers, Dir: a.dir, KeyPath: a.ks.UserKeyPath(), KnownHosts: kh, Now: a.now(),
	})
	if err != nil {
		return err
	}
	path := filepath.Join(a.dir, "ssh_config")
	if err := agent.WriteFileAtomic(path, []byte(content), 0o600); err != nil {
		return err
	}
	written := len(servers) - len(skipped)
	fmt.Fprintf(a.out, "Đã ghi %s (%d server).\n", path, written)
	for _, s := range skipped {
		fmt.Fprintf(a.errw, "bỏ qua server %q: %s\n", s.Name, s.Reason)
	}
	if kh == "" {
		fmt.Fprintln(a.out, "Chưa có host CA (known_hosts): chạy `sshtrust cert` một lần để lưu, rồi chạy lại lệnh này.")
	}
	line, err := agent.IncludeLine(includePath(path, userHome()))
	if err != nil {
		return err
	}
	if p.Bool("install") {
		return a.installInclude(line, p.Bool("yes"))
	}
	fmt.Fprintf(a.out, "\nThêm dòng sau vào ĐẦU ~/.ssh/config (hoặc chạy lại với --install):\n  %s\n", line)
	fmt.Fprintln(a.out, "Sau đó `ssh <server>` chạy được; chứng chỉ hết hạn thì chạy `sshtrust cert -s <server>`.")
	return nil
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
func (a *app) installInclude(line string, yes bool) error {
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
