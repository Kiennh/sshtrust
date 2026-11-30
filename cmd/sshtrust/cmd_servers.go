package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// tokenInteractive is a.token, but when the session is gone and we are on a
// terminal it offers to log in right away instead of just failing.
func (a *app) tokenInteractive(ctx context.Context) (string, error) {
	tok, err := a.token(ctx)
	if err == nil || !errors.Is(err, agent.ErrLoginRequired) {
		return tok, err
	}
	if !a.interactive() {
		return "", err
	}
	if err := a.relogin(ctx, err); err != nil {
		return "", err
	}
	return a.token(ctx)
}

// relogin asks whether to log in now (default yes) and does it.
func (a *app) relogin(ctx context.Context, cause error) error {
	fmt.Fprintf(a.errw, "%s\n", agent.Explain(cause))
	if !a.confirm("Đăng nhập lại ngay bây giờ?", true) {
		return cause
	}
	return a.cmdLogin(ctx, false)
}

// confirm asks a yes/no question on stdin; def is the answer for an empty line.
// EOF (no input) answers no, so scripts never confirm by accident.
func (a *app) confirm(prompt string, def bool) bool {
	hint := " [y/N] "
	if def {
		hint = " [Y/n] "
	}
	fmt.Fprint(a.errw, prompt+hint)
	line, err := a.in.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(a.errw)
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "":
		return def
	case "y", "yes", "c", "co", "có":
		return true
	}
	return false
}

// loadServers returns the user's servers: from the cache while it is fresh,
// otherwise from the CA (and the cache is rewritten). When the CA cannot be
// reached or answers 5xx but a cache exists, the stale cache is used with a warning.
func (a *app) loadServers(ctx context.Context, refresh bool) ([]api.MyServer, error) {
	cache, _ := agent.LoadServerCache(a.dir, a.cfg.CAURL)
	if !refresh && cache.Fresh(a.now(), agent.CacheTTL) {
		return cache.Servers, nil
	}
	tok, err := a.tokenInteractive(ctx)
	if err != nil {
		return nil, err
	}
	servers, err := a.fetchServers(ctx, tok, true)
	if err != nil {
		// The CA is unavailable: unreachable (network) or answering 5xx (502/503/504
		// from a proxy in front of a dead CA, or its own 500). Existing certificates
		// keep working offline, so the saved list stays usable. 4xx (login, policy)
		// are real answers and are not masked.
		var ne *agent.NetworkError
		var he *agent.HTTPError
		if cache != nil && (errors.As(err, &ne) || (errors.As(err, &he) && he.Status >= 500)) {
			// The text comes from the network stack or the CA (a certificate's names may
			// hold control characters, R6-01): cleaned before it reaches the terminal.
			reason := ""
			if ne != nil {
				reason = ne.Error()
			} else {
				reason = "CA đang gặp lỗi (" + he.StatusText + ")"
			}
			fmt.Fprintf(a.errw, "cảnh báo: %s — dùng danh sách đã lưu lúc %s\n", agent.Clean(reason), cache.FetchedAt.Local().Format(time.DateTime))
			return cache.Servers, nil
		}
		return nil, err
	}
	a.saveServers(servers)
	return servers, nil
}

// fetchServers asks the CA for the user's servers, passing this machine's
// device id (when enrolled) so that servers granted to the device alone are
// included. A 404 means the CA does not know the device as the caller's
// (deleted, or the config belongs to another user): retry without it, and
// when warn is set tell the user to enroll again. Nothing is persisted here.
func (a *app) fetchServers(ctx context.Context, tok string, warn bool) ([]api.MyServer, error) {
	servers, err := a.ca.Servers(ctx, tok, "", a.cfg.DeviceID)
	if a.cfg.DeviceID == "" || !agent.IsNotFound(err) {
		return servers, err
	}
	if warn {
		fmt.Fprintf(a.errw, "cảnh báo: CA không nhận thiết bị %s (đã bị xóa hoặc không thuộc tài khoản này) — chỉ liệt kê quyền cấp cho bạn/nhóm, không gồm quyền cấp riêng cho thiết bị; chạy `sshtrust enroll` để đăng ký lại\n", a.cfg.DeviceID)
	}
	return a.ca.Servers(ctx, tok, "", "")
}

func (a *app) saveServers(servers []api.MyServer) {
	err := agent.SaveServerCache(a.dir, &agent.ServerCache{CAURL: a.cfg.CAURL, FetchedAt: a.now(), Servers: servers})
	if err != nil {
		fmt.Fprintf(a.errw, "cảnh báo: không ghi được cache server: %s\n", agent.Clean(err.Error()))
	}
}

// refreshServersQuiet updates the cache after login and never prints.
func (a *app) refreshServersQuiet(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if tok, err := a.token(ctx); err == nil {
		a.refreshServersQuietWith(ctx, tok)
	}
}

func (a *app) refreshServersQuietWith(ctx context.Context, tok string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if servers, err := a.fetchServers(ctx, tok, false); err == nil {
		_ = agent.SaveServerCache(a.dir, &agent.ServerCache{CAURL: a.cfg.CAURL, FetchedAt: a.now(), Servers: servers})
	}
}

// cmdRefresh is the hidden `__refresh`: started in the background by shell
// completion when the cache is stale. It prints nothing, whatever happens.
func (a *app) cmdRefresh() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	a.refreshServersQuiet(ctx)
	// The Host CA KRL is kept current too (R2-02): ssh reads that file directly
	// when the user runs plain ssh after sync-config. Warnings are dropped here.
	quiet := *a.hostKRL
	quiet.Warn = nil
	quiet.Refresh(ctx)
}

// principalsFor expands `server[:account]` specs (cert -s) into principals.
// A spec naming only a server yields every usable account on it.
func principalsFor(servers []api.MyServer, specs []string, now time.Time) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, spec := range specs {
		t, err := agent.ParseTarget(spec)
		if err != nil {
			return nil, err
		}
		srv, err := uniqueServer(servers, t.Server)
		if err != nil {
			return nil, err
		}
		accounts := agent.UsableAccounts(*srv, now)
		if t.Account != "" {
			acc, err := agent.PickAccount(*srv, t.Account, now)
			if err != nil {
				return nil, err
			}
			accounts = []api.MyAccount{acc}
		}
		if len(accounts) == 0 {
			return nil, fmt.Errorf("bạn không còn quyền nào trên server %s", agent.Clean(srv.Name))
		}
		for _, ac := range accounts {
			pr := api.ServerPrincipal(srv.Name, ac.Account)
			if !seen[pr] {
				seen[pr] = true
				out = append(out, pr)
			}
		}
	}
	return out, nil
}

// matchTyped is agent.MatchServers that also accepts the ssh_config alias
// (`<name>.sshtrust`) in place of the plain name.
func matchTyped(servers []api.MyServer, q string) []api.MyServer {
	if _, m := agent.MatchServers(servers, q); len(m) > 0 {
		return m
	}
	if stripped := agent.StripAlias(q); stripped != q {
		_, m := agent.MatchServers(servers, stripped)
		return m
	}
	return nil
}

// uniqueServer resolves a typed name to exactly one server or explains why not.
func uniqueServer(servers []api.MyServer, q string) (*api.MyServer, error) {
	m := matchTyped(servers, q)
	switch len(m) {
	case 0:
		return nil, fmt.Errorf("không tìm thấy server %q trong danh sách của bạn (xem `sshtrust servers`)", agent.Clean(q))
	case 1:
		return &m[0], nil
	}
	return nil, fmt.Errorf("%q khớp nhiều server: %s — gõ rõ hơn", agent.Clean(q), nameList(m))
}

func nameList(m []api.MyServer) string {
	names := make([]string, len(m))
	for i, s := range m {
		names[i] = agent.Clean(s.Name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func userHome() string {
	h, _ := os.UserHomeDir()
	return h
}

// serverJSON is one element of `servers --json`: the server as the CA sent it,
// plus the profile it came from (omitted for an app without a profile).
type serverJSON struct {
	CA string `json:"ca,omitempty"`
	api.MyServer
}

// cmdServers lists the servers of every CA of the fleet (one, with --ca).
func (a *app) cmdServers(ctx context.Context, p *agent.Parsed) error {
	sets, err := a.loadFleet(ctx, p.Bool("refresh"))
	if err != nil {
		return err
	}
	q := strings.Join(p.Pos, " ")
	var rows []owned
	for _, s := range sets {
		srvs := s.servers
		if q != "" {
			srvs = agent.FilterServers(srvs, q)
		}
		for _, srv := range srvs {
			rows = append(rows, owned{app: s.app, srv: srv})
		}
	}
	if p.Bool("json") {
		out := make([]serverJSON, 0, len(rows))
		for _, r := range rows {
			out = append(out, serverJSON{CA: r.app.name, MyServer: r.srv})
		}
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	if len(rows) == 0 {
		if q != "" {
			fmt.Fprintln(a.out, "Không có server nào khớp.")
		} else {
			fmt.Fprintln(a.out, "Bạn chưa được cấp quyền vào server nào. Nhờ quản trị viên cấp quyền (grant).")
		}
		return nil
	}
	renderRows(a.out, rows, a.now(), len(a.members()) > 1)
	return nil
}

func renderServers(w io.Writer, servers []api.MyServer, now time.Time) {
	rows := make([]owned, len(servers))
	for i, s := range servers {
		rows[i] = owned{srv: s}
	}
	renderRows(w, rows, now, false)
}

// renderRows prints the server table; withCA adds the column of the CA.
func renderRows(w io.Writer, rows []owned, now time.Time, withCA bool) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if withCA {
		fmt.Fprintln(tw, "CA\tTÊN\tENV\tHOST:PORT\tACCOUNT\tCỜ\tHẠN\tMÔ TẢ")
	} else {
		fmt.Fprintln(tw, "TÊN\tENV\tHOST:PORT\tACCOUNT\tCỜ\tHẠN\tMÔ TẢ")
	}
	for _, r := range rows {
		s := r.srv
		var accs, flags []string
		mfa, hw := false, false
		for _, ac := range agent.UsableAccounts(s, now) {
			label := agent.Clean(ac.Account)
			if ac.Sensitive {
				label += "[MFA]"
				mfa = true
			}
			if ac.HardwareKeyRequired {
				hw = true
			}
			accs = append(accs, label)
		}
		if mfa {
			flags = append(flags, "MFA")
		}
		if hw {
			flags = append(flags, "HW")
		}
		expiry := "-"
		if t := agent.EarliestExpiry(s, now); t != nil {
			expiry = "còn " + agent.HumanDuration(t.Sub(now))
		}
		if withCA {
			fmt.Fprintf(tw, "%s\t", agent.Clean(r.app.name))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s:%d\t%s\t%s\t%s\t%s\n", agent.Clean(s.Name), strings.ToUpper(agent.Clean(s.Env)),
			agent.Clean(s.Hostname), s.Port, strings.Join(accs, ", "), strings.Join(flags, ","), expiry, agent.Clean(s.Description))
	}
	tw.Flush()
}
