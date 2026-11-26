package main

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// cmdAdmin runs `sshtrust admin ...`. Authorization is decided by the CA: a
// token outside the admin group gets 403, reported as "cần quyền quản trị".
func (a *app) cmdAdmin(ctx context.Context, path []string, p *agent.Parsed) error {
	tok, err := a.tokenInteractive(ctx)
	if err != nil {
		return err
	}
	switch strings.Join(path, " ") {
	case "devices":
		return a.adminDevices(ctx, tok, p)
	case "devices approve":
		id, err := oneArg(p, "id thiết bị")
		if err != nil {
			return err
		}
		if err := a.ca.ApproveDevice(ctx, tok, id); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "Đã duyệt thiết bị %s.\n", agent.Clean(id))
		return nil
	case "devices revoke":
		id, err := oneArg(p, "id thiết bị")
		if err != nil {
			return err
		}
		if !p.Bool("yes") && !a.confirm(fmt.Sprintf("Thu hồi thiết bị %s? Chứng chỉ đang chạy của thiết bị bị đưa vào KRL và chủ sở hữu phải đăng ký lại.", agent.Clean(id)), false) {
			return agent.ErrCancelled
		}
		if err := a.ca.RevokeDevice(ctx, tok, id); err != nil {
			return err
		}
		fmt.Fprintf(a.out, "Đã thu hồi thiết bị %s.\n", agent.Clean(id))
		return nil
	case "servers":
		return a.adminServersList(ctx, tok)
	case "servers add":
		return a.adminServerAdd(ctx, tok, p)
	case "servers rm":
		return a.adminServerRm(ctx, tok, p)
	case "accounts add":
		return a.adminAccount(ctx, tok, p, true)
	case "accounts rm":
		return a.adminAccount(ctx, tok, p, false)
	case "grants":
		return a.adminGrants(ctx, tok, p)
	case "grant add":
		return a.adminGrantAdd(ctx, tok, p)
	case "grant rm":
		return a.adminGrantRm(ctx, tok, p)
	case "users":
		return a.adminUsers(ctx, tok)
	case "access":
		return a.adminAccess(ctx, tok, p)
	case "audit":
		return a.adminAudit(ctx, tok, p)
	}
	return errUsage{"lệnh quản trị không hợp lệ: admin " + strings.Join(path, " ")}
}

func oneArg(p *agent.Parsed, what string) (string, error) {
	if len(p.Pos) != 1 || p.Pos[0] == "" {
		return "", errUsage{"cần đúng một đối số: " + what}
	}
	return p.Pos[0], nil
}

func newTab(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0) }

func tsOrDash(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format(time.DateTime)
}

// ---- devices ----

func (a *app) adminDevices(ctx context.Context, tok string, p *agent.Parsed) error {
	ds, err := a.ca.AdminDevices(ctx, tok, p.Str("status"), p.Str("owner"))
	if err != nil {
		return err
	}
	if len(ds) == 0 {
		fmt.Fprintln(a.out, "Không có thiết bị nào.")
		return nil
	}
	tw := newTab(a.out)
	fmt.Fprintln(tw, "ID\tCHỦ SỞ HỮU\tTÊN\tNỀN TẢNG\tKHÓA\tCHỨNG THỰC\tTRẠNG THÁI\tLẦN CUỐI")
	for _, d := range ds {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%v\t%s\t%s\n", agent.Clean(d.ID), agent.Clean(d.OwnerUsername), agent.Clean(d.Name),
			agent.Clean(d.Platform), agent.Clean(d.KeyProtection), d.Attested, agent.Clean(d.Status), tsOrDash(d.LastSeenAt))
	}
	return tw.Flush()
}

// ---- servers ----

func (a *app) adminServersList(ctx context.Context, tok string) error {
	svs, err := a.ca.AdminServers(ctx, tok)
	if err != nil {
		return err
	}
	if len(svs) == 0 {
		fmt.Fprintln(a.out, "Chưa có server nào.")
		return nil
	}
	tw := newTab(a.out)
	fmt.Fprintln(tw, "TÊN\tENV\tHOST:PORT\tACCOUNT\tNODE\tMÔ TẢ")
	for _, s := range svs {
		fmt.Fprintf(tw, "%s\t%s\t%s:%d\t%s\t%s\t%s\n", agent.Clean(s.Name), strings.ToUpper(agent.Clean(s.Env)), agent.Clean(s.Hostname), s.Port,
			agent.Clean(strings.Join(s.Accounts, ", ")), agent.Clean(s.NodeClient), agent.Clean(s.Description))
	}
	return tw.Flush()
}

// adminServerByName finds a server by its exact name (never a fuzzy match:
// these commands change or delete things).
func (a *app) adminServerByName(ctx context.Context, tok, name string) (*api.ServerResponse, error) {
	svs, err := a.ca.AdminServers(ctx, tok)
	if err != nil {
		return nil, err
	}
	for i := range svs {
		if svs[i].Name == name {
			return &svs[i], nil
		}
	}
	return nil, fmt.Errorf("không có server tên %q (xem `sshtrust admin servers`)", agent.Clean(name))
}

func (a *app) adminServerAdd(ctx context.Context, tok string, p *agent.Parsed) error {
	req := api.ServerRequest{
		Name: p.Str("name"), Hostname: p.Str("host"), Env: p.Str("env"),
		Description: p.Str("desc"), Accounts: p.List("account"), NodeClient: p.Str("node-client"),
	}
	if req.Name == "" || req.Hostname == "" || req.Env == "" || len(req.Accounts) == 0 {
		return errUsage{"thiếu tham số: cần --name, --host, --env và ít nhất một --account"}
	}
	if s := p.Str("port"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return errUsage{fmt.Sprintf("--port %q không hợp lệ (1-65535)", agent.Clean(s))}
		}
		req.Port = n
	}
	if !api.ServerNameRe.MatchString(req.Name) {
		return errUsage{"--name chỉ gồm a-z, 0-9, '.', '-', bắt đầu bằng chữ/số, tối đa 63 ký tự"}
	}
	switch req.Env {
	case api.EnvDev, api.EnvStaging, api.EnvProd:
	default:
		return errUsage{"--env phải là dev, staging hoặc prod"}
	}
	for _, ac := range req.Accounts {
		if !api.AccountRe.MatchString(ac) {
			return errUsage{fmt.Sprintf("account %q không hợp lệ (a-z, 0-9, '_', '-', bắt đầu bằng chữ thường hoặc '_', tối đa 32 ký tự)", agent.Clean(ac))}
		}
	}
	sv, err := a.ca.CreateServer(ctx, tok, req)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Đã tạo server %s (%s), account: %s\n", agent.Clean(sv.Name), agent.Clean(sv.ID), agent.Clean(strings.Join(sv.Accounts, ", ")))
	return nil
}

func (a *app) adminServerRm(ctx context.Context, tok string, p *agent.Parsed) error {
	name, err := oneArg(p, "tên server")
	if err != nil {
		return err
	}
	sv, err := a.adminServerByName(ctx, tok, name)
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("Xóa server %s sẽ: xóa mọi grant của nó và THU HỒI mọi chứng chỉ đang chạy mang principal %s:* "+
		"(người dùng mất quyền vào server ngay, kể cả phiên đã có chứng chỉ). Không thể hoàn tác. Tiếp tục?", agent.Clean(sv.Name), agent.Clean(sv.Name))
	if !p.Bool("yes") && !a.confirm(msg, false) {
		return agent.ErrCancelled
	}
	r, err := a.ca.DeleteServer(ctx, tok, sv.ID)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Đã xóa server %s; đã thu hồi %d chứng chỉ.\n", agent.Clean(sv.Name), r.RevokedCerts)
	return nil
}

// serverRequest turns a stored server back into the PUT body (PUT replaces
// every field, so unchanged fields must be sent again).
func serverRequest(s *api.ServerResponse) api.ServerRequest {
	return api.ServerRequest{Name: s.Name, Hostname: s.Hostname, Port: s.Port, Env: s.Env,
		Description: s.Description, Accounts: append([]string(nil), s.Accounts...), NodeClient: s.NodeClient}
}

func (a *app) adminAccount(ctx context.Context, tok string, p *agent.Parsed, add bool) error {
	if len(p.Pos) != 2 {
		return errUsage{"cần hai đối số: <server> <account>"}
	}
	name, account := p.Pos[0], p.Pos[1]
	if !api.AccountRe.MatchString(account) {
		return errUsage{fmt.Sprintf("account %q không hợp lệ", agent.Clean(account))}
	}
	sv, err := a.adminServerByName(ctx, tok, name)
	if err != nil {
		return err
	}
	req := serverRequest(sv)
	idx := -1
	for i, ac := range req.Accounts {
		if ac == account {
			idx = i
		}
	}
	if add {
		if idx >= 0 {
			fmt.Fprintf(a.out, "Server %s đã có account %s.\n", agent.Clean(name), agent.Clean(account))
			return nil
		}
		req.Accounts = append(req.Accounts, account)
	} else {
		if idx < 0 {
			return fmt.Errorf("server %s không có account %s", agent.Clean(name), agent.Clean(account))
		}
		msg := fmt.Sprintf("Bớt account %s khỏi server %s sẽ xóa grant của account này và THU HỒI chứng chỉ đang chạy mang principal %s. Tiếp tục?",
			agent.Clean(account), agent.Clean(name), agent.Clean(api.ServerPrincipal(name, account)))
		if !p.Bool("yes") && !a.confirm(msg, false) {
			return agent.ErrCancelled
		}
		req.Accounts = append(req.Accounts[:idx], req.Accounts[idx+1:]...)
	}
	r, err := a.ca.UpdateServer(ctx, tok, sv.ID, req)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Server %s, account: %s\n", agent.Clean(r.Server.Name), agent.Clean(strings.Join(r.Server.Accounts, ", ")))
	if len(r.RemovedAccounts) > 0 || r.RevokedCerts > 0 {
		fmt.Fprintf(a.out, "Đã bớt: %s; đã thu hồi %d chứng chỉ.\n", agent.Clean(strings.Join(r.RemovedAccounts, ", ")), r.RevokedCerts)
	}
	return nil
}

// ---- grants ----

func subjectLabel(g api.GrantResponse) string { return g.SubjectType + ":" + g.Subject }

func (a *app) adminGrants(ctx context.Context, tok string, p *agent.Parsed) error {
	if p.Str("user") != "" && p.Str("group") != "" {
		return errUsage{"chỉ dùng một trong --user hoặc --group"}
	}
	serverID := ""
	if n := p.Str("server"); n != "" {
		sv, err := a.adminServerByName(ctx, tok, n)
		if err != nil {
			return err
		}
		serverID = sv.ID
	}
	stype, subject := "", ""
	switch {
	case p.Str("user") != "":
		stype, subject = api.SubjectUser, p.Str("user")
	case p.Str("group") != "":
		stype, subject = api.SubjectGroup, p.Str("group")
	}
	gs, err := a.ca.AdminGrants(ctx, tok, serverID, stype, subject)
	if err != nil {
		return err
	}
	if len(gs) == 0 {
		fmt.Fprintln(a.out, "Không có grant nào.")
		return nil
	}
	tw := newTab(a.out)
	fmt.Fprintln(tw, "ID\tSERVER\tACCOUNT\tCHỦ THỂ\tHẾT HẠN\tLÝ DO\tTẠO BỞI")
	for _, g := range gs {
		exp := "không"
		if g.ExpiresAt != nil {
			exp = g.ExpiresAt.Local().Format(time.DateTime)
			if g.Expired {
				exp += " (đã hết)"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", agent.Clean(g.ID), agent.Clean(g.Server), agent.Clean(g.Account),
			agent.Clean(subjectLabel(g)), exp, agent.Clean(g.Reason), agent.Clean(g.CreatedBy))
	}
	return tw.Flush()
}

// parseExpiry accepts a duration from now ("8h", "7d") or an RFC3339 time.
func parseExpiry(s string, now time.Time) (time.Time, error) {
	if d, err := agent.ParseSpan(s); err == nil {
		return now.Add(d), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("--expires %q không hợp lệ: dùng thời lượng (90m, 8h, 7d) hoặc thời điểm RFC3339 (2026-12-31T17:00:00+07:00)", agent.Clean(s))
	}
	if !t.After(now) {
		return time.Time{}, fmt.Errorf("--expires %q đã ở quá khứ", agent.Clean(s))
	}
	return t, nil
}

func (a *app) adminGrantAdd(ctx context.Context, tok string, p *agent.Parsed) error {
	server, account, user, group := p.Str("server"), p.Str("account"), p.Str("user"), p.Str("group")
	if server == "" || account == "" {
		return errUsage{"thiếu tham số: cần --server và --account"}
	}
	if (user == "") == (group == "") {
		return errUsage{"cần đúng một trong --user hoặc --group"}
	}
	req := api.GrantRequest{Account: account, Reason: p.Str("reason")}
	if user != "" {
		req.SubjectType, req.Subject = api.SubjectUser, user
	} else {
		req.SubjectType, req.Subject = api.SubjectGroup, group
	}
	if s := p.Str("expires"); s != "" {
		t, err := parseExpiry(s, a.now())
		if err != nil {
			return errUsage{err.Error()}
		}
		req.ExpiresAt = &t
	}
	sv, err := a.adminServerByName(ctx, tok, server)
	if err != nil {
		return err
	}
	req.ServerID = sv.ID
	g, err := a.ca.CreateGrant(ctx, tok, req)
	if err != nil {
		return err
	}
	exp := "không hết hạn"
	if g.ExpiresAt != nil {
		exp = "hết hạn " + g.ExpiresAt.Local().Format(time.DateTime)
	}
	fmt.Fprintf(a.out, "Đã cấp quyền %s cho %s (%s), grant %s.\n", agent.Clean(g.Principal), agent.Clean(subjectLabel(*g)), exp, agent.Clean(g.ID))
	return nil
}

func (a *app) adminGrantRm(ctx context.Context, tok string, p *agent.Parsed) error {
	id, err := oneArg(p, "id grant")
	if err != nil {
		return err
	}
	what := "grant " + agent.Clean(id)
	scope := "chứng chỉ còn hạn mang principal của grant"
	if gs, err := a.ca.AdminGrants(ctx, tok, "", "", ""); err == nil {
		for _, g := range gs {
			if g.ID == id {
				what = fmt.Sprintf("grant %s (%s ← %s)", agent.Clean(id), agent.Clean(g.Principal), agent.Clean(subjectLabel(g)))
				if g.SubjectType == api.SubjectGroup {
					scope = "chứng chỉ còn hạn mang principal " + agent.Clean(g.Principal) + " của MỌI người dùng"
				} else {
					scope = "chứng chỉ còn hạn mang principal " + agent.Clean(g.Principal) + " của " + agent.Clean(g.Subject)
				}
			}
		}
	}
	if !p.Bool("yes") && !a.confirm(fmt.Sprintf("Xóa %s sẽ THU HỒI %s. Tiếp tục?", what, scope), false) {
		return agent.ErrCancelled
	}
	r, err := a.ca.DeleteGrant(ctx, tok, id)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Đã xóa grant; đã thu hồi %d chứng chỉ.\n", r.RevokedCerts)
	return nil
}

// ---- users, access, audit ----

func (a *app) adminUsers(ctx context.Context, tok string) error {
	us, err := a.ca.AdminUsers(ctx, tok)
	if err != nil {
		return err
	}
	if len(us) == 0 {
		fmt.Fprintln(a.out, "Chưa có người dùng nào đăng ký thiết bị.")
		return nil
	}
	tw := newTab(a.out)
	fmt.Fprintln(tw, "USERNAME\tTHIẾT BỊ (đang dùng/tổng)\tLẦN CUỐI")
	for _, u := range us {
		fmt.Fprintf(tw, "%s\t%d/%d\t%s\n", agent.Clean(u.Username), u.ActiveDevices, u.Devices, tsOrDash(u.LastSeenAt))
	}
	return tw.Flush()
}

func (a *app) adminAccess(ctx context.Context, tok string, p *agent.Parsed) error {
	name, err := oneArg(p, "username")
	if err != nil {
		return err
	}
	r, err := a.ca.UserAccess(ctx, tok, name)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Người dùng %s\n\nGrant trực tiếp:\n", agent.Clean(r.Username))
	if len(r.Grants) == 0 {
		fmt.Fprintln(a.out, "  (không có; quyền qua nhóm Keycloak chỉ hiện trong chứng chỉ đang dùng)")
	} else {
		tw := newTab(a.out)
		fmt.Fprintln(tw, "  ID\tSERVER\tACCOUNT\tENV\tHẾT HẠN\tCỜ")
		for _, g := range r.Grants {
			exp, flags := "không", []string{}
			if g.ExpiresAt != nil {
				exp = g.ExpiresAt.Local().Format(time.DateTime)
				if g.Expired {
					exp += " (đã hết)"
				}
			}
			if g.Sensitive {
				flags = append(flags, "MFA")
			}
			if g.HardwareKeyRequired {
				flags = append(flags, "HW")
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", agent.Clean(g.GrantID), agent.Clean(g.Server), agent.Clean(g.Account),
				strings.ToUpper(agent.Clean(g.Env)), exp, strings.Join(flags, ","))
		}
		tw.Flush()
	}
	fmt.Fprintln(a.out, "\nChứng chỉ đang dùng được:")
	if len(r.LiveCerts) == 0 {
		fmt.Fprintln(a.out, "  (không có)")
		return nil
	}
	tw := newTab(a.out)
	fmt.Fprintln(tw, "  SERIAL\tKEY ID\tPRINCIPALS\tHẾT HẠN\tTHU HỒI")
	for _, c := range r.LiveCerts {
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%v\n", c.Serial, agent.Clean(c.KeyID), agent.Clean(strings.Join(c.Principals, ",")), tsOrDash(c.ValidUntil), c.Revoked)
	}
	return tw.Flush()
}

func (a *app) adminAudit(ctx context.Context, tok string, p *agent.Parsed) error {
	q := agent.AuditQuery{User: p.Str("user"), Server: p.Str("server"), Actions: p.List("action")}
	limit, err := parseLimit(p.Str("limit"), api.AuditDefaultLimit, api.AuditMaxLimit)
	if err != nil {
		return err
	}
	q.Limit = limit
	if s := p.Str("since"); s != "" {
		d, err := agent.ParseSpan(s)
		if err != nil {
			return errUsage{err.Error()}
		}
		q.From = a.now().Add(-d)
	}
	if p.Bool("csv") {
		truncated, err := a.ca.AdminAuditCSV(ctx, tok, q, a.out)
		if err != nil {
			return err
		}
		if truncated {
			fmt.Fprintf(a.errw, "cảnh báo: kết quả bị cắt ở %d dòng; thu hẹp bằng --since/--user/--server\n", api.AuditCSVMaxRows)
		}
		return nil
	}
	page, err := a.ca.AdminAudit(ctx, tok, q)
	if err != nil {
		return err
	}
	if len(page.Events) == 0 {
		fmt.Fprintln(a.out, "Không có sự kiện nào.")
		return nil
	}
	renderAudit(a.out, page.Events, true)
	if page.NextCursor != "" {
		fmt.Fprintln(a.out, "… còn nữa: tăng --limit hoặc thu hẹp bằng --since/--user/--server.")
	}
	return nil
}
