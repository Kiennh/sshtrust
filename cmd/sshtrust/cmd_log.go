package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

var actionLabels = map[string]string{
	api.ActionCertIssue:      "xin chứng chỉ",
	api.ActionCertDeny:       "bị từ chối chứng chỉ",
	api.ActionDeviceEnroll:   "đăng ký thiết bị",
	api.ActionDeviceApprove:  "thiết bị được duyệt",
	api.ActionDeviceRevoke:   "thiết bị bị thu hồi",
	api.ActionSSHLogin:       "đăng nhập SSH",
	api.ActionSSHLoginFailed: "đăng nhập SSH lỗi",
}

var resultLabels = map[string]string{"ok": "ok", "denied": "từ chối", "error": "lỗi"}

// parseLimit parses --limit: an integer in 1..max, or def when empty.
func parseLimit(s string, def, max int) (int, error) {
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, errUsage{fmt.Sprintf("--limit %q không hợp lệ (số nguyên từ 1 đến %d)", agent.Clean(s), max)}
	}
	if n > max {
		n = max
	}
	return n, nil
}

func (a *app) cmdLog(ctx context.Context, p *agent.Parsed) error {
	limit, err := parseLimit(p.Str("limit"), 20, api.AuditMaxLimit)
	if err != nil {
		return err
	}
	q := agent.AuditQuery{Limit: limit}
	if s := p.Str("since"); s != "" {
		d, err := agent.ParseSpan(s)
		if err != nil {
			return errUsage{err.Error()}
		}
		q.From = a.now().Add(-d)
	}
	tok, err := a.tokenInteractive(ctx)
	if err != nil {
		return err
	}
	page, err := a.ca.AuditMe(ctx, tok, q)
	if err != nil {
		return err
	}
	if p.Bool("json") {
		if page.Events == nil {
			page.Events = []api.AuditEvent{}
		}
		return writeJSON(a.out, page)
	}
	if len(page.Events) == 0 {
		fmt.Fprintln(a.out, "Không có sự kiện nào.")
		return nil
	}
	renderAudit(a.out, page.Events, false)
	if page.NextCursor != "" {
		fmt.Fprintln(a.out, "… còn nữa: tăng --limit hoặc thu hẹp bằng --since.")
	}
	return nil
}

// auditTarget is the server:account (or just server/device) of an event.
func auditTarget(ev api.AuditEvent) string {
	switch {
	case ev.Server != "" && ev.Account != "":
		return ev.Server + ":" + ev.Account
	case ev.Server != "":
		return ev.Server
	case ev.DeviceID != "":
		return "thiết bị " + ev.DeviceID
	}
	return "-"
}

// auditDetail picks the most useful bit of an event's detail map.
func auditDetail(ev api.AuditEvent) string {
	var parts []string
	if v, ok := ev.Detail["reason"].(string); ok && v != "" {
		parts = append(parts, v)
	}
	if v, ok := ev.Detail["principals"].([]any); ok && len(v) > 0 {
		var ps []string
		for _, x := range v {
			ps = append(ps, fmt.Sprint(x))
		}
		parts = append(parts, strings.Join(ps, ","))
	}
	if v, ok := ev.Detail["ttl"].(string); ok && v != "" {
		parts = append(parts, "ttl "+v)
	}
	if ev.RemoteAddr != "" {
		parts = append(parts, "từ "+ev.RemoteAddr)
	}
	return strings.Join(parts, "; ")
}

func renderAudit(w interface{ Write([]byte) (int, error) }, events []api.AuditEvent, admin bool) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if admin {
		fmt.Fprintln(tw, "THỜI GIAN\tHÀNH ĐỘNG\tKẾT QUẢ\tNGƯỜI DÙNG\tĐÍCH\tCHI TIẾT")
	} else {
		fmt.Fprintln(tw, "THỜI GIAN\tHÀNH ĐỘNG\tKẾT QUẢ\tĐÍCH\tCHI TIẾT")
	}
	for _, ev := range events {
		label := actionLabels[ev.Action]
		if label == "" {
			label = ev.Action
		}
		res := resultLabels[ev.Result]
		if res == "" {
			res = ev.Result
		}
		at := ev.At.Local().Format(time.DateTime)
		if admin {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", at, agent.Clean(label), agent.Clean(res), agent.Clean(ev.User), agent.Clean(auditTarget(ev)), agent.Clean(auditDetail(ev)))
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", at, agent.Clean(label), agent.Clean(res), agent.Clean(auditTarget(ev)), agent.Clean(auditDetail(ev)))
		}
	}
	tw.Flush()
}
