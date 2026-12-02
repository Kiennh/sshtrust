package main

import (
	"context"
	"fmt"
	"github.com/evgcorp/sshtrust/internal/i18n"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// actionLabel returns the translated name of an audit action. The CA stores
// actions verbatim; an action this client does not know gives "" (shown as is).
func actionLabel(action string) string {
	switch action {
	case api.ActionCertIssue:
		return i18n.T("log.action.cert_issue")
	case api.ActionCertDeny:
		return i18n.T("log.action.cert_deny")
	case api.ActionDeviceEnroll:
		return i18n.T("log.action.device_enroll")
	case api.ActionDeviceApprove:
		return i18n.T("log.action.device_approve")
	case api.ActionDeviceRevoke:
		return i18n.T("log.action.device_revoke")
	case api.ActionSSHLogin:
		return i18n.T("log.action.ssh_login")
	case api.ActionSSHLoginFailed:
		return i18n.T("log.action.ssh_login_failed")
	}
	return ""
}

// resultLabel returns the translated outcome of an audit event; unknown values give "".
func resultLabel(result string) string {
	switch result {
	case "ok":
		return i18n.T("log.result.ok")
	case "denied":
		return i18n.T("log.result.denied")
	case "error":
		return i18n.T("log.result.error")
	}
	return ""
}

// parseLimit parses --limit: an integer in 1..max, or def when empty.
func parseLimit(s string, def, max int) (int, error) {
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, errUsage{fmt.Sprintf(i18n.T("log.limit_invalid"), agent.Clean(s), max)}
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
		fmt.Fprintln(a.out, i18n.T("log.no_events"))
		return nil
	}
	renderAudit(a.out, page.Events, false)
	if page.NextCursor != "" {
		fmt.Fprintln(a.out, i18n.T("log.more_events"))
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
		return i18n.T("log.target_device", ev.DeviceID)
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
		parts = append(parts, i18n.T("log.from_addr", ev.RemoteAddr))
	}
	return strings.Join(parts, "; ")
}

func renderAudit(w interface{ Write([]byte) (int, error) }, events []api.AuditEvent, admin bool) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if admin {
		fmt.Fprintln(tw, i18n.T("log.header_full"))
	} else {
		fmt.Fprintln(tw, i18n.T("log.header_self"))
	}
	for _, ev := range events {
		label := actionLabel(ev.Action)
		if label == "" {
			label = ev.Action
		}
		res := resultLabel(ev.Result)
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
