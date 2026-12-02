package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// cmdUnenroll is the inverse of enroll: revoke this device at the CA, then
// wipe the local identity. The CA comes first and a CA failure keeps the local
// key, so the user can retry; --local skips the CA (the device then stays
// registered there until the owner or an admin revokes it).
func (a *app) cmdUnenroll(ctx context.Context, p *agent.Parsed) error {
	return a.unenroll(ctx, p.Bool("local"), p.Bool("yes"))
}

// unenroll is cmdUnenroll with its flags as arguments (`ca remove` uses it too).
func (a *app) unenroll(ctx context.Context, local, yes bool) error {
	if a.cfg.DeviceID == "" && a.cfg.KeyProtection == "" {
		fmt.Fprintln(a.out, i18n.T("unenroll.nothing"))
		return nil
	}
	if !yes {
		if !a.interactive() {
			return errUsage{i18n.T("unenroll.no_terminal")}
		}
		what := i18n.T("unenroll.remote_confirm", agent.Clean(orNone(a.cfg.DeviceID)))
		if local {
			what = i18n.T("unenroll.local_confirm")
		}
		if !a.confirm(what, false) {
			return agent.ErrCancelled
		}
	}
	if local || a.cfg.DeviceID == "" {
		return a.forgetDevice(ctx, false)
	}
	tok, err := a.token(ctx)
	if err != nil {
		if errors.Is(err, agent.ErrLoginRequired) {
			return errors.New(i18n.T("unenroll.login_required"))
		}
		return err
	}
	if err := a.ca.RevokeDevice(ctx, tok, a.cfg.DeviceID); err != nil {
		var he *agent.HTTPError
		if !(errors.As(err, &he) && he.Status == http.StatusNotFound) {
			return errors.New(i18n.T("unenroll.revoke_failed", agent.Clean(agent.Explain(err))))
		}
		fmt.Fprintln(a.errw, i18n.T("unenroll.already_revoked"))
	}
	agent.RemoveCaches(a.dir)
	return a.forgetDevice(ctx, true)
}
