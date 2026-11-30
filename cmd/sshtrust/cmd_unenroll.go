package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/evgcorp/sshtrust/internal/agent"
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
		fmt.Fprintln(a.out, "Máy này chưa đăng ký thiết bị, không có gì để hủy.")
		return nil
	}
	if !yes {
		if !a.interactive() {
			return errUsage{"không có terminal tương tác để xác nhận; thêm --yes để hủy đăng ký thiết bị không cần hỏi"}
		}
		what := "Thu hồi thiết bị " + orNone(a.cfg.DeviceID) + " ở CA và xóa khóa trên máy này?"
		if local {
			what = "Xóa khóa và thông tin thiết bị trên máy này (KHÔNG thu hồi ở CA)?"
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
			return fmt.Errorf("chưa đăng nhập, không thu hồi được thiết bị ở CA (khóa trên máy được giữ nguyên): chạy `sshtrust login` rồi `sshtrust unenroll` lại (hoặc `--local` để chỉ xóa cục bộ)")
		}
		return err
	}
	if err := a.ca.RevokeDevice(ctx, tok, a.cfg.DeviceID); err != nil {
		var he *agent.HTTPError
		if !(errors.As(err, &he) && he.Status == http.StatusNotFound) {
			return fmt.Errorf("không thu hồi được thiết bị ở CA, khóa trên máy được giữ nguyên: %s\n  hoặc dùng `sshtrust unenroll --local` để chỉ xóa cục bộ", agent.Explain(err))
		}
		fmt.Fprintln(a.errw, "Thiết bị không còn trên CA, coi như đã thu hồi.")
	}
	agent.RemoveCaches(a.dir)
	return a.forgetDevice(ctx, true)
}
