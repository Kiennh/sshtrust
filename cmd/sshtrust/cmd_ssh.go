package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// cmdSSH implements `ssh` and `connect`: choose server and account, make sure
// a certificate for exactly <server>:<account> is valid, then run the real ssh.
func (a *app) cmdSSH(ctx context.Context, name string, p *agent.Parsed) error {
	target := ""
	if name == "ssh" && len(p.Pos) > 0 {
		target = p.Pos[0]
	}
	if target == "" && !a.interactive() {
		return errUsage{"không có terminal tương tác để chọn server. Dùng tên cụ thể: `sshtrust ssh [account@]server` (xem danh sách bằng `sshtrust servers`)"}
	}
	servers, err := a.loadServers(ctx, p.Bool("refresh"))
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		return errors.New("bạn chưa được cấp quyền vào server nào — nhờ quản trị viên cấp quyền (grant)")
	}
	srv, account, err := a.chooseTarget(servers, target)
	if err != nil {
		return err
	}
	return a.connect(ctx, srv, account, p.Rest, p.Bool("print"))
}

// chooseTarget turns what the user typed (possibly nothing) into one server
// and one account, asking interactively where the answer is ambiguous.
func (a *app) chooseTarget(servers []api.MyServer, target string) (api.MyServer, string, error) {
	now := a.now()
	var t agent.Target
	if target != "" {
		var err error
		if t, err = agent.ParseTarget(target); err != nil {
			return api.MyServer{}, "", errUsage{err.Error()}
		}
	}
	var srv api.MyServer
	switch {
	case target == "":
		i, err := a.pick("Chọn server", serverItems(servers, now), "")
		if err != nil {
			return srv, "", err
		}
		srv = servers[i]
	default:
		m := matchTyped(servers, t.Server)
		switch len(m) {
		case 0:
			return srv, "", fmt.Errorf("không tìm thấy server %q trong danh sách của bạn (xem `sshtrust servers`)", agent.Clean(t.Server))
		case 1:
			srv = m[0]
		default:
			if !a.interactive() {
				return srv, "", fmt.Errorf("%q khớp nhiều server: %s — gõ rõ hơn", agent.Clean(t.Server), nameList(m))
			}
			fmt.Fprintf(a.errw, "%q khớp %d server, hãy chọn:\n", agent.Clean(t.Server), len(m))
			i, err := a.pick("Chọn server", serverItems(m, now), "")
			if err != nil {
				return srv, "", err
			}
			srv = m[i]
		}
	}
	acc, err := agent.PickAccount(srv, t.Account, now)
	if errors.Is(err, agent.ErrNeedAccountChoice) {
		if !a.interactive() {
			return srv, "", fmt.Errorf("server %s có nhiều account (%s) — chỉ rõ bằng `sshtrust ssh <account>@%s`",
				agent.Clean(srv.Name), accountNames(srv, now), agent.Clean(srv.Name))
		}
		accs := agent.UsableAccounts(srv, now)
		i, perr := a.pick("Chọn account trên "+agent.Clean(srv.Name), accountItems(srv, accs, now), "")
		if perr != nil {
			return srv, "", perr
		}
		acc = accs[i]
		err = nil
	}
	if err != nil {
		return srv, "", err
	}
	return srv, acc.Account, nil
}

func accountNames(s api.MyServer, now time.Time) string {
	var names []string
	for _, ac := range agent.UsableAccounts(s, now) {
		names = append(names, ac.Account)
	}
	return strings.Join(names, ", ")
}

func serverItems(servers []api.MyServer, now time.Time) []agent.PickItem {
	items := make([]agent.PickItem, len(servers))
	for i, s := range servers {
		detail := fmt.Sprintf("%s:%d", s.Hostname, s.Port)
		if s.Description != "" {
			detail += " — " + s.Description
		}
		var names []string
		for _, ac := range agent.UsableAccounts(s, now) {
			names = append(names, ac.Account)
		}
		warn := ""
		if agent.NeedsMFA(s, now) {
			warn = "cần MFA"
		}
		items[i] = agent.PickItem{Label: s.Name, Env: s.Env, Detail: detail, Warn: warn,
			Search: strings.Join([]string{s.Name, s.Hostname, s.Description, s.Env, strings.Join(names, " ")}, " ")}
	}
	return items
}

func accountItems(s api.MyServer, accs []api.MyAccount, now time.Time) []agent.PickItem {
	items := make([]agent.PickItem, len(accs))
	for i, ac := range accs {
		detail := ""
		if ac.ExpiresAt != nil {
			detail = "grant còn " + agent.HumanDuration(ac.ExpiresAt.Sub(now))
		}
		warn := ""
		if ac.Sensitive {
			warn = "cần MFA"
		}
		items[i] = agent.PickItem{Label: ac.Account, Env: s.Env, Detail: detail, Warn: warn, Search: ac.Account}
	}
	return items
}

// connect makes sure a valid certificate exists and runs (or prints) ssh.
func (a *app) connect(ctx context.Context, srv api.MyServer, account string, extra []string, printOnly bool) error {
	if err := agent.ValidServer(srv); err != nil {
		return fmt.Errorf("CA trả dữ liệu server không an toàn, từ chối kết nối: %w", err)
	}
	certPath := agent.ServerCertPath(a.dir, srv.Name, account)
	// The CA's configuration says which hosts the Host CA certifies. It is asked
	// again here when the cache is gone; without any answer the host cannot be
	// judged, and nothing is connected (R4-01).
	_ = a.ensureConfig(ctx, false)
	if _, known := a.hostPatternState(); !known {
		return fmt.Errorf("không biết host_pattern của CA (CA không trả lời và chưa có bản đã lưu), từ chối kết nối tới %s để không TOFU host được Host CA chứng nhận: khi CA truy cập được, chạy `sshtrust status`", agent.Clean(srv.Hostname))
	}
	kh, khErr := a.knownHostsPath()
	certified := agent.HostCertified(srv.Hostname, a.caHostPattern())
	// A certified host with no usable known_hosts: the Host CA has to be learned
	// again from the CA, with a fresh certificate, unless the record says the CA
	// has none (R4-01). Without it ssh would accept the host on first use.
	force := khErr == nil && kh == "" && certified && a.hostCAMayExist()
	hostCA, err := a.ensureCert(ctx, srv, account, force)
	if err != nil {
		if force {
			// Explain, not %w: it would replace this text with the cause's own
			// explanation (a network error), and the fix must stay visible.
			return fmt.Errorf("Host CA đã lưu của sshtrust thiếu và không lấy lại được từ CA, từ chối kết nối tới %s (không chuyển sang TOFU): %s\n  khi CA truy cập được, chạy `sshtrust cert -s %s`", agent.Clean(srv.Hostname), agent.Explain(err), agent.Clean(srv.Name))
		}
		return err
	}
	if khErr == nil {
		kh, khErr = a.knownHostsPath() // the sign above may have stored the Host CA
	}
	if err := a.checkKnownHosts(a.errw, []string{srv.Hostname}, khErr); err != nil {
		return err
	}
	if khErr == nil && kh == "" && certified {
		if hostCA != "" {
			return fmt.Errorf("CA đã trả Host CA nhưng không lưu được, từ chối kết nối tới %s (không chuyển sang TOFU); chạy `sshtrust cert -s %s` để thử lại", agent.Clean(srv.Hostname), agent.Clean(srv.Name))
		}
		fmt.Fprintln(a.errw, noHostCAWarning(srv.Hostname))
	}
	a.noteNoHostPattern(a.errw, "cảnh báo:")
	krl := a.hostKRL.Refresh(ctx)
	if se, ok := a.ks.(*agent.SecureEnclaveKeyStore); ok {
		return a.connectSE(se, srv, account, certPath, kh, krl, extra, printOnly)
	}
	args, err := agent.SSHArgs(agent.SSHParams{Server: srv, Account: account, KeyPath: a.ks.UserKeyPath(), CertPath: certPath, KnownHosts: kh, CAHostPattern: a.caHostPattern(), RevokedHostKeys: krl, Extra: extra})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.errw, "Kết nối %s@%s %s (%s:%d)\n", account, agent.Clean(srv.Name), agent.EnvTag(srv.Env, a.interactive()), srv.Hostname, srv.Port)
	if printOnly {
		fmt.Fprintln(a.out, agent.DisplayCommand("ssh", args))
		return nil
	}
	prog, err := a.findSSH()
	if err != nil {
		return err
	}
	return a.execSSH(prog, args)
}

// printAgentSock stands in for the temporary agent socket in `--print` output:
// the real socket only exists while ssh runs.
const printAgentSock = "/tmp/sshtrust-agent/a"

// connectSE runs ssh for a Secure Enclave key. The key cannot be read from a
// file, so ssh runs as a child while an in-process ssh-agent serves the
// certificate and signs through the Secure Enclave (every connection asks the
// user for Touch ID or the login password).
func (a *app) connectSE(se *agent.SecureEnclaveKeyStore, srv api.MyServer, account, certPath, kh, krl string, extra []string, printOnly bool) error {
	signer, _, err := se.UserKey()
	if err != nil {
		return err
	}
	cert, err := agent.ReadCert(certPath)
	if err != nil {
		return fmt.Errorf("không đọc được chứng chỉ: %w", err)
	}
	if !agent.CertCovers(cert, signer.PublicKey(), api.ServerPrincipal(srv.Name, account), a.now(), 0) {
		return errors.New("chứng chỉ không khớp khóa Secure Enclave hiện tại — chạy `sshtrust ssh` lại để xin chứng chỉ mới")
	}
	params := func(sock string) agent.SSHParams {
		return agent.SSHParams{Server: srv, Account: account, CertPath: certPath, AgentSock: sock, KnownHosts: kh, CAHostPattern: a.caHostPattern(), RevokedHostKeys: krl, Extra: extra}
	}
	fmt.Fprintf(a.errw, "Kết nối %s@%s %s (%s:%d)\n", account, agent.Clean(srv.Name), agent.EnvTag(srv.Env, a.interactive()), srv.Hostname, srv.Port)
	if printOnly {
		args, err := agent.SSHArgs(params(printAgentSock))
		if err != nil {
			return err
		}
		fmt.Fprintln(a.out, agent.DisplayCommand("ssh", args))
		fmt.Fprintln(a.errw, "Lưu ý: khóa Secure Enclave cần agent tạm do sshtrust mở nên lệnh trên chỉ để tham khảo; chạy không có --print để kết nối.")
		return nil
	}
	prog, err := a.findSSH()
	if err != nil {
		return err
	}
	fmt.Fprintln(a.errw, "Khóa Secure Enclave: sẽ hỏi Touch ID hoặc mật khẩu để ký phiên SSH.")
	code, err := a.runSSHAgent(agent.SEAgentRun{
		SSHPath: prog, Cert: cert, Signer: signer,
		BuildArgs: func(sock string) ([]string, error) { return agent.SSHArgs(params(sock)) },
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return errExit(code)
	}
	return nil
}

// ensureCert guarantees certs/<server>__<account>-cert.pub holds a certificate
// for the current key with exactly the principal <server>:<account> and at
// least agent.MinCertLife left; otherwise it asks the CA for a new one. With
// force the certificate is asked for even when a valid one exists (the Host CA
// is only learned from a sign, R4-01).
//
// It returns the Host CA the CA answered with ("" when none, or when nothing was
// signed). A failure to store the Host CA is fatal with force, a warning
// otherwise.
func (a *app) ensureCert(ctx context.Context, srv api.MyServer, account string, force bool) (string, error) {
	principal := api.ServerPrincipal(srv.Name, account)
	signer, _, err := a.ks.UserKey()
	if err != nil {
		return "", err
	}
	// A certificate from another CA (the ca_url changed) is not reused, though it
	// may still cover the principal (R5-02).
	if c, err := agent.ReadCert(agent.ServerCertPath(a.dir, srv.Name, account)); !force && err == nil &&
		agent.CertCovers(c, signer.PublicKey(), principal, a.now(), agent.MinCertLife) && a.signedByRecordedCA(c) {
		return "", nil
	}
	if a.cfg.DeviceID == "" {
		return "", errors.New("thiết bị chưa đăng ký — chạy `sshtrust enroll`")
	}
	for _, ac := range srv.Accounts {
		if ac.Account == account && ac.Sensitive {
			fmt.Fprintln(a.errw, "Lưu ý: account này cần xác thực MFA; nếu CA từ chối, chạy `sshtrust login` và hoàn tất MFA.")
		}
	}
	resp, cert, _, err := a.signRetry(ctx, []string{principal})
	if err != nil {
		return "", err
	}
	if !hasPrincipal(cert, principal) {
		return "", fmt.Errorf("CA không cấp principal %s (chỉ cấp: %v) — quyền có thể vừa thay đổi, hoặc server prod chỉ cấp cho thiết bị được CA công nhận khóa phần cứng (khóa phần mềm, hay Secure Enclave chưa được quản trị viên xác nhận, không được cấp); chạy `sshtrust servers --refresh`", agent.Clean(principal), cleanAll(cert.ValidPrincipals))
	}
	if err := agent.StoreServerCerts(a.dir, cert); err != nil {
		return "", fmt.Errorf("không lưu được chứng chỉ: %w", err)
	}
	if _, serr := a.syncKnownHosts(a.errw, resp.HostCA, cert); serr != nil {
		if force {
			return "", fmt.Errorf("không lưu được Host CA: %w", serr)
		}
		fmt.Fprintf(a.errw, "cảnh báo: không lưu được Host CA: %s\n", agent.Clean(serr.Error())) // best effort: the caller checks again
	}
	fmt.Fprintf(a.errw, "Đã xin chứng chỉ %s, hết hạn %s\n", agent.Clean(principal), resp.ValidUntil.Local().Format("15:04:05 02/01"))
	return resp.HostCA, nil
}

func hasPrincipal(c *ssh.Certificate, p string) bool {
	for _, v := range c.ValidPrincipals {
		if v == p {
			return true
		}
	}
	return false
}

// signRetry requests a certificate. A 409 (access changed while issuing) is
// retried once; an expired/rejected session offers a login on a terminal and
// retries once more. It returns the token used.
func (a *app) signRetry(ctx context.Context, principals []string) (*api.SignResponse, *ssh.Certificate, string, error) {
	tok, err := a.tokenInteractive(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	conflictRetried, loginRetried := false, false
	for {
		resp, cert, err := a.sign(ctx, tok, principals)
		if err == nil {
			return resp, cert, tok, nil
		}
		var he *agent.HTTPError
		switch {
		case errors.As(err, &he) && he.Status == 409 && !conflictRetried:
			conflictRetried = true
			continue
		case errors.Is(err, agent.ErrLoginRequired) && !loginRetried && a.interactive():
			loginRetried = true
			if rerr := a.relogin(ctx, err); rerr != nil {
				return nil, nil, "", rerr
			}
			if tok, err = a.token(ctx); err != nil {
				return nil, nil, "", err
			}
			continue
		}
		return nil, nil, "", err
	}
}
