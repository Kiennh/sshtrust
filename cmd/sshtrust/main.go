// sshtrust: desktop client (Windows, macOS, Linux).
//
// Dùng hằng ngày (không cần nhớ tên server hay lệnh):
//
//	sshtrust connect               chọn server từ danh sách (↑/↓, gõ để lọc, Enter) rồi SSH
//	sshtrust ssh [account@]server  SSH theo tên (khớp chính xác > tiền tố > chứa); tự xin chứng chỉ
//	sshtrust servers [lọc]         bảng server bạn được vào (--json, --refresh)
//	sshtrust sync-config           sinh ~/.sshtrust/ssh_config để `ssh <server>` thuần OpenSSH chạy được
//	sshtrust completion <shell>    script autocomplete bash|zsh|fish|powershell (xem `sshtrust completion --help`)
//	sshtrust log                   nhật ký của chính bạn (--limit, --since)
//
// Thiết lập một lần:
//
//	sshtrust login [--device]      đăng nhập Keycloak
//	sshtrust enroll [--name N]     đăng ký thiết bị này (chờ quản trị viên duyệt)
//
// Khác:
//
//	sshtrust cert [-s server[:account]]... [-p principal]...   xin chứng chỉ và nạp vào ssh-agent
//	sshtrust status                xem thiết bị, chứng chỉ, số server truy cập được
//	sshtrust unenroll [--yes] [--local]            thu hồi thiết bị ở CA rồi xóa khóa/chứng chỉ cục bộ
//	sshtrust logout [--local] [--forget-device]   --forget-device xóa luôn khóa (kể cả Secure Enclave) và device_id
//
// Quản trị (thiết bị, server, grant, audit) chỉ làm trên admin portal; CLI không còn lệnh `admin`.
//
// Cấu hình: chỉ cần ca_url (~/.sshtrust/config.json hoặc SSHTRUST_CA_URL). issuer, client_id, host_pattern
// được lấy từ CA (GET /v1/client-config, cache ở ~/.sshtrust/discovery.json 12 giờ; `sshtrust login` luôn lấy mới).
// Giá trị đặt tường minh (config.json hoặc SSHTRUST_ISSUER / SSHTRUST_CLIENT_ID / SSHTRUST_HOST_PATTERN) luôn thắng
// giá trị của CA; CA cũ không có endpoint này thì phải đặt issuer. Giá trị từ CA phải qua kiểm tra (issuer https, hoặc http
// với localhost; client_id và host_pattern đúng mẫu); giá trị tường minh cũng được kiểm tra nhưng issuer http chỉ bị cảnh báo.
// Biến SSHTRUST_ISSUER / CLIENT_ID / HOST_PATTERN chỉ có hiệu lực trong tiến trình, không bao giờ ghi vào config.json.
// Khi CA lỗi tạm thời (mạng, 5xx) bản cache cũ được dùng tối đa 7 ngày; CA cũ (404) hoặc phản hồi bị từ chối thì không.
// Token đăng nhập gắn với issuer + client_id đã cấp nó: issuer đổi thì token bị xóa và phải `sshtrust login` lại.
// Thư mục trạng thái đổi bằng SSHTRUST_HOME; SSHTRUST_KEY_PROTECTION=software tắt khóa Secure Enclave lúc enroll (macOS);
// SSHTRUST_SE_HELPER trỏ tới sshtrust-se ở chỗ khác (mặc định: cạnh sshtrust). Danh sách server được cache ở ~/.sshtrust/servers.json (0600).
// Chứng chỉ theo từng <server>:<account> nằm ở ~/.sshtrust/certs/.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// clientConfig is config.json as the user wrote it. Issuer, ClientID and
// HostPattern hold ONLY explicit values (empty = not set): defaults and what
// the CA publishes are resolved at run time (see app.ensureConfig) and are
// never written back, so they cannot turn into permanent overrides.
type clientConfig struct {
	CAURL       string `json:"ca_url"`
	Issuer      string `json:"issuer,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
	HostPattern string `json:"host_pattern,omitempty"` // for @cert-authority, e.g. "*.evg.internal"
	DeviceID    string `json:"device_id,omitempty"`
	// KeyProtection is the key type the device was enrolled with (software,
	// secure_enclave). Empty in state written by older versions means software.
	// It never changes for an enrolled device: the device key is its identity.
	KeyProtection string `json:"key_protection,omitempty"`

	// Where the explicit values came from (set by readConfig; not serialized).
	// An environment value is a per-process override: saveConfig must not turn
	// it into a permanent one, so it writes back the value found in the file.
	env  explicitSource
	file struct{ issuer, clientID, hostPattern string }
}

// explicitSource marks the explicit values that came from SSHTRUST_* variables.
type explicitSource struct{ issuer, clientID, hostPattern bool }

var version = "dev"

const (
	defaultClientID    = "sshtrust-client"
	defaultHostPattern = "*"
)

const progName = "sshtrust"

// app carries the dependencies of every command; tests replace the function
// fields (TTY, picker, process exec, token source, CA signing).
type app struct {
	dir   string
	cfg   *clientConfig
	login *agent.Login
	ks    agent.DesktopKeyStore
	ca    *agent.CAClient

	out, errw io.Writer
	in        *bufio.Reader
	now       func() time.Time

	token       func(ctx context.Context) (string, error)
	interactive func() bool
	pick        func(title string, items []agent.PickItem, query string) (int, error)
	execSSH     func(path string, args []string) error
	findSSH     func() (string, error)
	// runSSHAgent runs ssh as a child behind the in-process agent (Secure
	// Enclave keys, which ssh cannot read from a file) and returns its status.
	runSSHAgent func(run agent.SEAgentRun) (int, error)
	// chooseKS picks the key type of a device that is not enrolled yet.
	chooseKS func(ctx context.Context) (agent.DesktopKeyStore, error)
	sign     func(ctx context.Context, token string, principals []string) (*api.SignResponse, *ssh.Certificate, error)

	// Client config discovery (explicit config > CA > default), resolved lazily
	// so that commands that need no issuer work offline.
	discoverer *agent.Discoverer
	discDone   bool
	disc       *agent.ClientDiscovery
	discErr    error
	hostPat    string // effective host pattern once resolved ("" = not yet)
	warnedHTTP bool   // the insecure explicit issuer was already reported
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// errExit asks for a silent exit with this status (ssh's own exit code when it
// ran as a child).
type errExit int

func (e errExit) Error() string { return fmt.Sprintf("ssh kết thúc với mã %d", int(e)) }

// enrolledProtection is the key type to open for the current state: only an
// enrolled device has one recorded (software when the field is absent).
func enrolledProtection(cfg *clientConfig) string {
	if cfg.DeviceID == "" {
		return ""
	}
	return cfg.KeyProtection
}

// errUsage marks a command-line mistake: exit code 2.
type errUsage struct{ msg string }

func (e errUsage) Error() string { return e.msg }

func newApp(dir string, cfg *clientConfig, out, errw io.Writer) *app {
	login := &agent.Login{Issuer: cfg.Issuer, ClientID: firstNonEmpty(cfg.ClientID, defaultClientID), Dir: dir, Store: agent.DefaultTokenStore(dir),
		IssuerFromCA: cfg.Issuer == "", ClientIDFallback: cfg.ClientID == "",
		Out: func(f string, a ...any) { fmt.Fprintf(out, f, a...) }}
	a := &app{
		dir: dir, cfg: cfg, login: login,
		ks:  agent.KeyStoreFor(dir, enrolledProtection(cfg)),
		ca:  &agent.CAClient{BaseURL: strings.TrimRight(cfg.CAURL, "/")},
		out: out, errw: errw, in: bufio.NewReader(os.Stdin), now: time.Now,
		interactive: agent.IsInteractive,
		hostPat:     cfg.HostPattern,
		pick:        agent.PickInteractive,
		execSSH:     execProgram,
		findSSH:     agent.FindSSH,
		runSSHAgent: agent.RunSSHWithSEAgent,
	}
	a.chooseKS = func(ctx context.Context) (agent.DesktopKeyStore, error) {
		return agent.ChooseEnrollKeyStore(ctx, dir, func(msg string) { fmt.Fprintln(a.errw, msg) })
	}
	a.discoverer = &agent.Discoverer{Dir: dir, CAURL: strings.TrimRight(cfg.CAURL, "/"),
		Now:  func() time.Time { return a.now() },
		Warn: func(msg string) { fmt.Fprintln(a.errw, msg) }}
	a.token = func(ctx context.Context) (string, error) {
		if err := a.ensureConfig(ctx, false); err != nil {
			return "", err
		}
		return login.Token(ctx)
	}
	a.sign = func(ctx context.Context, token string, principals []string) (*api.SignResponse, *ssh.Certificate, error) {
		return a.ca.Sign(ctx, token, a.ks, a.cfg.DeviceID, principals)
	}
	return a
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// ensureConfig resolves issuer, client_id and host_pattern: a value the user
// set explicitly wins over the CA's (GET /v1/client-config), which wins over the
// default. The CA is asked only when something is not set explicitly, through
// the 12h cache (force, used by `login`, skips the TTL). It fails only when the
// issuer ends up unknown, because that is the one value without a default: a
// CA that is down or too old is no problem for a user who set the issuer.
func (a *app) ensureConfig(ctx context.Context, force bool) error {
	if a.cfg.Issuer != "" && !a.warnedHTTP && agent.IssuerIsInsecure(a.cfg.Issuer) {
		// Explicit values are never blocked (dev stacks use http://keycloak:8080),
		// but the user should know the password travels unencrypted.
		a.warnedHTTP = true
		fmt.Fprintf(a.errw, "cảnh báo: issuer %s dùng http không mã hóa (không phải localhost): mật khẩu và token có thể bị nghe lén; chỉ nên dùng cho môi trường dev\n", a.cfg.Issuer)
	}
	if a.cfg.Issuer != "" && a.cfg.ClientID != "" && a.cfg.HostPattern != "" {
		return nil
	}
	if !a.discDone || force {
		a.disc, a.discErr = a.discoverer.Get(ctx, force)
		a.discDone = true
		a.apply()
	}
	if a.login.Issuer == "" {
		return a.missingIssuerError()
	}
	return nil
}

// apply recomputes the effective values from cfg (explicit) and a.disc.
func (a *app) apply() {
	var d agent.ClientDiscovery
	if a.disc != nil {
		d = *a.disc
	}
	a.login.Issuer = firstNonEmpty(a.cfg.Issuer, d.Issuer)
	a.login.ClientID = firstNonEmpty(a.cfg.ClientID, d.ClientID, defaultClientID)
	// Tell Login where the values came from: a token without a recorded issuer
	// is only sent to an issuer the user configured, and a defaulted client_id
	// is not held against the client the token was issued to.
	a.login.IssuerFromCA = a.cfg.Issuer == ""
	a.login.ClientIDFallback = a.cfg.ClientID == "" && d.ClientID == ""
	a.hostPat = firstNonEmpty(a.cfg.HostPattern, d.HostPattern, defaultHostPattern)
}

func (a *app) missingIssuerError() error {
	hint := fmt.Sprintf("đặt issuer trong %s hoặc SSHTRUST_ISSUER", filepath.Join(a.dir, "config.json"))
	err := a.discErr
	if err == nil {
		err = errors.New("CA không công bố issuer")
	}
	return fmt.Errorf("không lấy được cấu hình từ CA %s: %v, %s", a.cfg.CAURL, err, hint)
}

// hostPattern is the effective host_pattern for known_hosts. It never touches
// the network: explicit > what was resolved or cached > "*".
func (a *app) hostPattern() string {
	if a.cfg.HostPattern != "" {
		return a.cfg.HostPattern
	}
	if !a.discDone {
		if d := a.discoverer.Cached(); d != nil && d.HostPattern != "" {
			return d.HostPattern
		}
	}
	return firstNonEmpty(a.hostPat, defaultHostPattern)
}

func run(ctx context.Context, args []string, out, errw io.Writer) int {
	root := commandTree()
	if len(args) == 0 {
		fmt.Fprint(errw, topHelp(root))
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help", "-help":
		fmt.Fprint(out, topHelp(root))
		return 0
	}
	if args[0] == "admin" {
		// Removed: the CA no longer accepts CLI tokens on /v1/admin/*.
		fmt.Fprintf(errw, "lệnh admin đã bỏ; dùng admin portal\n(xem `%s --help` cho các lệnh còn lại)\n", progName)
		return 2
	}
	spec, path, rest, ok := agent.Resolve(root, args)
	if !ok {
		fmt.Fprintf(errw, "lệnh không hợp lệ: %s\n\n%s", agent.Clean(args[0]), topHelp(root))
		return 2
	}
	dir := stateDir()

	// Commands that must work without configuration and never fail loudly.
	switch strings.Join(path, " ") {
	case "version":
		fmt.Fprintln(out, version)
		return 0
	case "__complete":
		runComplete(dir, rest, out)
		return 0
	}
	p, err := agent.ParseArgs(spec, rest)
	if err != nil {
		fmt.Fprintf(errw, "lỗi: %v\n(xem `%s %s --help`)\n", err, progName, strings.Join(path, " "))
		return 2
	}
	if p.Help || (len(spec.Subs) > 0 && !hasHandler(path)) {
		w := out
		code := 0
		if !p.Help {
			w, code = errw, 2
		}
		fmt.Fprint(w, agent.HelpText(progName, spec, path))
		return code
	}
	if strings.Join(path, " ") == "completion" {
		err = cmdCompletion(out, p)
	} else {
		cfg, cerr := loadConfig(dir)
		if cerr != nil {
			fmt.Fprintln(errw, cerr)
			return 2
		}
		a := newApp(dir, cfg, out, errw)
		err = a.dispatch(ctx, path, p)
	}
	return report(errw, err)
}

// report prints err in Vietnamese and maps it to an exit code.
func report(errw io.Writer, err error) int {
	var eu errUsage
	var ex errExit
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ex):
		return int(ex)
	case errors.Is(err, agent.ErrCancelled):
		fmt.Fprintln(errw, "Đã hủy.")
		return 130
	case errors.As(err, &eu):
		fmt.Fprintln(errw, "lỗi:", eu.msg)
		return 2
	}
	fmt.Fprintln(errw, "lỗi:", agent.Explain(err))
	return 1
}

// hasHandler tells commands with subcommands that also run by themselves from
// pure groups (which only print help). No such group exists at the moment, so
// every resolved command has a handler.
func hasHandler(path []string) bool { return len(path) > 0 }

func topHelp(root *agent.CmdSpec) string {
	r := *root
	r.Desc = "SSH bằng chứng chỉ ngắn hạn: không cần nhớ lệnh hay tên server."
	r.Long = `Bắt đầu: sshtrust login  →  sshtrust enroll  →  (quản trị viên duyệt)  →  sshtrust connect
Chi tiết từng lệnh: sshtrust <lệnh> --help`
	return agent.HelpText(progName, &r, nil)
}

func (a *app) dispatch(ctx context.Context, path []string, p *agent.Parsed) error {
	switch strings.Join(path, " ") {
	case "login":
		return a.cmdLogin(ctx, p.Bool("device"))
	case "enroll":
		host, _ := os.Hostname()
		name := p.Str("name")
		if name == "" {
			name = host
		}
		return a.cmdEnroll(ctx, name, p.Bool("json"))
	case "cert":
		return a.cmdCert(ctx, p)
	case "status":
		if p.Bool("json") {
			return a.cmdStatusJSON(ctx)
		}
		return a.cmdStatus(ctx)
	case "logout":
		local := p.Bool("local")
		if !local {
			// The Keycloak session can only be ended when the issuer is known;
			// without it (no cache, CA unreachable) fall back to a local logout.
			if err := a.ensureConfig(ctx, false); err != nil {
				fmt.Fprintf(a.errw, "cảnh báo: %v\nchỉ đăng xuất cục bộ (không kết thúc phiên Keycloak).\n", err)
				local = true
			}
		}
		if err := a.login.Logout(ctx, local); err != nil {
			return err
		}
		agent.RemoveCaches(a.dir)
		fmt.Fprintln(a.out, "Đã đăng xuất.")
		if p.Bool("forget-device") {
			return a.forgetDevice(ctx, false)
		}
		return nil
	case "unenroll":
		return a.cmdUnenroll(ctx, p)
	case "servers":
		return a.cmdServers(ctx, p)
	case "ssh", "connect":
		return a.cmdSSH(ctx, path[0], p)
	case "sync-config":
		return a.cmdSyncConfig(ctx, p)
	case "log":
		return a.cmdLog(ctx, p)
	case "__refresh":
		a.cmdRefresh()
		return nil
	}
	return fmt.Errorf("lệnh chưa được cài đặt: %s", strings.Join(path, " "))
}

// ---- basic commands (login, enroll, cert, status) ----

func (a *app) cmdLogin(ctx context.Context, device bool) error {
	var tok *oauth2.Token
	var err error
	// Login always asks the CA again: this is where a changed issuer is picked up.
	if err := a.ensureConfig(ctx, true); err != nil {
		return err
	}
	if device {
		tok, err = a.login.Device(ctx)
	} else {
		tok, err = a.login.Browser(ctx)
	}
	if err == nil {
		err = a.login.Save(tok)
	}
	if err != nil {
		return err
	}
	// The cache describes one user; a new login may be someone else.
	agent.RemoveCaches(a.dir)
	fmt.Fprintln(a.out, "Đăng nhập thành công.")
	a.refreshServersQuiet(ctx)
	return nil
}

func (a *app) cmdEnroll(ctx context.Context, name string, asJSON bool) error {
	tok, err := a.token(ctx)
	if err != nil {
		return err
	}
	if a.cfg.DeviceID == "" {
		// Not enrolled yet: the key type is chosen now and then kept. An
		// enrolled device keeps the type it was enrolled with.
		if a.ks, err = a.chooseKS(ctx); err != nil {
			return err
		}
	}
	d, err := a.ca.Enroll(ctx, tok, a.ks, name)
	if err != nil {
		return err
	}
	a.cfg.DeviceID = d.ID
	a.cfg.KeyProtection = a.ks.Protection()
	if err := saveConfig(a.dir, a.cfg); err != nil {
		return err
	}
	if asJSON {
		// Machine-readable: the GUI wraps this CLI. Refresh the server cache
		// first (it may now include device-only grants), then print the device.
		a.refreshServersQuietWith(ctx, tok)
		return writeJSON(a.out, d)
	}
	fmt.Fprintf(a.out, "Đã đăng ký thiết bị %s (%s), trạng thái: %s\n", d.Name, d.ID, d.Status)
	if a.cfg.KeyProtection == agent.ProtectionSecureEnclave {
		fmt.Fprintln(a.out, "Khóa thiết bị nằm trong Secure Enclave (không xuất được) và cũng là khóa của chứng chỉ SSH; mỗi lần xin chứng chỉ hoặc kết nối SSH sẽ hỏi Touch ID/mật khẩu.")
		fmt.Fprintln(a.out, "CA chỉ công nhận khóa phần cứng (và cấp server prod) sau khi quản trị viên xác nhận thủ công thiết bị trên admin portal hoặc khi có attestation thật; trước đó thiết bị bị xử lý như khóa phần mềm.")
	}
	if d.Status == "pending" {
		fmt.Fprintln(a.out, "Chờ quản trị viên duyệt trước khi xin chứng chỉ.")
	}
	// The cached list was fetched without this device: it may lack servers
	// granted to the device itself.
	a.refreshServersQuietWith(ctx, tok)
	return nil
}

func (a *app) cmdCert(ctx context.Context, p *agent.Parsed) error {
	if a.cfg.DeviceID == "" {
		return errors.New("thiết bị chưa đăng ký — chạy `sshtrust enroll`")
	}
	principals := append([]string(nil), p.List("principal")...)
	if specs := p.List("server"); len(specs) > 0 {
		servers, err := a.loadServers(ctx, false)
		if err != nil {
			return err
		}
		ps, err := principalsFor(servers, specs, a.now())
		if err != nil {
			return err
		}
		principals = append(principals, ps...)
	}
	resp, cert, tok, err := a.signRetry(ctx, principals)
	if err != nil {
		return err
	}
	_, raw, err := a.ks.UserKey()
	if err != nil {
		return err
	}
	loaded, err := agent.InstallCert(a.ks.UserKeyPath(), raw, cert)
	untrustedAgent := errors.Is(err, agent.ErrUntrustedAgent)
	if untrustedAgent {
		// The cert file is already on disk; only the agent load was refused.
		fmt.Fprintf(a.errw, "cảnh báo: %v\n%s\n", err, agent.UntrustedAgentHint(a.ks.UserKeyPath()))
		loaded, err = false, nil
	}
	if err != nil {
		return err
	}
	if err := agent.StoreServerCerts(a.dir, cert); err != nil {
		fmt.Fprintf(a.errw, "cảnh báo: không lưu được chứng chỉ theo server: %v\n", err)
	}
	fmt.Fprintf(a.out, "Chứng chỉ %s, principals %v, hết hạn %s\n", cert.KeyId, resp.Principals, resp.ValidUntil.Local().Format(time.DateTime))
	if loaded {
		fmt.Fprintln(a.out, "Đã nạp vào ssh-agent.")
	} else if raw == nil {
		fmt.Fprintln(a.out, "Khóa Secure Enclave không nạp được vào ssh-agent của hệ thống; dùng `sshtrust ssh <server>` (sshtrust tự mở agent tạm).")
	} else if !untrustedAgent { // the warning above already explained `ssh -i`
		fmt.Fprintf(a.out, "Dùng: ssh -i %s user@host\n", a.ks.UserKeyPath())
	}
	if kh, _ := agent.WriteKnownHosts(a.dir, a.hostPattern(), resp.HostCA); kh != "" {
		fmt.Fprintf(a.out, "Host CA lưu tại %s — thêm `UserKnownHostsFile ~/.ssh/known_hosts %s` vào ~/.ssh/config\n", kh, kh)
	}
	fmt.Fprintln(a.out, "Mẹo: `sshtrust ssh <server>` hoặc `sshtrust connect` tự xin chứng chỉ và kết nối.")
	a.refreshServersQuietWith(ctx, tok)
	return nil
}

func (a *app) cmdStatus(ctx context.Context) error {
	issuer := a.login.Issuer
	if issuer == "" {
		if d := a.discoverer.Cached(); d != nil {
			issuer = d.Issuer
		}
	}
	fmt.Fprintf(a.out, "CA: %s\nKeycloak: %s\nThiết bị: %s\n", a.cfg.CAURL, firstNonEmpty(issuer, "(chưa xác định)"), orNone(a.cfg.DeviceID))
	if a.cfg.DeviceID != "" {
		fmt.Fprintf(a.out, "Loại khóa: %s\n", a.ks.Protection())
	}
	if c, err := agent.ReadCert(a.ks.UserKeyPath() + "-cert.pub"); err == nil {
		until := time.Unix(int64(c.ValidBefore), 0)
		state := "còn hạn"
		if a.now().After(until) {
			state = "HẾT HẠN"
		}
		fmt.Fprintf(a.out, "Chứng chỉ: %s %v, %s đến %s\n", c.KeyId, c.ValidPrincipals, state, until.Local().Format(time.DateTime))
	}
	tok, err := a.token(ctx)
	if err != nil {
		fmt.Fprintln(a.out, err)
		return nil
	}
	ds, err := a.ca.Devices(ctx, tok)
	if err != nil {
		return err
	}
	for _, d := range ds {
		line := fmt.Sprintf("  - %s  %-8s %-10s %-9s %s", d.ID, d.Platform, d.KeyProtection, d.Status, d.Name)
		if l := attestationLabel(d); l != "" {
			line += "  [" + l + "]"
		}
		fmt.Fprintln(a.out, line)
	}
	if servers, err := a.fetchServers(ctx, tok, true); err == nil {
		a.saveServers(servers)
		fmt.Fprintf(a.out, "Server truy cập được: %d (xem `sshtrust servers`)\n", len(servers))
	}
	return nil
}

// statusJSON is the output of `status --json`, consumed by the macOS app.
// Fields are stable: add, never rename.
type statusJSON struct {
	CAURL         string               `json:"ca_url"`
	Issuer        string               `json:"issuer"`
	DeviceID      string               `json:"device_id"`
	KeyProtection string               `json:"key_protection"`
	LoggedIn      bool                 `json:"logged_in"`
	Cert          *statusCertJSON      `json:"cert,omitempty"`
	Devices       []api.DeviceResponse `json:"devices"`
}

type statusCertJSON struct {
	KeyID      string    `json:"key_id"`
	Principals []string  `json:"principals"`
	ValidUntil time.Time `json:"valid_until"`
	Expired    bool      `json:"expired"`
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// cmdStatusJSON never prompts: an expired or missing login is reported as
// logged_in=false with exit 0, so the GUI can poll it. Other CA errors are
// returned (exit 1) and the GUI keeps its previous state.
func (a *app) cmdStatusJSON(ctx context.Context) error {
	// Resolve the issuer for the output; failure is reported by a.token below.
	_ = a.ensureConfig(ctx, false)
	st := statusJSON{CAURL: a.cfg.CAURL, Issuer: a.login.Issuer, DeviceID: a.cfg.DeviceID, Devices: []api.DeviceResponse{}}
	if a.cfg.DeviceID != "" {
		st.KeyProtection = a.ks.Protection()
	}
	if c, err := agent.ReadCert(a.ks.UserKeyPath() + "-cert.pub"); err == nil {
		until := time.Unix(int64(c.ValidBefore), 0)
		st.Cert = &statusCertJSON{KeyID: c.KeyId, Principals: c.ValidPrincipals, ValidUntil: until, Expired: a.now().After(until)}
	}
	tok, err := a.token(ctx)
	if err != nil {
		if errors.Is(err, agent.ErrLoginRequired) {
			return writeJSON(a.out, st)
		}
		return err
	}
	ds, err := a.ca.Devices(ctx, tok)
	if err != nil {
		return err
	}
	st.LoggedIn = true
	if ds != nil {
		st.Devices = ds
	}
	return writeJSON(a.out, st)
}

// ---- config ----

func stateDir() string {
	if d := os.Getenv("SSHTRUST_HOME"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".sshtrust")
}

// readConfig loads config.json plus environment overrides without validating.
// Only explicit values are returned (no defaults): see clientConfig. It also
// records which values came from the environment (see saveConfig).
func readConfig(dir string) *clientConfig {
	cfg := &clientConfig{}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		_ = json.Unmarshal(b, cfg)
	}
	cfg.file.issuer, cfg.file.clientID, cfg.file.hostPattern = cfg.Issuer, cfg.ClientID, cfg.HostPattern
	if v := os.Getenv("SSHTRUST_CA_URL"); v != "" {
		cfg.CAURL = v
	}
	if v := os.Getenv("SSHTRUST_ISSUER"); v != "" {
		cfg.Issuer, cfg.env.issuer = v, true
	}
	if v := os.Getenv("SSHTRUST_CLIENT_ID"); v != "" {
		cfg.ClientID, cfg.env.clientID = v, true
	}
	if v := os.Getenv("SSHTRUST_HOST_PATTERN"); v != "" {
		cfg.HostPattern, cfg.env.hostPattern = v, true
	}
	return cfg
}

// validateExplicit checks the explicit issuer, client_id and host_pattern with
// the same validators as the CA's answer, before they are used or written to
// known_hosts. An issuer over plain http is not an error here (only a warning,
// see ensureConfig): dev stacks may legitimately use it.
func (c *clientConfig) validateExplicit() error {
	src := func(fromEnv bool, env, key string) string {
		if fromEnv {
			return env
		}
		return key + " trong config.json"
	}
	if c.Issuer != "" {
		if err := agent.ValidateIssuer(c.Issuer); err != nil {
			return fmt.Errorf("cấu hình không hợp lệ (%s): %v", src(c.env.issuer, "SSHTRUST_ISSUER", "issuer"), err)
		}
	}
	if c.ClientID != "" {
		if err := agent.ValidateClientID(c.ClientID); err != nil {
			return fmt.Errorf("cấu hình không hợp lệ (%s): %v", src(c.env.clientID, "SSHTRUST_CLIENT_ID", "client_id"), err)
		}
	}
	if c.HostPattern != "" {
		if err := agent.ValidateHostPattern(c.HostPattern); err != nil {
			return fmt.Errorf("cấu hình không hợp lệ (%s): %v", src(c.env.hostPattern, "SSHTRUST_HOST_PATTERN", "host_pattern"), err)
		}
	}
	return nil
}

func loadConfig(dir string) (*clientConfig, error) {
	cfg := readConfig(dir)
	if cfg.CAURL == "" {
		return nil, fmt.Errorf("Thiếu cấu hình: đặt ca_url trong %s (hoặc biến SSHTRUST_CA_URL); issuer và các thông số khác sẽ tự lấy từ CA", filepath.Join(dir, "config.json"))
	}
	if err := cfg.validateExplicit(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// saveConfig writes config.json. issuer, client_id and host_pattern that came
// from SSHTRUST_ISSUER / SSHTRUST_CLIENT_ID / SSHTRUST_HOST_PATTERN are not
// persisted (the value found in the file is kept), so a one-off environment
// override cannot silently become permanent and win over the CA forever.
//
// (ca_url from SSHTRUST_CA_URL is still written, as before.)
func saveConfig(dir string, cfg *clientConfig) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	out := *cfg
	if cfg.env.issuer {
		out.Issuer = cfg.file.issuer
	}
	if cfg.env.clientID {
		out.ClientID = cfg.file.clientID
	}
	if cfg.env.hostPattern {
		out.HostPattern = cfg.file.hostPattern
	}
	b, _ := json.MarshalIndent(&out, "", "  ")
	return os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600)
}

// forgetDevice wipes this machine's device identity: the keys (for Secure
// Enclave through the helper's `delete`), the per-server certificates and the
// device_id/key_protection in config.json. revoked says the CA already revoked
// the device (unenroll); otherwise it stays registered at the CA until the
// owner or an admin revokes it, and enrolling again creates a new one.
func (a *app) forgetDevice(ctx context.Context, revoked bool) error {
	if a.cfg.DeviceID == "" && a.cfg.KeyProtection == "" {
		fmt.Fprintln(a.out, "Máy này chưa đăng ký thiết bị, không có khóa nào để xóa.")
		return nil
	}
	oldID := a.cfg.DeviceID
	if err := a.ks.Forget(ctx); err != nil {
		fmt.Fprintf(a.errw, "cảnh báo: không xóa hết được khóa: %v\n", err)
	}
	_ = os.RemoveAll(filepath.Join(a.dir, "certs"))
	a.cfg.DeviceID, a.cfg.KeyProtection = "", ""
	if err := saveConfig(a.dir, a.cfg); err != nil {
		return err
	}
	a.ks = agent.KeyStoreFor(a.dir, "")
	if revoked {
		fmt.Fprintln(a.out, "Đã thu hồi thiết bị trên CA và xóa khóa, chứng chỉ, thông tin thiết bị trên máy này. Chạy `sshtrust enroll` để đăng ký lại.")
		return nil
	}
	fmt.Fprintln(a.out, "Đã xóa khóa và thông tin thiết bị trên máy này (chưa thu hồi trên CA).")
	if oldID != "" {
		fmt.Fprintf(a.out, "Thiết bị %s vẫn còn trên CA: thu hồi nó trên admin portal (hoặc nhờ quản trị viên). Lần sau dùng `sshtrust unenroll` để thu hồi rồi xóa khóa trong một bước.\n", oldID)
	}
	fmt.Fprintln(a.out, "Chạy `sshtrust enroll` để đăng ký lại.")
	return nil
}

// attestationLabel says whether the CA recognises a non-software key as
// hardware-backed; empty for software keys, which have nothing to confirm.
// DeviceResponse.Attested is the EFFECTIVE value at the time of the answer
// (platform evidence, or an administrator's confirmation while the CA's
// policy.admin_attestation is on), so an admin confirmation with attested=false
// means the CA currently ignores it. A CA older than 0.5.0 sends no method:
// attested alone is then read as "confirmed".
func attestationLabel(d api.DeviceResponse) string {
	if d.KeyProtection == "" || d.KeyProtection == agent.ProtectionSoftware {
		return ""
	}
	switch {
	case d.Attested && d.AttestationMethod == api.AttestationAdmin:
		return "phần cứng: quản trị viên đã xác nhận"
	case d.Attested && d.AttestationMethod == api.AttestationPlatform:
		return "phần cứng: đã có attestation"
	case d.Attested:
		return "phần cứng: đã xác nhận"
	case d.AttestationMethod == api.AttestationAdmin:
		return "phần cứng: quản trị viên đã xác nhận nhưng CA đang tắt xác nhận thủ công, xử lý như khóa phần mềm"
	}
	return "phần cứng: chưa xác nhận, CA xử lý như khóa phần mềm"
}

func orNone(s string) string {
	if s == "" {
		return "(chưa đăng ký)"
	}
	return s
}
