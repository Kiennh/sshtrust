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
// Cấu hình: ~/.sshtrust/config.json (ca_url, issuer) hoặc SSHTRUST_CA_URL / SSHTRUST_ISSUER;
// thư mục trạng thái đổi bằng SSHTRUST_HOME; SSHTRUST_KEY_PROTECTION=software tắt khóa Secure Enclave lúc enroll (macOS);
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

type clientConfig struct {
	CAURL       string `json:"ca_url"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	HostPattern string `json:"host_pattern"` // for @cert-authority, e.g. "*.evg.internal"
	DeviceID    string `json:"device_id,omitempty"`
	// KeyProtection is the key type the device was enrolled with (software,
	// secure_enclave). Empty in state written by older versions means software.
	// It never changes for an enrolled device: the device key is its identity.
	KeyProtection string `json:"key_protection,omitempty"`
}

var version = "dev"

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
	login := &agent.Login{Issuer: cfg.Issuer, ClientID: cfg.ClientID, Dir: dir, Store: agent.DefaultTokenStore(dir),
		Out: func(f string, a ...any) { fmt.Fprintf(out, f, a...) }}
	a := &app{
		dir: dir, cfg: cfg, login: login,
		ks:  agent.KeyStoreFor(dir, enrolledProtection(cfg)),
		ca:  &agent.CAClient{BaseURL: strings.TrimRight(cfg.CAURL, "/")},
		out: out, errw: errw, in: bufio.NewReader(os.Stdin), now: time.Now,
		interactive: agent.IsInteractive,
		pick:        agent.PickInteractive,
		execSSH:     execProgram,
		findSSH:     agent.FindSSH,
		runSSHAgent: agent.RunSSHWithSEAgent,
	}
	a.chooseKS = func(ctx context.Context) (agent.DesktopKeyStore, error) {
		return agent.ChooseEnrollKeyStore(ctx, dir, func(msg string) { fmt.Fprintln(a.errw, msg) })
	}
	a.token = login.Token
	a.sign = func(ctx context.Context, token string, principals []string) (*api.SignResponse, *ssh.Certificate, error) {
		return a.ca.Sign(ctx, token, a.ks, a.cfg.DeviceID, principals)
	}
	return a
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
		if err := a.login.Logout(ctx, p.Bool("local")); err != nil {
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
	if kh, _ := agent.WriteKnownHosts(a.dir, a.cfg.HostPattern, resp.HostCA); kh != "" {
		fmt.Fprintf(a.out, "Host CA lưu tại %s — thêm `UserKnownHostsFile ~/.ssh/known_hosts %s` vào ~/.ssh/config\n", kh, kh)
	}
	fmt.Fprintln(a.out, "Mẹo: `sshtrust ssh <server>` hoặc `sshtrust connect` tự xin chứng chỉ và kết nối.")
	a.refreshServersQuietWith(ctx, tok)
	return nil
}

func (a *app) cmdStatus(ctx context.Context) error {
	fmt.Fprintf(a.out, "CA: %s\nKeycloak: %s\nThiết bị: %s\n", a.cfg.CAURL, a.cfg.Issuer, orNone(a.cfg.DeviceID))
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
	st := statusJSON{CAURL: a.cfg.CAURL, Issuer: a.cfg.Issuer, DeviceID: a.cfg.DeviceID, Devices: []api.DeviceResponse{}}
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
func readConfig(dir string) *clientConfig {
	cfg := &clientConfig{ClientID: "sshtrust-client", HostPattern: "*"}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		_ = json.Unmarshal(b, cfg)
	}
	if v := os.Getenv("SSHTRUST_CA_URL"); v != "" {
		cfg.CAURL = v
	}
	if v := os.Getenv("SSHTRUST_ISSUER"); v != "" {
		cfg.Issuer = v
	}
	return cfg
}

func loadConfig(dir string) (*clientConfig, error) {
	cfg := readConfig(dir)
	if cfg.CAURL == "" || cfg.Issuer == "" {
		return nil, fmt.Errorf("Thiếu cấu hình: tạo %s với ca_url và issuer (hoặc đặt SSHTRUST_CA_URL, SSHTRUST_ISSUER)", filepath.Join(dir, "config.json"))
	}
	return cfg, nil
}

func saveConfig(dir string, cfg *clientConfig) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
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
