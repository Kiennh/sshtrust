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
//	sshtrust ca add|list|remove|default   quản lý nhiều CA: mỗi CA là một profile, xem bên dưới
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
// Nhiều CA: mỗi CA là một profile (~/.sshtrust/profiles.json), có token, khóa thiết bị, chứng chỉ, cache
// và Host CA riêng trong ~/.sshtrust/profiles/<tên>/. Thêm bằng `sshtrust ca add <ca_url> [--name TÊN]`,
// xem bằng `sshtrust ca list`, đặt mặc định bằng `sshtrust ca default <tên>`, xóa bằng `sshtrust ca remove <tên>`.
// Lệnh làm việc với một CA (login, enroll, cert, status, unenroll, logout, log) chọn CA bằng cờ --ca <tên|url>
// hoặc biến SSHTRUST_CA, rồi đến SSHTRUST_CA_URL (chỉ chọn CA đã có trên máy; không tạo profile), rồi CA mặc định; có
// đúng một CA thì dùng nó. servers, connect, ssh gộp server của mọi CA (SSHTRUST_CA hoặc --ca thu hẹp về một CA) (cột CA; `ssh <server>` trùng tên ở
// nhiều CA cần --ca); sync-config ghi một ssh_config (~/.sshtrust/ssh_config) cho mọi CA. Hai CA có
// host_pattern chồng nhau bị từ chối khi ghi Host CA. Trạng thái một-CA cũ tự chuyển vào profile khi chạy lần đầu.
//
// Cấu hình của mỗi CA: chỉ cần ca_url (trong profiles.json và config.json của profile). issuer, client_id,
// host_pattern chỉ lấy từ CA (GET /v1/client-config, cache ở profiles/<tên>/discovery.json 12 giờ; `sshtrust login`
// luôn lấy mới). Không có cách nào đặt tay các giá trị này ở phía client. CA phải cho https (hoặc http với
// localhost) và các giá trị phải đúng mẫu. Khi CA lỗi tạm thời (mạng, 5xx) bản cache cũ được dùng tối đa 7 ngày;
// CA cũ (404) thì phải nâng cấp. Token đăng nhập gắn với issuer + client_id đã cấp nó: issuer đổi thì token bị xóa
// và phải `sshtrust login` lại. Các khóa issuer/client_id/host_pattern trong config.json và các biến SSHTRUST_ISSUER /
// SSHTRUST_CLIENT_ID / SSHTRUST_HOST_PATTERN của bản cũ bị bỏ qua.
// Thư mục trạng thái đổi bằng SSHTRUST_HOME; SSHTRUST_KEY_PROTECTION=software tắt khóa Secure Enclave lúc enroll (macOS);
// SSHTRUST_SE_HELPER trỏ tới sshtrust-se ở chỗ khác (mặc định: cạnh sshtrust). Danh sách server được cache ở
// profiles/<tên>/servers.json (0600). Chứng chỉ theo từng <server>:<account> nằm ở profiles/<tên>/certs/.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// clientConfig is config.json. The user sets only ca_url; device_id and
// key_protection are recorded by enroll. Keys written by older versions
// (issuer, client_id, host_pattern) are not part of it: they are ignored on
// read and dropped by the next write (see saveConfig).
type clientConfig struct {
	CAURL    string `json:"ca_url"`
	DeviceID string `json:"device_id,omitempty"`
	// KeyProtection is the key type the device was enrolled with (software,
	// secure_enclave). Empty in state written by older versions means software.
	// It never changes for an enrolled device: the device key is its identity.
	KeyProtection string `json:"key_protection,omitempty"`
	// legacyIssuer is the issuer key of config.json written by an older version,
	// read raw by readConfig only to check the token of that version against the
	// CA's answer (see apply). nil: the key is absent. Never used as configuration
	// and never written (unexported).
	legacyIssuer *string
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

	// The CA's client configuration (GET /v1/client-config), resolved lazily so
	// that commands that need no issuer work offline.
	discoverer *agent.Discoverer
	discDone   bool
	disc       *agent.ClientDiscovery // nil until resolved, or when it failed (see discErr)
	discErr    error
	// priorDisc is the cached answer as it was before this process asked the
	// CA (nil: none for this ca_url). See apply.
	priorDisc *agent.ClientDiscovery
	// legacyIssuer is the issuer an older config.json named (nil: none), taken
	// with priorDisc, before anything could rewrite config.json. See apply.
	legacyIssuer *string
	warnedEnv    bool // the retired variables were already reported
	// hostKRL keeps the Host CA KRL (RevokedHostKeys) of this ca_url.
	hostKRL *agent.HostKRLStore
	// wlHTTP is the HTTP client of the workload commands (nil: the default);
	// tests set it to trust a test CA.
	wlHTTP *http.Client

	// Several CAs (see profiles.go). name is the profile ("" when the app has
	// none, as in the tests); home is the state root holding profiles.json and
	// ssh_config ("" means dir); peers are the other profiles, for the
	// host_pattern overlap check; fleet is the set of CAs that a command reads
	// together (nil: this app alone).
	name  string
	home  string
	peers []profile
	fleet []*app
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

func (e errExit) Error() string { return fmt.Sprintf(i18n.T("cli.exit_code"), int(e)) }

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
	caURL := strings.TrimRight(cfg.CAURL, "/")
	a := &app{
		dir: dir, cfg: cfg,
		login: &agent.Login{Dir: dir, Store: tokenStoreFor(dir),
			Out: func(f string, a ...any) { fmt.Fprintf(out, f, a...) }},
		ks:  agent.KeyStoreFor(dir, enrolledProtection(cfg)),
		ca:  &agent.CAClient{BaseURL: caURL},
		out: out, errw: errw, in: bufio.NewReader(os.Stdin), now: time.Now,
		interactive: agent.IsInteractive,
		pick:        agent.PickInteractive,
		execSSH:     execProgram,
		findSSH:     agent.FindSSH,
		runSSHAgent: agent.RunSSHWithSEAgent,
	}
	a.chooseKS = func(ctx context.Context) (agent.DesktopKeyStore, error) {
		return agent.ChooseEnrollKeyStore(ctx, dir, func(msg string) { fmt.Fprintln(a.errw, agent.CleanLines(msg)) })
	}
	a.discoverer = &agent.Discoverer{Dir: dir, CAURL: caURL,
		Now:  func() time.Time { return a.now() },
		Warn: func(msg string) { fmt.Fprintln(a.errw, agent.CleanLines(msg)) }}
	// Taken before anything asks the CA in this process (see apply).
	a.priorDisc = a.discoverer.Cached()
	a.hostKRL = &agent.HostKRLStore{Dir: dir, CAURL: caURL,
		Now:  func() time.Time { return a.now() },
		Warn: func(msg string) { fmt.Fprintln(a.errw, agent.CleanLines(msg)) }}
	a.legacyIssuer = cfg.legacyIssuer
	a.token = func(ctx context.Context) (string, error) {
		if err := a.ensureConfig(ctx, false); err != nil {
			return "", err
		}
		return a.login.Token(ctx)
	}
	a.sign = func(ctx context.Context, token string, principals []string) (*api.SignResponse, *ssh.Certificate, error) {
		return a.ca.Sign(ctx, token, a.ks, a.cfg.DeviceID, principals)
	}
	return a
}

// cleanAll applies agent.Clean to every element (values from the CA or from a
// certificate are printed only after this; R4-05).
func cleanAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = agent.Clean(s)
	}
	return out
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// retiredEnv are the variables that set issuer, client_id and host_pattern
// before the CA published them. They have no effect any more.
var retiredEnv = []string{"SSHTRUST_ISSUER", "SSHTRUST_CLIENT_ID", "SSHTRUST_HOST_PATTERN"}

// warnRetiredEnv reports (once per run, on stderr) retired variables that are
// still set in the environment.
func (a *app) warnRetiredEnv() {
	if a.warnedEnv {
		return
	}
	var set []string
	for _, k := range retiredEnv {
		if os.Getenv(k) != "" {
			set = append(set, k)
		}
	}
	if len(set) == 0 {
		return
	}
	a.warnedEnv = true
	fmt.Fprintf(a.errw, i18n.T("cli.env_dropped"), strings.Join(set, ", "))
}

// ensureConfig resolves issuer, client_id and host_pattern from the CA's
// client configuration, through the 12h cache (force, used by `login`, asks the
// CA again). It fails when there is no answer and no cache that may stand in
// for it: the issuer has no default, so nothing that needs a login can run.
func (a *app) ensureConfig(ctx context.Context, force bool) error {
	a.warnRetiredEnv()
	if !a.discDone || force {
		a.disc, a.discErr = a.discoverer.Get(ctx, force)
		a.discDone = true
		a.apply()
	}
	if a.disc == nil {
		return a.discoveryError()
	}
	return nil
}

// apply copies the CA's answer into the login, or clears it when there is none.
//
// A token stored by an older version has no recorded issuer/client_id. It may
// be used only when the values in force were already known before this run:
// the cached answer, as it was before this process asked the CA, has the same
// issuer and client_id. If the CA changed since then, or nothing was cached,
// such a token is refused and deleted, because nothing confirms who issued it.
//
// An older config.json may also name the issuer that issued the token (its
// issuer key is ignored now, but still read). When it differs from the CA's
// current issuer the token may come from that other issuer, even if the cache
// (written by the older version) agrees with the CA: it is refused too.
func (a *app) apply() {
	a.login.Issuer, a.login.ClientID, a.login.ACR, a.login.AdoptLegacy, a.login.LegacyIssuer = "", "", "", false, nil
	if a.disc == nil {
		return
	}
	a.login.Issuer = a.disc.Issuer
	a.login.ClientID = a.disc.ClientID
	// The acr the CA demands: sent on login so Keycloak steps up MFA.
	a.login.ACR = a.disc.RequiredACR
	p := a.priorDisc
	adopt := p != nil && p.Issuer == a.disc.Issuer && p.ClientID == a.disc.ClientID
	if a.legacyIssuer != nil && *a.legacyIssuer != a.disc.Issuer {
		adopt = false
		a.login.LegacyIssuer = a.legacyIssuer
	}
	a.login.AdoptLegacy = adopt
}

// discoveryError says why the CA's configuration is not available.
func (a *app) discoveryError() error {
	if errors.Is(a.discErr, agent.ErrDiscoveryUnsupported) {
		return fmt.Errorf(i18n.T("cli.discovery_unsupported"), a.cfg.CAURL)
	}
	return fmt.Errorf(i18n.T("cli.discovery_failed"), agent.Clean(a.cfg.CAURL), agent.Clean(a.discErr.Error()))
}

// extractLanguageFlag removes the client-wide --lang option before command
// resolution. It is accepted before or after a command, but never after the
// literal -- delimiter, which passes everything that follows through to ssh
// (a remote command may itself use --lang). The last --lang wins. A missing or
// unsupported value is an error, so a typo is not silently ignored.
func extractLanguageFlag(args []string) ([]string, string, error) {
	out := make([]string, 0, len(args))
	lang := ""
	var value string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			out = append(out, args[i:]...)
			break
		}
		switch {
		case args[i] == "--lang":
			if i+1 >= len(args) {
				return nil, "", langFlagError{value: "", missing: true}
			}
			value = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--lang="):
			value = strings.TrimPrefix(args[i], "--lang=")
		default:
			out = append(out, args[i])
			continue
		}
		if i18n.Normalize(value) == "" {
			return nil, "", langFlagError{value: value}
		}
		lang = value
	}
	return out, lang, nil
}

// langFlagError reports a --lang without a value (missing) or with a value that
// is not vi or en.
type langFlagError struct {
	value   string
	missing bool
}

func (e langFlagError) Error() string {
	if e.missing {
		return i18n.T("cli.lang_flag_missing")
	}
	return i18n.T("cli.lang_flag_invalid", agent.Clean(e.value))
}

func run(ctx context.Context, args []string, out, errw io.Writer) int {
	args, explicitLang, langErr := extractLanguageFlag(args)
	i18n.SetLanguageResolved(explicitLang, os.Getenv, i18n.SystemLocale)
	if langErr != nil {
		fmt.Fprintln(errw, langErr.Error())
		return 2
	}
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
		fmt.Fprintf(errw, i18n.T("cli.admin_removed"), progName)
		return 2
	}
	spec, path, rest, ok := agent.Resolve(root, args)
	if !ok {
		if strings.HasPrefix(args[0], "--ca") {
			fmt.Fprint(errw, i18n.T("cli.ca_flag_position"))
		}
		fmt.Fprintf(errw, i18n.T("cli.invalid_command"), agent.Clean(args[0]), topHelp(root))
		return 2
	}
	home := stateDir()

	// Commands that must work without configuration and never fail loudly.
	switch strings.Join(path, " ") {
	case "version":
		fmt.Fprintln(out, version)
		return 0
	case "__complete":
		runComplete(home, rest, out)
		return 0
	}
	p, err := agent.ParseArgs(spec, rest)
	if err != nil {
		fmt.Fprintf(errw, i18n.T("cli.error_help"), agent.Clean(err.Error()), progName, strings.Join(path, " "))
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
		return report(errw, cmdCompletion(out, p))
	}
	return reportCommand(out, errw, p, runProfiles(ctx, home, path, p, out, errw))
}

// exitLoginRequired is the exit status of a command that needs `sshtrust login`:
// no token, an expired session, or the CA's 401 (not reauth_required, see
// agent.LoginRequired). 77 is EX_NOPERM in sysexits.h; the CLI uses it for this
// case only. A front end (the macOS app) reads it, and with --json also reads
// errorCodeLoginRequired from stdout. The ssh passthrough (errExit) can also be
// 77 when the remote command exits with it, so front ends that run ssh must not
// rely on the code alone.
const exitLoginRequired = 77

// errorCodeLoginRequired is error_code of the --json error of exitLoginRequired.
const errorCodeLoginRequired = "login_required"

// loginRequiredJSON is the --json error written to stdout for exitLoginRequired.
type loginRequiredJSON struct {
	ErrorCode string `json:"error_code"`
	Error     string `json:"error"`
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
		fmt.Fprintln(errw, i18n.T("cli.cancelled"))
		return 130
	case errors.As(err, &eu):
		fmt.Fprintln(errw, i18n.T("label.error"), agent.CleanLines(eu.msg))
		return 2
	case agent.LoginRequired(err):
		fmt.Fprintln(errw, i18n.T("label.error"), agent.Explain(err))
		return exitLoginRequired
	}
	fmt.Fprintln(errw, i18n.T("label.error"), agent.Explain(err))
	return 1
}

// reportCommand is report for a command run with its flags. With --json, a
// login-required failure also writes one JSON object to out, so the caller does
// not have to read the text on errw.
func reportCommand(out, errw io.Writer, p *agent.Parsed, err error) int {
	code := report(errw, err)
	if code == exitLoginRequired && agent.LoginRequired(err) && p.Bool("json") {
		b, _ := json.Marshal(loginRequiredJSON{ErrorCode: errorCodeLoginRequired, Error: agent.Explain(err)})
		fmt.Fprintln(out, string(b))
	}
	return code
}

// hasHandler tells commands with subcommands that also run by themselves from
// pure groups (which only print help). No such group exists at the moment, so
// every resolved command has a handler.
func hasHandler(path []string) bool {
	if len(path) == 1 && (path[0] == "ca" || path[0] == "workload") {
		return false // `sshtrust ca` and `sshtrust workload` alone print the help of their subcommands
	}
	return len(path) > 0
}

func topHelp(root *agent.CmdSpec) string {
	r := *root
	r.Desc = i18n.T("cli.root_desc")
	r.Long = i18n.T("cli.root_long")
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
				fmt.Fprintf(a.errw, i18n.T("cli.logout_warning"), agent.Clean(err.Error()))
				local = true
			}
		}
		if err := a.login.Logout(ctx, local); err != nil {
			return err
		}
		agent.RemoveCaches(a.dir)
		fmt.Fprintln(a.out, i18n.T("cli.logged_out"))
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
		a.refreshAll()
		return nil
	case "workload enroll", "workload status", "workload ssh", "workload cert":
		return a.cmdWorkload(ctx, path[1], p)
	}
	return fmt.Errorf(i18n.T("cli.not_installed"), strings.Join(path, " "))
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
	a.warnACRMismatch(tok.AccessToken)
	// The new token replaces a token still waiting to be moved from the state root (F3):
	// the pending marker goes, and so does the older legacy copy.
	if marker := filepath.Join(a.dir, pendingTokenMarker); pathExists(marker) {
		_ = os.Remove(marker)
		if derr := tokenStoreFor(a.home).Delete(); derr != nil {
			fmt.Fprintf(a.errw, i18n.T("cli.old_token_warning"), agent.Clean(derr.Error()))
		}
	}
	// The cache describes one user; a new login may be someone else.
	agent.RemoveCaches(a.dir)
	fmt.Fprintln(a.out, i18n.T("cli.logged_in"))
	a.refreshServersQuiet(ctx)
	return nil
}

// warnACRMismatch warns (stderr, one line) when the CA requires an acr and the
// access token from this login does not carry it: Keycloak did not step up to
// MFA, and sensitive servers will refuse the certificate. The claim is read
// without checking the signature, for this warning only; the token is never
// printed.
func (a *app) warnACRMismatch(accessToken string) {
	got, bad := agent.ACRMismatch(a.login.ACR, accessToken)
	if !bad {
		return
	}
	have := i18n.T("cli.no_acr_claim")
	if got != "" {
		if len(got) > 64 {
			got = got[:64] + "..."
		}
		have = fmt.Sprintf("acr=%q", got)
	}
	fmt.Fprintf(a.errw, i18n.T("cli.acr_warning"),
		a.login.ACR, have)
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
	fmt.Fprintf(a.out, i18n.T("cli.enrolled"), agent.Clean(d.Name), agent.Clean(d.ID), agent.Clean(d.Status))
	if a.cfg.KeyProtection == agent.ProtectionSecureEnclave {
		fmt.Fprintln(a.out, i18n.T("cli.enroll_se_note"))
		fmt.Fprintln(a.out, i18n.T("cli.enroll_hw_note"))
	}
	if d.Status == "pending" {
		fmt.Fprintln(a.out, i18n.T("cli.enroll_wait"))
	}
	// The cached list was fetched without this device: it may lack servers
	// granted to the device itself.
	a.refreshServersQuietWith(ctx, tok)
	return nil
}

func (a *app) cmdCert(ctx context.Context, p *agent.Parsed) error {
	if a.cfg.DeviceID == "" {
		return errors.New(i18n.T("cli.not_enrolled"))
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
		fmt.Fprintf(a.errw, i18n.T("cli.warning_pair"), agent.Clean(err.Error()), agent.UntrustedAgentHint(a.ks.UserKeyPath()))
		loaded, err = false, nil
	}
	if err != nil {
		return err
	}
	if err := agent.StoreServerCerts(a.dir, cert); err != nil {
		fmt.Fprintf(a.errw, i18n.T("cli.cert_store_warning"), agent.Clean(err.Error()))
	}
	fmt.Fprintf(a.out, i18n.T("cli.cert_issued"), agent.Clean(cert.KeyId), cleanAll(resp.Principals), resp.ValidUntil.Local().Format(time.DateTime))
	if loaded {
		fmt.Fprintln(a.out, i18n.T("cli.loaded_agent"))
	} else if raw == nil {
		fmt.Fprintln(a.out, i18n.T("cli.se_not_loaded"))
	} else if !untrustedAgent { // the warning above already explained `ssh -i`
		fmt.Fprintf(a.out, i18n.T("cli.use_ssh_key"), a.ks.UserKeyPath())
	}
	// The Host CA KRL is refreshed here as well as by ssh and sync-config, so
	// that the file the user is told to configure is current (R2-02).
	krl := a.hostKRL.Refresh(ctx)
	if kh, serr := a.syncKnownHosts(a.errw, resp.HostCA, cert); serr != nil {
		fmt.Fprintf(a.errw, i18n.T("cli.hostca_save_warning"), agent.Clean(serr.Error()))
	} else if kh != "" {
		if a.home != "" && len(a.peers) > 0 {
			// Several CAs: a global UserKnownHostsFile would make every CA's Host CA
			// trusted for every host. The per-CA blocks of sync-config use the right file (F1).
			fmt.Fprintf(a.out, i18n.T("cli.hostca_saved_multi"), agent.Clean(a.label()), kh)
		} else {
			// Not a global UserKnownHostsFile: it would apply to every host, so a host
			// certified by the Host CA would also accept a plain key from ~/.ssh/known_hosts.
			fmt.Fprintf(a.out, i18n.T("cli.hostca_saved"), kh)
		}
	}
	if krl != "" {
		fmt.Fprintf(a.out, i18n.T("cli.krl_saved"), krl, krl)
	}
	a.noteNoHostPattern(a.errw, i18n.T("label.note"))
	fmt.Fprintln(a.out, i18n.T("cli.tip"))
	a.refreshServersQuietWith(ctx, tok)
	return nil
}

func (a *app) cmdStatus(ctx context.Context) error {
	// Its error, if any, is reported by a.token below.
	_ = a.ensureConfig(ctx, false)
	fmt.Fprintf(a.out, i18n.T("cli.status_header"), a.cfg.CAURL, firstNonEmpty(a.login.Issuer, i18n.T("cli.not_determined")), orNone(a.cfg.DeviceID))
	if a.cfg.DeviceID != "" {
		fmt.Fprintf(a.out, i18n.T("cli.key_type"), a.ks.Protection())
	}
	if c, err := agent.ReadCert(a.ks.UserKeyPath() + "-cert.pub"); err == nil {
		until := time.Unix(int64(c.ValidBefore), 0)
		state := i18n.T("cli.state_valid")
		if a.now().After(until) {
			state = i18n.T("cli.state_expired")
		}
		fmt.Fprintf(a.out, i18n.T("cli.cert_line"), agent.Clean(c.KeyId), cleanAll(c.ValidPrincipals), state, until.Local().Format(time.DateTime))
	}
	tok, err := a.token(ctx)
	if err != nil {
		fmt.Fprintln(a.out, agent.Clean(err.Error()))
		return nil
	}
	ds, err := a.ca.Devices(ctx, tok)
	if err != nil {
		return err
	}
	for _, d := range ds {
		line := fmt.Sprintf("  - %s  %-8s %-10s %-9s %s", agent.Clean(d.ID), agent.Clean(d.Platform), agent.Clean(d.KeyProtection), agent.Clean(d.Status), agent.Clean(d.Name))
		if l := attestationLabel(d); l != "" {
			line += "  [" + l + "]"
		}
		fmt.Fprintln(a.out, line)
	}
	if servers, err := a.fetchServers(ctx, tok, true); err == nil {
		a.saveServers(servers)
		fmt.Fprintf(a.out, i18n.T("cli.servers_accessible"), len(servers))
	}
	return nil
}

// statusJSON is the output of `status --json`, consumed by the macOS app.
// Fields are stable: add, never rename. issuer, client_id and host_pattern are
// the values in force, as resolved from the CA.
type statusJSON struct {
	CA            string               `json:"ca,omitempty"` // profile name (several CAs)
	CAURL         string               `json:"ca_url"`
	Issuer        string               `json:"issuer"`
	ClientID      string               `json:"client_id"`
	HostPattern   string               `json:"host_pattern"`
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
	st, err := a.statusReport(ctx)
	if err != nil {
		return err
	}
	return writeJSON(a.out, st)
}

// statusReport is the value of `status --json` for this CA.
func (a *app) statusReport(ctx context.Context) (statusJSON, error) {
	// Resolve the CA's configuration for the output; failure is reported by a.token below.
	_ = a.ensureConfig(ctx, false)
	st := statusJSON{CA: a.name, CAURL: a.cfg.CAURL, Issuer: a.login.Issuer, ClientID: a.login.ClientID, HostPattern: a.caHostPattern(),
		DeviceID: a.cfg.DeviceID, Devices: []api.DeviceResponse{}}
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
			return st, nil
		}
		return st, err
	}
	ds, err := a.ca.Devices(ctx, tok)
	if err != nil {
		return st, err
	}
	st.LoggedIn = true
	if ds != nil {
		st.Devices = ds
	}
	return st, nil
}

// ---- config ----

func stateDir() string {
	if d := os.Getenv("SSHTRUST_HOME"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".sshtrust")
}

// readConfig loads config.json and the SSHTRUST_CA_URL override. Unknown keys
// (issuer, client_id, host_pattern from older versions) are ignored.
func readConfig(dir string) *clientConfig {
	cfg := &clientConfig{}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		_ = json.Unmarshal(b, cfg)
		cfg.legacyIssuer = readLegacyIssuer(b)
	}
	if v := os.Getenv("SSHTRUST_CA_URL"); v != "" {
		cfg.CAURL = v
	}
	return cfg
}

// readLegacyIssuer returns the value of the issuer key of config.json (raw
// bytes b), nil when the key is absent or null. A value that is not a string is
// kept as its JSON text, which never equals a valid issuer, so it is refused.
func readLegacyIssuer(b []byte) *string {
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		return nil
	}
	v, ok := raw["issuer"]
	if !ok || string(v) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		s = string(v)
	}
	return &s
}

func loadConfig(dir string) (*clientConfig, error) {
	cfg := readConfig(dir)
	if cfg.CAURL == "" {
		return nil, fmt.Errorf(i18n.T("cli.config_missing"), filepath.Join(dir, "config.json"))
	}
	// Every request to the CA carries the user's token: plain http is allowed
	// for localhost only.
	if err := agent.CheckCAURL(cfg.CAURL); err != nil {
		return nil, fmt.Errorf(i18n.T("cli.ca_url_https"), err)
	}
	return cfg, nil
}

// saveConfig writes config.json with the keys this version owns. Keys left by
// older versions are dropped here. SSHTRUST_CA_URL, if set, is written too, as
// before.
func saveConfig(dir string, cfg *clientConfig) error {
	if err := agent.EnsurePrivateDir(dir); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return agent.WriteFileAtomic(filepath.Join(dir, "config.json"), b, 0o600)
}

// forgetDevice wipes this machine's device identity: the keys (for Secure
// Enclave through the helper's `delete`), the per-server certificates and the
// device_id/key_protection in config.json. revoked says the CA already revoked
// the device (unenroll); otherwise it stays registered at the CA until the
// owner or an admin revokes it, and enrolling again creates a new one.
func (a *app) forgetDevice(ctx context.Context, revoked bool) error {
	if a.cfg.DeviceID == "" && a.cfg.KeyProtection == "" {
		fmt.Fprintln(a.out, i18n.T("cli.nothing_to_remove"))
		return nil
	}
	oldID := a.cfg.DeviceID
	if err := a.ks.Forget(ctx); err != nil {
		fmt.Fprintf(a.errw, i18n.T("cli.keys_delete_warning"), agent.Clean(err.Error()))
	}
	_ = os.RemoveAll(filepath.Join(a.dir, "certs"))
	a.cfg.DeviceID, a.cfg.KeyProtection = "", ""
	if err := saveConfig(a.dir, a.cfg); err != nil {
		return err
	}
	a.ks = agent.KeyStoreFor(a.dir, "")
	if revoked {
		fmt.Fprintln(a.out, i18n.T("cli.unenrolled_remote"))
		return nil
	}
	fmt.Fprintln(a.out, i18n.T("cli.unenrolled_local"))
	if oldID != "" {
		fmt.Fprintf(a.out, i18n.T("cli.still_on_ca"), oldID)
	}
	fmt.Fprintln(a.out, i18n.T("cli.enroll_again"))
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
		return i18n.T("cli.hw_admin_confirmed")
	case d.Attested && d.AttestationMethod == api.AttestationPlatform:
		return i18n.T("cli.hw_attested")
	case d.Attested:
		return i18n.T("cli.hw_confirmed")
	case d.AttestationMethod == api.AttestationAdmin:
		return i18n.T("cli.hw_admin_manual_off")
	}
	return i18n.T("cli.hw_unconfirmed")
}

func orNone(s string) string {
	if s == "" {
		return i18n.T("cli.not_enrolled_label")
	}
	return s
}
