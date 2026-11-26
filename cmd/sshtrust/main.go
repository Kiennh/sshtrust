// sshtrust: desktop client (Windows, macOS, Linux).
//
//	sshtrust login [--device]      đăng nhập Keycloak
//	sshtrust enroll [--name N]     đăng ký thiết bị này
//	sshtrust cert [-p principal]   xin chứng chỉ SSH và nạp vào ssh-agent
//	sshtrust status                xem thiết bị và chứng chỉ hiện tại
//	sshtrust logout
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
)

type clientConfig struct {
	CAURL       string `json:"ca_url"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	HostPattern string `json:"host_pattern"` // for @cert-authority, e.g. "*.evg.internal"
	DeviceID    string `json:"device_id,omitempty"`
}

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	dir := stateDir()
	cfg := loadConfig(dir)
	login := &agent.Login{Issuer: cfg.Issuer, ClientID: cfg.ClientID, Dir: dir, Store: agent.DefaultTokenStore(dir), Out: func(f string, a ...any) { fmt.Printf(f, a...) }}
	ks := &agent.SoftwareKeyStore{Dir: dir}
	ca := &agent.CAClient{BaseURL: strings.TrimRight(cfg.CAURL, "/")}

	var err error
	switch os.Args[1] {
	case "login":
		fs := flag.NewFlagSet("login", flag.ExitOnError)
		device := fs.Bool("device", false, "dùng Device Authorization Grant (máy không có trình duyệt)")
		fs.Parse(os.Args[2:])
		err = cmdLogin(ctx, login, *device)
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		host, _ := os.Hostname()
		name := fs.String("name", host, "tên thiết bị")
		fs.Parse(os.Args[2:])
		err = cmdEnroll(ctx, dir, cfg, login, ca, ks, *name)
	case "cert":
		fs := flag.NewFlagSet("cert", flag.ExitOnError)
		var principals multi
		fs.Var(&principals, "p", "principal cần xin (lặp lại được; mặc định: tất cả)")
		fs.Parse(os.Args[2:])
		err = cmdCert(ctx, dir, cfg, login, ca, ks, principals)
	case "status":
		err = cmdStatus(ctx, cfg, login, ca, ks)
	case "logout":
		if err = login.Logout(); err == nil {
			fmt.Println("Đã đăng xuất.")
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "lỗi:", err)
		os.Exit(1)
	}
}

func cmdLogin(ctx context.Context, l *agent.Login, device bool) error {
	var tok *oauth2.Token
	var err error
	if device {
		tok, err = l.Device(ctx)
	} else {
		tok, err = l.Browser(ctx)
	}
	if err != nil {
		return err
	}
	if err := l.Save(tok); err != nil {
		return err
	}
	fmt.Println("Đăng nhập thành công.")
	return nil
}

func cmdEnroll(ctx context.Context, dir string, cfg *clientConfig, l *agent.Login, ca *agent.CAClient, ks agent.KeyStore, name string) error {
	tok, err := l.Token(ctx)
	if err != nil {
		return err
	}
	d, err := ca.Enroll(ctx, tok, ks, name)
	if err != nil {
		return err
	}
	cfg.DeviceID = d.ID
	if err := saveConfig(dir, cfg); err != nil {
		return err
	}
	fmt.Printf("Đã đăng ký thiết bị %s (%s), trạng thái: %s\n", d.Name, d.ID, d.Status)
	if d.Status == "pending" {
		fmt.Println("Chờ quản trị viên duyệt trước khi xin chứng chỉ.")
	}
	return nil
}

func cmdCert(ctx context.Context, dir string, cfg *clientConfig, l *agent.Login, ca *agent.CAClient, ks *agent.SoftwareKeyStore, principals []string) error {
	if cfg.DeviceID == "" {
		return errors.New("thiết bị chưa đăng ký — chạy `sshtrust enroll`")
	}
	tok, err := l.Token(ctx)
	if err != nil {
		return err
	}
	resp, cert, err := ca.Sign(ctx, tok, ks, cfg.DeviceID, principals)
	if err != nil {
		return err
	}
	_, raw, err := ks.UserKey()
	if err != nil {
		return err
	}
	loaded, err := agent.InstallCert(ks.UserKeyPath(), raw, cert)
	untrustedAgent := errors.Is(err, agent.ErrUntrustedAgent)
	if untrustedAgent {
		// The cert file is already on disk; only the agent load was refused.
		fmt.Fprintf(os.Stderr, "cảnh báo: %v\n%s\n", err, agent.UntrustedAgentHint(ks.UserKeyPath()))
		loaded, err = false, nil
	}
	if err != nil {
		return err
	}
	fmt.Printf("Chứng chỉ %s, principals %v, hết hạn %s\n", cert.KeyId, resp.Principals, resp.ValidUntil.Local().Format(time.DateTime))
	if loaded {
		fmt.Println("Đã nạp vào ssh-agent.")
	} else if !untrustedAgent { // the warning above already explained `ssh -i`
		fmt.Printf("Dùng: ssh -i %s user@host\n", ks.UserKeyPath())
	}
	if kh, _ := agent.WriteKnownHosts(dir, cfg.HostPattern, resp.HostCA); kh != "" {
		fmt.Printf("Host CA lưu tại %s — thêm `UserKnownHostsFile ~/.ssh/known_hosts %s` vào ~/.ssh/config\n", kh, kh)
	}
	return nil
}

func cmdStatus(ctx context.Context, cfg *clientConfig, l *agent.Login, ca *agent.CAClient, ks *agent.SoftwareKeyStore) error {
	fmt.Printf("CA: %s\nKeycloak: %s\nThiết bị: %s\n", cfg.CAURL, cfg.Issuer, orNone(cfg.DeviceID))
	if b, err := os.ReadFile(ks.UserKeyPath() + "-cert.pub"); err == nil {
		if pk, _, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
			if c, ok := pk.(*ssh.Certificate); ok {
				until := time.Unix(int64(c.ValidBefore), 0)
				state := "còn hạn"
				if time.Now().After(until) {
					state = "HẾT HẠN"
				}
				fmt.Printf("Chứng chỉ: %s %v, %s đến %s\n", c.KeyId, c.ValidPrincipals, state, until.Local().Format(time.DateTime))
			}
		}
	}
	tok, err := l.Token(ctx)
	if err != nil {
		fmt.Println(err)
		return nil
	}
	ds, err := ca.Devices(ctx, tok)
	if err != nil {
		return err
	}
	for _, d := range ds {
		fmt.Printf("  - %s  %-8s %-10s %-9s %s\n", d.ID, d.Platform, d.KeyProtection, d.Status, d.Name)
	}
	return nil
}

// ---- config ----

func stateDir() string {
	if d := os.Getenv("SSHTRUST_HOME"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".sshtrust")
}

func loadConfig(dir string) *clientConfig {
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
	if cfg.CAURL == "" || cfg.Issuer == "" {
		fmt.Fprintf(os.Stderr, "Thiếu cấu hình: tạo %s với ca_url và issuer (hoặc đặt SSHTRUST_CA_URL, SSHTRUST_ISSUER)\n", filepath.Join(dir, "config.json"))
		os.Exit(2)
	}
	return cfg
}

func saveConfig(dir string, cfg *clientConfig) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600)
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func orNone(s string) string {
	if s == "" {
		return "(chưa đăng ký)"
	}
	return s
}

func usage() {
	fmt.Fprintln(os.Stderr, "dùng: sshtrust login [--device] | enroll [--name N] | cert [-p principal] | status | logout | version")
	os.Exit(2)
}
