package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Login obtains Keycloak tokens for the public client `sshtrust-client`.
type Login struct {
	Issuer   string
	ClientID string
	Dir      string // token cache dir (~/.sshtrust)
	Scopes   []string
	Out      func(format string, a ...any)
}

func (l *Login) oauth(ctx context.Context, redirect string) (*oauth2.Config, error) {
	p, err := oidc.NewProvider(ctx, l.Issuer)
	if err != nil {
		return nil, err
	}
	scopes := append([]string{oidc.ScopeOpenID, "offline_access"}, l.Scopes...)
	return &oauth2.Config{ClientID: l.ClientID, Endpoint: p.Endpoint(), RedirectURL: redirect, Scopes: scopes}, nil
}

// Browser runs Authorization Code + PKCE with a loopback redirect.
func (l *Login) Browser(ctx context.Context) (*oauth2.Token, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	cfg, err := l.oauth(ctx, redirect)
	if err != nil {
		return nil, err
	}
	verifier := oauth2.GenerateVerifier()
	state := randString()
	url := cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))

	codeCh, errCh := make(chan string, 1), make(chan error, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("state") != state {
			errCh <- errors.New("state mismatch")
			http.Error(w, "state mismatch", http.StatusBadRequest)
			return
		}
		if e := r.URL.Query().Get("error"); e != "" {
			errCh <- fmt.Errorf("keycloak: %s", e)
			http.Error(w, e, http.StatusBadRequest)
			return
		}
		fmt.Fprintln(w, "SSHTrust: đăng nhập thành công, bạn có thể đóng cửa sổ này.")
		codeCh <- r.URL.Query().Get("code")
	})}
	go srv.Serve(ln)
	defer srv.Close()

	l.Out("Mở trình duyệt để đăng nhập:\n  %s\n", url)
	openBrowser(url)

	select {
	case code := <-codeCh:
		return cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	case err := <-errCh:
		return nil, err
	case <-time.After(5 * time.Minute):
		return nil, errors.New("login timed out")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Device runs the OAuth Device Authorization Grant (headless / jump hosts).
func (l *Login) Device(ctx context.Context) (*oauth2.Token, error) {
	cfg, err := l.oauth(ctx, "")
	if err != nil {
		return nil, err
	}
	// Keycloak's discovery document carries device_authorization_endpoint;
	// go-oidc maps it into Endpoint.DeviceAuthURL.
	da, err := cfg.DeviceAuth(ctx)
	if err != nil {
		return nil, err
	}
	l.Out("Truy cập %s và nhập mã: %s\n", da.VerificationURI, da.UserCode)
	if da.VerificationURIComplete != "" {
		l.Out("(hoặc mở thẳng: %s)\n", da.VerificationURIComplete)
	}
	return cfg.DeviceAccessToken(ctx, da)
}

// Token returns a valid access token, refreshing from the cache when possible.
func (l *Login) Token(ctx context.Context) (string, error) {
	tok, err := l.load()
	if err != nil {
		return "", errors.New("chưa đăng nhập — chạy `sshtrust login`")
	}
	cfg, err := l.oauth(ctx, "")
	if err != nil {
		return "", err
	}
	fresh, err := cfg.TokenSource(ctx, tok).Token()
	if err != nil {
		return "", fmt.Errorf("phiên hết hạn, chạy lại `sshtrust login`: %w", err)
	}
	if fresh.AccessToken != tok.AccessToken {
		_ = l.Save(fresh)
	}
	return fresh.AccessToken, nil
}

// Save caches tokens with 0600 permissions.
// TODO(phase 2): move refresh token to OS keychain (Keychain, DPAPI, libsecret).
func (l *Login) Save(t *oauth2.Token) error {
	if err := os.MkdirAll(l.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(t)
	return os.WriteFile(filepath.Join(l.Dir, "token.json"), b, 0o600)
}

func (l *Login) Logout() error { return os.Remove(filepath.Join(l.Dir, "token.json")) }

func (l *Login) load() (*oauth2.Token, error) {
	b, err := os.ReadFile(filepath.Join(l.Dir, "token.json"))
	if err != nil {
		return nil, err
	}
	var t oauth2.Token
	return &t, json.Unmarshal(b, &t)
}

func randString() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
