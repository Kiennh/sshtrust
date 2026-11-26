package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Login obtains Keycloak tokens for the public client `sshtrust-client`.
type Login struct {
	Issuer   string
	ClientID string
	Dir      string // state dir (~/.sshtrust); used when Store is nil
	Store    TokenStore
	Scopes   []string
	Out      func(format string, a ...any)
	// OpenURL opens the login page; defaults to the OS browser.
	OpenURL func(url string)
}

func (l *Login) store() TokenStore {
	if l.Store != nil {
		return l.Store
	}
	return FileTokenStore{Dir: l.Dir}
}

func (l *Login) oauth(ctx context.Context, redirect string) (*oauth2.Config, error) {
	p, err := oidc.NewProvider(ctx, l.Issuer)
	if err != nil {
		return nil, err
	}
	scopes := append([]string{oidc.ScopeOpenID, "offline_access"}, l.Scopes...)
	ep := p.Endpoint()
	// sshtrust-client is a public client (no secret). Pin the style: with
	// AuthStyleAutoDetect oauth2 retries a failed token request with the other
	// style, and since an authorization code is single-use the retry turns the
	// real error (e.g. not_allowed for offline_access) into a bogus
	// invalid_code.
	ep.AuthStyle = oauth2.AuthStyleInParams
	return &oauth2.Config{ClientID: l.ClientID, Endpoint: ep, RedirectURL: redirect, Scopes: scopes}, nil
}

// offlineHint is appended to login errors that look like Keycloak refusing the
// offline_access scope (we always request it: the design needs a refresh token).
const offlineHint = "\ngợi ý: Keycloak không cấp quyền offline_access cho người dùng/client này — " +
	"nhờ quản trị viên gán role `offline_access` cho người dùng (hoặc realm) rồi đăng nhập lại."

// explainLoginError keeps the original error (wrapped, so errors.As still
// works) and adds a Vietnamese hint when it is about offline tokens.
func explainLoginError(err error) error {
	if err == nil {
		return nil
	}
	m := strings.ToLower(err.Error())
	if strings.Contains(m, "offline") || strings.Contains(m, "not_allowed") {
		return fmt.Errorf("%w%s", err, offlineHint)
	}
	return err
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
			// Do not abort the login: a stray local request must not be able
			// to cancel the real flow.
			http.Error(w, "state mismatch", http.StatusBadRequest)
			return
		}
		if e := r.URL.Query().Get("error"); e != "" {
			http.Error(w, e, http.StatusBadRequest)
			msg := e
			if d := r.URL.Query().Get("error_description"); d != "" {
				msg += ": " + d
			}
			trySend(errCh, explainLoginError(fmt.Errorf("keycloak: %s", msg)))
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}
		fmt.Fprintln(w, "SSHTrust: đăng nhập thành công, bạn có thể đóng cửa sổ này.")
		trySend(codeCh, code)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	l.Out("Mở trình duyệt để đăng nhập:\n  %s\n", url)
	if l.OpenURL != nil {
		l.OpenURL(url)
	} else {
		openBrowser(url)
	}

	select {
	case code := <-codeCh:
		tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
		return tok, explainLoginError(err)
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
		return nil, explainLoginError(err)
	}
	l.Out("Truy cập %s và nhập mã: %s\n", da.VerificationURI, da.UserCode)
	if da.VerificationURIComplete != "" {
		l.Out("(hoặc mở thẳng: %s)\n", da.VerificationURIComplete)
	}
	tok, err := cfg.DeviceAccessToken(ctx, da)
	return tok, explainLoginError(err)
}

// Token returns a valid access token, refreshing from the cache when possible.
func (l *Login) Token(ctx context.Context) (string, error) {
	tok, err := l.store().Load()
	if err != nil {
		if errors.Is(err, ErrNoToken) {
			return "", &loginRequiredError{msg: "chưa đăng nhập — chạy `sshtrust login`", err: err}
		}
		return "", fmt.Errorf("đọc token đã lưu: %w", err)
	}
	cfg, err := l.oauth(ctx, "")
	if err != nil {
		return "", err
	}
	fresh, err := cfg.TokenSource(ctx, tok).Token()
	if err != nil {
		return "", &loginRequiredError{msg: fmt.Sprintf("phiên hết hạn, chạy lại `sshtrust login`: %v", err), err: err}
	}
	if fresh.AccessToken != tok.AccessToken || fresh.RefreshToken != tok.RefreshToken {
		if err := l.Save(fresh); err != nil {
			// Still usable for this invocation; the next one will refresh again.
			l.Out("cảnh báo: không lưu được token mới: %v\n", err)
		}
	}
	return fresh.AccessToken, nil
}

// CachedToken returns the stored access token only if it is still valid. It
// never touches the network (no refresh, no OIDC discovery), so shell
// completion can call it without delay; the caller just gets nothing when the
// token has expired.
func (l *Login) CachedToken() (string, error) {
	tok, err := l.store().Load()
	if err != nil {
		return "", err
	}
	if !tok.Valid() {
		return "", errors.New("access token đã hết hạn")
	}
	return tok.AccessToken, nil
}

// Save caches the token in the configured store (Keychain on macOS).
func (l *Login) Save(t *oauth2.Token) error { return l.store().Save(t) }

// Logout removes the cached token everywhere it may live. Idempotent.
func (l *Login) Logout() error { return l.store().Delete() }

func trySend[T any](ch chan T, v T) {
	select {
	case ch <- v:
	default:
	}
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
