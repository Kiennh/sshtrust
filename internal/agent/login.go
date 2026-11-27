package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
		_ = openBrowser(url)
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
	// A refresh response may omit id_token; keep the old one (an expired
	// id_token_hint is still fine for logout).
	if idTokenOf(fresh) == "" {
		fresh = withIDToken(fresh, idTokenOf(tok))
	}
	if fresh.AccessToken != tok.AccessToken || fresh.RefreshToken != tok.RefreshToken || idTokenOf(fresh) != idTokenOf(tok) {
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

// logoutTimeout bounds the whole server-side part of logout (discovery,
// revocation); the browser step does not wait for anything.
const logoutTimeout = 5 * time.Second

// Logout ends the session on Keycloak (best effort) and then always removes
// the cached token everywhere it may live. Idempotent: with no stored token
// nothing is contacted and no browser is opened. With local set it only
// removes the local token (headless / SSH hosts without a browser).
//
// Server-side steps never fail the logout: problems are reported through Out.
func (l *Login) Logout(ctx context.Context, local bool) error {
	if !local {
		// Any Load error (none stored, keychain locked) means we have nothing
		// to present to Keycloak; Delete below still cleans up.
		if tok, err := l.store().Load(); err == nil {
			l.endRemoteSession(ctx, tok)
		}
	}
	return l.store().Delete()
}

const ssoWarning = "không kết thúc được phiên Keycloak (%s); lần đăng nhập sau có thể không hỏi mật khẩu\n"

// endRemoteSession revokes the refresh token and asks the browser to end the
// Keycloak SSO session. It reports its outcome via l.Out and never fails.
func (l *Login) endRemoteSession(ctx context.Context, tok *oauth2.Token) {
	ctx, cancel := context.WithTimeout(ctx, logoutTimeout)
	defer cancel()
	p, err := oidc.NewProvider(ctx, l.Issuer)
	if err != nil {
		l.Out("cảnh báo: "+ssoWarning, err)
		return
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
		Revocation string `json:"revocation_endpoint"`
	}
	if err := p.Claims(&meta); err != nil {
		l.Out("cảnh báo: "+ssoWarning, err)
		return
	}

	revoked := false
	var revokeErr error
	switch {
	case tok.RefreshToken == "":
		revokeErr = errors.New("không có refresh token")
	case meta.Revocation == "":
		revokeErr = errors.New("Keycloak không công bố revocation_endpoint")
	default:
		revokeErr = l.revoke(ctx, meta.Revocation, tok.RefreshToken)
		revoked = revokeErr == nil
	}
	if revokeErr != nil {
		l.Out("cảnh báo: không thu hồi được refresh token trên Keycloak (%v)\n", revokeErr)
	}

	target, err := endSessionURL(meta.EndSession, l.ClientID, idTokenOf(tok))
	if err != nil {
		l.Out("cảnh báo: "+ssoWarning, err)
		return
	}
	var openErr error
	if l.OpenURL != nil {
		l.OpenURL(target)
	} else {
		openErr = openBrowser(target)
	}
	if openErr != nil {
		// Do not echo target: it carries the id_token_hint.
		l.Out("cảnh báo: "+ssoWarning, fmt.Errorf("không mở được trình duyệt: %w", openErr))
		return
	}
	if revoked {
		l.Out("Đã đăng xuất cả Keycloak: thu hồi refresh token và mở trình duyệt để kết thúc phiên SSO.\n")
	} else {
		l.Out("Đã mở trình duyệt để kết thúc phiên SSO của Keycloak.\n")
	}
}

// endSessionURL builds the RP-initiated logout URL. id_token_hint lets
// Keycloak skip its confirmation page; without it (tokens stored by older
// versions) Keycloak asks the user to confirm.
func endSessionURL(endpoint, clientID, idToken string) (string, error) {
	if endpoint == "" {
		return "", errors.New("Keycloak không công bố end_session_endpoint")
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("end_session_endpoint không hợp lệ: %q", endpoint)
	}
	q := u.Query()
	q.Set("client_id", clientID)
	if idToken != "" {
		q.Set("id_token_hint", idToken)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// revoke implements RFC 7009 for the public client (no secret).
func (l *Login) revoke(ctx context.Context, endpoint, refreshToken string) error {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("revocation_endpoint không hợp lệ: %q", endpoint)
	}
	form := url.Values{
		"client_id":       {l.ClientID},
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Use the same HTTP client go-oidc/oauth2 would (honours ctx overrides).
	resp, err := httpClientFrom(ctx).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func httpClientFrom(ctx context.Context) *http.Client {
	if c, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && c != nil {
		return c
	}
	return http.DefaultClient
}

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

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}
