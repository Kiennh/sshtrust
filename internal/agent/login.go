package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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

// Login obtains Keycloak tokens for the public client ClientID at Issuer. Both
// come from the CA's client configuration (see the CLI's discovery), never from
// the user.
type Login struct {
	Issuer   string
	ClientID string
	// ACR is the acr the CA requires (ClientDiscovery.RequiredACR); empty means
	// none. Browser sends it as acr_values so Keycloak steps up MFA. The device
	// grant cannot be stepped up that way (see Device).
	ACR    string
	Dir    string // state dir (~/.sshtrust); used when Store is nil
	Store  TokenStore
	Scopes []string
	Out    func(format string, a ...any)
	// OpenURL opens the login page; defaults to the OS browser.
	OpenURL func(url string)

	// AdoptLegacy: Issuer and ClientID are confirmed by a discovery answer that
	// was already cached before this run, so a token stored by an older version
	// (no recorded binding) may be recorded as obtained from them on its first
	// use. Otherwise such a token is refused and deleted, see checkBinding.
	AdoptLegacy bool

	// LegacyIssuer is the issuer an older config.json named, when it differs from
	// Issuer (nil: none named). A token without a record may come from that
	// issuer, so it is refused whatever AdoptLegacy says, see checkBinding.
	LegacyIssuer *string
}

func (l *Login) store() TokenStore {
	if l.Store != nil {
		return l.Store
	}
	return FileTokenStore{Dir: l.Dir}
}

// keycloakHTTPTimeout bounds each request to Keycloak: discovery, token, device
// authorization and every device-flow poll. It is per request, not for the whole
// wait, so a Keycloak that accepts the TCP connection and then says nothing
// cannot hang `sshtrust ssh/cert/status` until Ctrl-C (R6-02). A variable so the
// tests can shorten it.
var keycloakHTTPTimeout = 30 * time.Second

// keycloakCtx returns ctx with the HTTP client every Keycloak call of this file
// uses (go-oidc, oauth2): the client already in ctx (none in production, so the
// default one) with a timeout when it has none, and with redirects refused. A
// redirect would resend the refresh token, the authorization code or the PKCE
// verifier to wherever it points (R6-02). The client is copied, never changed.
func keycloakCtx(ctx context.Context) context.Context {
	hc := *httpClientFrom(ctx)
	if hc.Timeout == 0 {
		hc.Timeout = keycloakHTTPTimeout
	}
	hc.CheckRedirect = refuseRedirect
	return context.WithValue(ctx, oauth2.HTTPClient, &hc)
}

func (l *Login) oauth(ctx context.Context, redirect string) (*oauth2.Config, error) {
	p, err := oidc.NewProvider(ctx, l.Issuer)
	if err != nil {
		return nil, err
	}
	scopes := append([]string{oidc.ScopeOpenID, "offline_access"}, l.Scopes...)
	ep := p.Endpoint()
	// The refresh token and the authorization code are sent to the token endpoint
	// (checked like the revocation endpoint, R6-02).
	if _, err := checkKeycloakEndpoint("token_endpoint", ep.TokenURL); err != nil {
		return nil, err
	}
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
	if err := ValidateRequiredACR(l.ACR); err != nil {
		return nil, err
	}
	ctx = keycloakCtx(ctx)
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
	// The URL is opened by the OS (open, xdg-open, FileProtocolHandler): only
	// the transports Keycloak may use are accepted, nothing like file: or a
	// custom scheme (R5-04).
	if _, err := checkKeycloakEndpoint("authorization_endpoint", cfg.Endpoint.AuthURL); err != nil {
		return nil, err
	}
	verifier := oauth2.GenerateVerifier()
	state := randString()
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
	if l.ACR != "" {
		// Keycloak steps up to this LoA (MFA) before it issues the code.
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", l.ACR))
	}
	url := cfg.AuthCodeURL(state, opts...)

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

	// Printed cleaned (R6-02): the URL is Keycloak's text, and the browser still
	// gets the exact one.
	l.Out("Mở trình duyệt để đăng nhập:\n  %s\n", Clean(url))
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
	if err := ValidateRequiredACR(l.ACR); err != nil {
		return nil, err
	}
	ctx = keycloakCtx(ctx)
	cfg, err := l.oauth(ctx, "")
	if err != nil {
		return nil, err
	}
	// Keycloak's device grant does not take acr_values, so no step-up is asked
	// for here: the token may lack the MFA level the CA requires.
	if l.ACR != "" {
		l.Out("cảnh báo: CA yêu cầu mức xác thực %s (MFA), nhưng đăng nhập bằng mã thiết bị không yêu cầu được MFA: token có thể không đạt mức này. Nếu `connect` báo cần MFA, chạy `sshtrust login` (có trình duyệt).\n", Clean(l.ACR))
	}
	// Keycloak's discovery document carries device_authorization_endpoint;
	// go-oidc maps it into Endpoint.DeviceAuthURL. The device code is requested
	// there and the polling goes to the token endpoint, so it is checked first.
	if _, err := checkKeycloakEndpoint("device_authorization_endpoint", cfg.Endpoint.DeviceAuthURL); err != nil {
		return nil, err
	}
	da, err := cfg.DeviceAuth(ctx)
	if err != nil {
		return nil, explainLoginError(err)
	}
	// Both URLs are printed for the user to open: the same transport rule as the
	// browser login applies, and the text is cleaned (R5-03).
	if _, err := checkKeycloakEndpoint("verification_uri", da.VerificationURI); err != nil {
		return nil, err
	}
	l.Out("Truy cập %s và nhập mã: %s\n", Clean(da.VerificationURI), Clean(da.UserCode))
	if da.VerificationURIComplete != "" {
		if _, err := checkKeycloakEndpoint("verification_uri_complete", da.VerificationURIComplete); err != nil {
			return nil, err
		}
		l.Out("(hoặc mở thẳng: %s)\n", Clean(da.VerificationURIComplete))
	}
	tok, err := cfg.DeviceAccessToken(ctx, da)
	return tok, explainLoginError(err)
}

// Token returns a valid access token, refreshing from the cache when possible.
//
// The stored token is only ever presented to the issuer and client it was
// obtained from (see checkBinding): after the effective issuer changed it is
// deleted and a new login is required, nothing is sent to the new issuer.
func (l *Login) Token(ctx context.Context) (string, error) {
	ctx = keycloakCtx(ctx)
	tok, err := l.store().Load()
	if err != nil {
		if errors.Is(err, ErrNoToken) {
			return "", &loginRequiredError{msg: "chưa đăng nhập — chạy `sshtrust login`", err: err}
		}
		return "", fmt.Errorf("đọc token đã lưu: %w", err)
	}
	if berr := l.checkBinding(tok); berr != nil {
		return "", l.bindingFailure(berr)
	}
	cfg, err := l.oauth(ctx, "")
	if err != nil {
		return "", err
	}
	fresh, err := cfg.TokenSource(ctx, tok).Token()
	if err != nil {
		return "", &loginRequiredError{msg: "phiên hết hạn, chạy lại `sshtrust login`: " + Clean(err.Error()), err: err}
	}
	// A refresh response may omit id_token; keep the old one (an expired
	// id_token_hint is still fine for logout).
	if idTokenOf(fresh) == "" {
		fresh = withIDToken(fresh, idTokenOf(tok))
	}
	changed := fresh.AccessToken != tok.AccessToken || fresh.RefreshToken != tok.RefreshToken || idTokenOf(fresh) != idTokenOf(tok)
	// Save also records the binding (a refresh response carries none). A token
	// without a record gets it here, on its first successful use, so that a
	// later change of issuer is detected.
	if changed || !hasBinding(tok) {
		if err := l.Save(fresh); err != nil {
			// Still usable for this invocation; the next one will refresh again.
			l.Out("cảnh báo: không lưu được token mới: %s\n", Clean(err.Error()))
		}
	}
	return fresh.AccessToken, nil
}

// Save caches the token in the configured store (Keychain on macOS), recorded
// as obtained from the current issuer and client_id.
func (l *Login) Save(t *oauth2.Token) error {
	return l.store().Save(withBinding(t, l.Issuer, l.ClientID))
}

// errBinding explains why a stored token must not be presented to the
// effective issuer. field is "issuer" or "client_id" when the token was obtained
// from another one; "" when the token has no record and AdoptLegacy does not
// confirm the current values.
type errBinding struct {
	field          string
	oldVal, newVal string
}

func (e *errBinding) Error() string {
	// The issuer and client_id come from the CA's answer and from the token file:
	// cleaned here, since Logout prints this text (R6-01).
	if e.field == "" {
		return Clean(fmt.Sprintf("token đã lưu (phiên bản cũ) chưa ghi nhận issuer/client_id và chưa xác nhận được với cấu hình CA hiện tại (%s), chạy lại `sshtrust login`", clip(e.newVal)))
	}
	return Clean(fmt.Sprintf("%s đổi từ %s sang %s, chạy lại `sshtrust login`", e.field, clip(e.oldVal), clip(e.newVal)))
}

// hasBinding reports whether tok records both the issuer and the client_id it
// was obtained from (tokens stored by older versions record neither).
func hasBinding(tok *oauth2.Token) bool {
	bi, bc := bindingOf(tok)
	return bi != "" && bc != ""
}

// checkBinding decides whether tok may be sent to the effective issuer and
// client. A token records the issuer and client_id it came from; if either
// differs from the current one it was issued by someone else, and sending its
// refresh token or id_token_hint there would hand a credential to a third
// party (a CA that starts publishing another issuer, a changed ca_url, a
// compromised discovery answer). A token without a record (stored by an older
// version) is accepted only when AdoptLegacy confirms the current values, and
// never when LegacyIssuer (the issuer an older config.json named) differs.
func (l *Login) checkBinding(tok *oauth2.Token) *errBinding {
	if !hasBinding(tok) {
		if l.LegacyIssuer != nil && *l.LegacyIssuer != l.Issuer {
			return &errBinding{field: "issuer", oldVal: *l.LegacyIssuer, newVal: l.Issuer}
		}
		if l.AdoptLegacy {
			return nil
		}
		return &errBinding{newVal: l.Issuer}
	}
	bi, bc := bindingOf(tok)
	if bi != l.Issuer {
		return &errBinding{field: "issuer", oldVal: bi, newVal: l.Issuer}
	}
	if bc != l.ClientID {
		return &errBinding{field: "client_id", oldVal: bc, newVal: l.ClientID}
	}
	return nil
}

// bindingFailure turns a failed check into the error of Token(). The token is
// deleted in every case: one from another issuer must never be sent anywhere,
// and one that cannot be confirmed is of no use until the user logs in again.
func (l *Login) bindingFailure(e *errBinding) error {
	msg := e.Error()
	if err := l.store().Delete(); err != nil {
		msg += " (không xóa được token cục bộ: " + Clean(err.Error()) + ")"
	} else {
		msg += " (đã xóa token cục bộ; không gửi token tới issuer hiện tại)"
	}
	return &loginRequiredError{msg: msg, err: ErrLoginRequired}
}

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
			if berr := l.checkBinding(tok); berr != nil {
				// Never present the old issuer's tokens to the new one.
				l.Out("cảnh báo: %s; không gửi token tới issuer hiện tại, chỉ xóa token cục bộ\n", berr)
			} else {
				l.endRemoteSession(ctx, tok)
			}
		}
	}
	return l.store().Delete()
}

const ssoWarning = "không kết thúc được phiên Keycloak (%s); lần đăng nhập sau có thể không hỏi mật khẩu\n"

// endRemoteSession revokes the refresh token and asks the browser to end the
// Keycloak SSO session. It reports its outcome via l.Out and never fails.
func (l *Login) endRemoteSession(ctx context.Context, tok *oauth2.Token) {
	ctx, cancel := context.WithTimeout(keycloakCtx(ctx), logoutTimeout)
	defer cancel()
	p, err := oidc.NewProvider(ctx, l.Issuer)
	if err != nil {
		l.Out("cảnh báo: "+ssoWarning, Clean(err.Error()))
		return
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
		Revocation string `json:"revocation_endpoint"`
	}
	if err := p.Claims(&meta); err != nil {
		l.Out("cảnh báo: "+ssoWarning, Clean(err.Error()))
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
		revokeErr = l.revoke(ctx, meta.Revocation, l.ClientID, tok.RefreshToken)
		revoked = revokeErr == nil
	}
	if revokeErr != nil {
		l.Out("cảnh báo: không thu hồi được refresh token trên Keycloak (%s)\n", Clean(revokeErr.Error()))
	}

	target, err := endSessionURL(meta.EndSession, l.ClientID, idTokenOf(tok))
	if err != nil {
		l.Out("cảnh báo: "+ssoWarning, Clean(err.Error()))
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
		l.Out("cảnh báo: "+ssoWarning, Clean("không mở được trình duyệt: "+openErr.Error()))
		return
	}
	if revoked {
		l.Out("Đã đăng xuất cả Keycloak: thu hồi refresh token và mở trình duyệt để kết thúc phiên SSO.\n")
	} else {
		l.Out("Đã mở trình duyệt để kết thúc phiên SSO của Keycloak.\n")
	}
}

// checkKeycloakEndpoint validates an endpoint taken from the Keycloak discovery
// document before the client sends anything to it (the refresh token for
// revocation, the id_token_hint for logout). Same transport rule as
// IssuerIsInsecure: https, or http on a loopback host only.
func checkKeycloakEndpoint(name, endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%s không hợp lệ: %q", name, clip(endpoint))
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("%s dùng http với host không phải localhost: không gửi token qua kết nối không mã hóa", name)
	}
	return u, nil
}

// endSessionURL builds the RP-initiated logout URL. id_token_hint lets
// Keycloak skip its confirmation page; without it (tokens stored by older
// versions) Keycloak asks the user to confirm.
func endSessionURL(endpoint, clientID, idToken string) (string, error) {
	if endpoint == "" {
		return "", errors.New("Keycloak không công bố end_session_endpoint")
	}
	u, err := checkKeycloakEndpoint("end_session_endpoint", endpoint)
	if err != nil {
		return "", err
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
func (l *Login) revoke(ctx context.Context, endpoint, clientID, refreshToken string) error {
	// Checked before any request: the refresh token is about to be sent there.
	if _, err := checkKeycloakEndpoint("revocation_endpoint", endpoint); err != nil {
		return err
	}
	form := url.Values{
		"client_id":       {clientID},
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Use the same HTTP client go-oidc/oauth2 would (honours ctx overrides), but
	// never follow a redirect: a 307/308 would resend this form, with the refresh
	// token, to wherever it points (R5-04).
	hc := *httpClientFrom(ctx)
	hc.CheckRedirect = refuseRedirect
	resp, err := hc.Do(req)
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

// ACRMismatch reports whether accessToken does not carry the required acr; got
// is the acr the token has ("" when it has none). It decodes the payload of a
// JWT without checking the signature, so it only serves a warning to the user,
// never a security decision. An opaque or undecodable token reports no mismatch.
func ACRMismatch(required, accessToken string) (got string, mismatch bool) {
	if required == "" {
		return "", false
	}
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", false
	}
	var claims struct {
		ACR any `json:"acr"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", false
	}
	switch v := claims.ACR.(type) {
	case nil:
	case string:
		got = v
	default:
		got = fmt.Sprint(v)
	}
	return got, got != required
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
