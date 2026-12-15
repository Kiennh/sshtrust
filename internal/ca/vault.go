package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// VaultIssuer delegates signing to HashiCorp Vault's SSH secrets engine, so the
// CA private key never leaves Vault. SSHTrust still decides *what* to sign
// (principals, TTL, key ID); Vault roles must allow those values
// (allow_user_key_ids=true, allowed_users="*", max_ttl >= policy max).
//
// Vault layout (see deploy/vault/setup.sh):
//
//	<mount>/sign/<userRole>   -> user certificates
//	<mount>/sign/<hostRole>   -> host certificates (separate mount recommended)
//
// Token lifetime: RunTokenRenewal keeps a periodic token alive with
// auth/token/renew-self (see vault_token.go).
type VaultIssuer struct {
	Addr string // https://vault.evg.internal:8200
	// Token is the CA's Vault token (env SSHTRUST_VAULT_TOKEN, read once at
	// start): normally an orphan periodic token with policies "default" (for
	// lookup-self/renew-self) and "sshtrust-ca", renewed by RunTokenRenewal.
	// It is sent only in the X-Vault-Token header and must never be logged
	// or put in an error.
	Token     string
	UserMount string // e.g. "ssh-user"
	UserRole  string // e.g. "sshtrust-user"
	HostMount string // e.g. "ssh-host"
	HostRole  string // e.g. "sshtrust-host"
	// HTTP is the client for Vault; nil means a 10s-timeout client. Redirects
	// are never followed whatever its CheckRedirect (see client).
	HTTP *http.Client
	// Log receives token renewal and token rejection messages; nil means
	// slog.Default().
	Log *slog.Logger

	userCA ssh.PublicKey
	hostCA ssh.PublicKey

	// Injected by tests; nil means the real clock / timer.
	clock func() time.Time
	sleep func(ctx context.Context, d time.Duration) bool

	authLogMu    sync.Mutex
	authLoggedAt time.Time // last "token rejected" ERROR from sign
}

// ErrVaultTokenRejected: Vault answered 401/403 to a request made with the
// CA token (expired, revoked, or missing a policy).
var ErrVaultTokenRejected = errors.New("vault từ chối token của CA")

// authRejectLogWindow: sign logs a rejected token at most once per window,
// so a dead token does not produce one ERROR per request.
const authRejectLogWindow = time.Minute

// Init fetches the user CA public key, and the host CA public key when a host
// mount is configured, from Vault. A configured host mount whose public key
// cannot be read is an error: host signing through it would fail too.
func (v *VaultIssuer) Init(ctx context.Context) error {
	if v.HTTP == nil {
		v.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	pk, err := v.publicKey(ctx, v.UserMount)
	if err != nil {
		return fmt.Errorf("user CA: %w", err)
	}
	v.userCA = pk
	if v.HostMount != "" {
		hk, err := v.publicKey(ctx, v.HostMount)
		if err != nil {
			return fmt.Errorf("host CA: %w", err)
		}
		if sameKey(v.userCA, hk) {
			return errSharedCAKey
		}
		v.hostCA = hk
	}
	return nil
}

// publicKey reads <mount>/public_key (unauthenticated in Vault's SSH engine).
func (v *VaultIssuer) publicKey(ctx context.Context, mount string) (ssh.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.Addr+"/v1/"+mount+"/public_key", nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := redirectErr(req, resp); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, 64<<10)); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault %s/public_key: %s", mount, resp.Status)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(buf.Bytes())
	if err != nil {
		return nil, err
	}
	return pk, nil
}

func (v *VaultIssuer) UserCAPublicKey() ssh.PublicKey { return v.userCA }

// HostCAPublicKey is nil when no host mount is configured.
func (v *VaultIssuer) HostCAPublicKey() ssh.PublicKey { return v.hostCA }

func (v *VaultIssuer) IssueUser(ctx context.Context, r UserCertRequest) (*ssh.Certificate, error) {
	if r.PublicKey == nil || r.KeyID == "" || len(r.Principals) == 0 || r.TTL <= 0 {
		return nil, errors.New("ca: incomplete user cert request")
	}
	if err := checkNames("principal", r.Principals); err != nil {
		return nil, err
	}
	ext := r.Extensions
	if ext == nil {
		ext = DefaultUserExtensions()
	}
	body := map[string]any{
		"public_key":       string(ssh.MarshalAuthorizedKey(r.PublicKey)),
		"cert_type":        "user",
		"valid_principals": strings.Join(r.Principals, ","),
		"ttl":              r.TTL.String(),
		"key_id":           r.KeyID,
		"extensions":       ext,
	}
	want := certExpect{key: r.PublicKey, certType: ssh.UserCert, keyID: r.KeyID, principals: r.Principals,
		ttl: r.TTL, ca: v.userCA, extensions: ext}
	crit, err := criticalOptions(r)
	if err != nil {
		return nil, err
	}
	if len(crit) > 0 {
		// The role must list every key in allowed_critical_options
		// (source-address,force-command); verifyCert below refuses a
		// certificate whose critical options differ from these.
		body["critical_options"] = crit
		want.criticalOptions = crit
	}
	return v.sign(ctx, v.UserMount, v.UserRole, body, want)
}

func (v *VaultIssuer) IssueHost(ctx context.Context, r HostCertRequest) (*ssh.Certificate, error) {
	if r.PublicKey == nil || len(r.Hostnames) == 0 || r.TTL <= 0 {
		return nil, errors.New("ca: incomplete host cert request")
	}
	if err := checkNames("hostname", r.Hostnames); err != nil {
		return nil, err
	}
	body := map[string]any{
		"public_key":       string(ssh.MarshalAuthorizedKey(r.PublicKey)),
		"cert_type":        "host",
		"valid_principals": strings.Join(r.Hostnames, ","),
		"ttl":              r.TTL.String(),
	}
	// Vault chooses the key ID of a host certificate; it is not pinned.
	want := certExpect{key: r.PublicKey, certType: ssh.HostCert, principals: r.Hostnames, ttl: r.TTL, ca: v.hostCA}
	return v.sign(ctx, v.HostMount, v.HostRole, body, want)
}

func (v *VaultIssuer) sign(ctx context.Context, mount, role string, body map[string]any, want certExpect) (*ssh.Certificate, error) {
	b, _ := json.Marshal(body)
	status, raw, err := v.do(ctx, http.MethodPost, fmt.Sprintf("%s/sign/%s", mount, role), b)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			SignedKey string `json:"signed_key"`
		} `json:"data"`
		Errors []string `json:"errors"`
	}
	decErr := json.Unmarshal(raw, &out)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		v.logTokenRejected(mount, role, status, out.Errors)
		return nil, fmt.Errorf("%w (HTTP %d khi ký qua %s/sign/%s): token có thể đã hết hạn, bị thu hồi hoặc thiếu policy sshtrust-ca; "+
			"tạo token mới, đặt vào SSHTRUST_VAULT_TOKEN rồi khởi động lại CA", ErrVaultTokenRejected, status, mount, role)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("vault sign: HTTP %d %v", status, out.Errors)
	}
	if decErr != nil {
		return nil, decErr
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(out.Data.SignedKey))
	if err != nil {
		return nil, err
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("vault returned a non-certificate key")
	}
	// Never hand out what Vault returned without checking it is what was asked
	// for (a misconfigured role or a wrong mount must not widen a certificate).
	if err := v.verifyCert(cert, want); err != nil {
		v.logger().Error("vault returned a certificate that does not match the request; refused",
			"path", mount+"/sign/"+role, "err", err)
		return nil, fmt.Errorf("vault trả chứng chỉ không khớp yêu cầu, CA từ chối: %w", err)
	}
	return cert, nil
}

// certExpect is what a Vault-signed certificate must contain.
type certExpect struct {
	key             ssh.PublicKey
	certType        uint32
	keyID           string // "" = not pinned
	principals      []string
	ttl             time.Duration
	ca              ssh.PublicKey // key that must have signed it
	criticalOptions map[string]string
	extensions      map[string]string
}

// certTimeSlack is the clock difference tolerated between this CA and Vault
// when checking the validity window of a signed certificate.
const certTimeSlack = 2 * time.Minute

// verifyCert checks cert against want (docs/vi/dev/keys.md section 8): key, type, key
// ID, exact principal set, signing key and signature, validity window (never
// longer than the requested TTL plus slack), critical options and extensions.
func (v *VaultIssuer) verifyCert(cert *ssh.Certificate, want certExpect) error {
	if want.ca == nil {
		return errors.New("chưa có khóa công khai của CA (Init chưa chạy hoặc thiếu mount) để kiểm chữ ký")
	}
	// Serial 0 cannot go on a KRL (ssh-keygen -k rejects it), so a cert with
	// it could never be revoked (R2-04).
	if cert.Serial == 0 {
		return errors.New("serial của chứng chỉ là 0 (không thu hồi được qua KRL)")
	}
	if cert.CertType != want.certType {
		return fmt.Errorf("sai loại chứng chỉ (%d, cần %d)", cert.CertType, want.certType)
	}
	if cert.Key == nil || !sameKey(cert.Key, want.key) {
		return errors.New("khóa công khai trong chứng chỉ khác khóa đã yêu cầu")
	}
	if want.keyID != "" && cert.KeyId != want.keyID {
		return fmt.Errorf("key id %q khác yêu cầu %q", cert.KeyId, want.keyID)
	}
	if !sameSet(cert.ValidPrincipals, want.principals) {
		return fmt.Errorf("principals %q khác yêu cầu %q", cert.ValidPrincipals, want.principals)
	}
	if !sameKey(cert.SignatureKey, want.ca) {
		return errors.New("chứng chỉ không do khóa CA đã nạp ký")
	}
	now := v.now()
	// ValidBefore as uint64: CertTimeInfinity and huge values fail this.
	if limit := uint64(now.Add(want.ttl + certTimeSlack).Unix()); cert.ValidBefore > limit {
		return fmt.Errorf("hạn dùng vượt TTL yêu cầu (%s)", want.ttl)
	}
	if cert.ValidBefore <= uint64(now.Unix()) {
		return errors.New("chứng chỉ đã hết hạn")
	}
	if cert.ValidAfter > uint64(now.Add(certTimeSlack).Unix()) || cert.ValidAfter >= cert.ValidBefore {
		return errors.New("khoảng hiệu lực không hợp lệ")
	}
	if !maps.Equal(cert.CriticalOptions, want.criticalOptions) {
		return fmt.Errorf("critical options %v khác yêu cầu %v", cert.CriticalOptions, want.criticalOptions)
	}
	if !maps.Equal(cert.Extensions, want.extensions) {
		return fmt.Errorf("extensions %v khác yêu cầu %v", cert.Extensions, want.extensions)
	}
	// Signature: the time of the check is the cert's own ValidAfter, because the
	// window was checked above with explicit slack.
	checker := ssh.CertChecker{
		SupportedCriticalOptions: slices.Collect(maps.Keys(want.criticalOptions)),
		Clock:                    func() time.Time { return time.Unix(int64(cert.ValidAfter), 0) },
	}
	if err := checker.CheckCert(want.principals[0], cert); err != nil {
		return fmt.Errorf("chữ ký không hợp lệ: %w", err)
	}
	return nil
}

// sameSet reports whether a and b hold the same strings, ignoring order and
// duplicates.
func sameSet(a, b []string) bool {
	norm := func(x []string) []string {
		c := slices.Clone(x)
		slices.Sort(c)
		return slices.Compact(c)
	}
	return slices.Equal(norm(a), norm(b))
}

// logTokenRejected logs at most once per authRejectLogWindow. Vault's error
// strings ("permission denied") never contain the token.
func (v *VaultIssuer) logTokenRejected(mount, role string, status int, vaultErrors []string) {
	now := v.now()
	v.authLogMu.Lock()
	if !v.authLoggedAt.IsZero() && now.Sub(v.authLoggedAt) < authRejectLogWindow {
		v.authLogMu.Unlock()
		return
	}
	v.authLoggedAt = now
	v.authLogMu.Unlock()
	v.logger().Error("vault rejected the CA token: certificate signing is failing; the token is likely expired or revoked "+
		"(or lacks policy sshtrust-ca); rotate SSHTRUST_VAULT_TOKEN and restart the CA",
		"status", status, "path", mount+"/sign/"+role, "vault_errors", vaultErrors,
		"log_suppressed_for", authRejectLogWindow.String())
}

// do sends an authenticated request to /v1/<path> and returns the status and
// body (bounded). The token goes only into the header.
func (v *VaultIssuer) do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.Addr+"/v1/"+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Token", v.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := v.client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if err := redirectErr(req, resp); err != nil {
		return 0, nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

// client returns a copy of v.HTTP that never follows redirects: Go forwards
// custom headers such as X-Vault-Token to the redirect target (any host, even
// https -> http) and resends POST bodies on 307/308 (review V2). A shallow
// copy shares the Transport (connection pool) and needs no locking.
func (v *VaultIssuer) client() *http.Client {
	var c http.Client
	if v.HTTP != nil {
		c = *v.HTTP
	} else {
		c.Timeout = 10 * time.Second
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// maxRedirectPath bounds the Location path echoed in errors.
const maxRedirectPath = 128

// redirectErr turns a 3xx answer into an error. A real redirect names only
// the target's scheme, host and path (no userinfo, query or fragment; a long
// path is cut). A 3xx that is no redirect (304, or no valid Location) is
// reported as an unexpected status instead of a bogus "redirect to ...".
func redirectErr(req *http.Request, resp *http.Response) error {
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return nil
	}
	rawLoc := resp.Header.Get("Location")
	loc, err := req.URL.Parse(rawLoc)
	if resp.StatusCode == http.StatusNotModified || rawLoc == "" || err != nil || loc.Host == "" {
		return fmt.Errorf("vault trả HTTP 3xx bất thường (%d) cho %s; CA không theo redirect, "+
			"kiểm tra địa chỉ Vault (signer.vault.addr trong ca.yaml, api_addr của Vault)", resp.StatusCode, req.URL.Path)
	}
	path := loc.Path
	if len(path) > maxRedirectPath {
		path = path[:maxRedirectPath] + "..."
	}
	target := (&url.URL{Scheme: loc.Scheme, Host: loc.Host, Path: path}).String()
	return fmt.Errorf("vault trả redirect (HTTP %d) tới %s cho %s; CA không theo redirect, "+
		"kiểm tra địa chỉ Vault (signer.vault.addr trong ca.yaml, api_addr của Vault)", resp.StatusCode, target, req.URL.Path)
}

func (v *VaultIssuer) logger() *slog.Logger {
	if v.Log != nil {
		return v.Log
	}
	return slog.Default()
}

func (v *VaultIssuer) now() time.Time {
	if v.clock != nil {
		return v.clock()
	}
	return time.Now()
}
