package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Client config discovery: the CA publishes the public parts of the client
// configuration (OIDC issuer, client id, host pattern) at GET /v1/client-config
// so that the only thing a user has to set is ca_url.
//
// Trust: whoever can answer this request chooses the issuer the user will type
// a password into. The CA URL therefore must be https (http only for loopback,
// like public_url on the CA), redirects to another host are refused, and every
// field is validated before it is used or cached. The CA is the only source of
// issuer, client_id and host_pattern: nothing can override them on the client.

const (
	discoveryFile = "discovery.json"
	// DiscoveryTTL is how long a cached discovery answer is used without asking
	// the CA again.
	DiscoveryTTL = 12 * time.Hour
	// DiscoveryMaxStale bounds how old a cached answer may be when it is used
	// because the CA cannot be asked (see Discoverer.Get).
	DiscoveryMaxStale = 7 * 24 * time.Hour

	discoveryPath      = "/v1/client-config"
	discoveryTimeout   = 10 * time.Second
	discoveryMaxBody   = 64 << 10
	maxHostPatternLen  = 1024
	maxDiscoveryIssuer = 2048
)

// clientIDRe is the shape the CA accepts for a client_id (same pattern as
// keycloakadmin.ClientIDPattern; not imported to keep the client free of the
// CA's dependencies).
var clientIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrDiscoveryUnsupported means the CA has no /v1/client-config (older CA): the
// caller must ask for a CA that provides it.
var ErrDiscoveryUnsupported = errors.New("CA không hỗ trợ /v1/client-config (CA cũ)")

// errRedirectRefused marks a redirect the discovery client refused: an attacker
// may be behind it, so it is never a reason to fall back to the cache.
var errRedirectRefused = errors.New("chuyển hướng bị từ chối")

// DiscoveryStatusError is an unexpected HTTP status from /v1/client-config
// (404 is ErrDiscoveryUnsupported instead).
type DiscoveryStatusError struct{ Code int }

func (e *DiscoveryStatusError) Error() string {
	return fmt.Sprintf("HTTP %d %s", e.Code, http.StatusText(e.Code))
}

// bodyReadError is a failure while reading the answer (connection dropped).
type bodyReadError struct{ err error }

func (e *bodyReadError) Error() string { return e.err.Error() }
func (e *bodyReadError) Unwrap() error { return e.err }

// ClientDiscovery is the public client configuration published by the CA.
// HostPattern may be empty (the CA has no host_allow configured).
type ClientDiscovery struct {
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	HostPattern string `json:"host_pattern,omitempty"`
	// RequiredACR is the acr the CA demands for sensitive principals (API
	// 0.15.0). Sent as acr_values on login; empty means no requirement.
	RequiredACR string `json:"required_acr,omitempty"`
}

// Validate checks every field; it is applied to network answers and to the
// cache file alike. The issuer must be https, or http on loopback.
func (d *ClientDiscovery) Validate() error {
	if err := ValidateIssuer(d.Issuer); err != nil {
		return err
	}
	if IssuerIsInsecure(d.Issuer) {
		return fmt.Errorf("issuer %q không dùng https (http chỉ cho localhost)", clip(d.Issuer))
	}
	if err := ValidateClientID(d.ClientID); err != nil {
		return err
	}
	if d.HostPattern != "" {
		if err := ValidateHostPattern(d.HostPattern); err != nil {
			return err
		}
	}
	return ValidateRequiredACR(d.RequiredACR)
}

// acrRe is the shape accepted for required_acr: the Keycloak LoA values the CA
// uses ("1", "2", ...). The value goes into the authorization URL and into a
// warning, so anything else is refused.
var acrRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidateRequiredACR accepts an empty value (no requirement) or a short token
// of letters, digits, '.', '_' and '-'.
func ValidateRequiredACR(s string) error {
	if s == "" || acrRe.MatchString(s) {
		return nil
	}
	return fmt.Errorf("required_acr không hợp lệ (chỉ gồm chữ, số, '.', '_', '-', tối đa 64 ký tự): %q", clip(s))
}

// ValidateIssuer checks the shape of an OIDC issuer URL: http(s), a host, no
// userinfo, query, fragment or whitespace/control characters. It does not
// judge the transport (see IssuerIsInsecure).
func ValidateIssuer(s string) error {
	if s == "" || len(s) > maxDiscoveryIssuer {
		return fmt.Errorf("issuer không hợp lệ: %q", clip(s))
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("issuer không hợp lệ (chứa khoảng trắng hoặc ký tự điều khiển): %q", clip(s))
		}
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("issuer không hợp lệ: %q", clip(s))
	}
	return nil
}

// IssuerIsInsecure reports an issuer over plain http on a non-loopback host
// (same rule as checkDiscoveryURL for ca_url): passwords and tokens would
// travel unencrypted. A syntactically invalid issuer is not reported here.
func IssuerIsInsecure(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "http" && !isLoopbackHost(u.Hostname())
}

// ValidateClientID checks a Keycloak client_id: the pattern the CA uses.
func ValidateClientID(s string) error {
	if !clientIDRe.MatchString(s) {
		return fmt.Errorf("client_id không hợp lệ (chỉ gồm chữ, số, '.', '_', '-', tối đa 128 ký tự): %q", clip(s))
	}
	return nil
}

// ValidateHostPattern accepts the ssh known_hosts pattern syntax and nothing
// that could break out of the "@cert-authority <pattern> <key>" line: printable
// ASCII without spaces. A newline would let the value inject further
// known_hosts lines.
func ValidateHostPattern(s string) error {
	if s == "" || len(s) > maxHostPatternLen {
		return fmt.Errorf("host_pattern không hợp lệ (độ dài %d)", len(s))
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\n' || c == '\r' || c < ' ' || c == 0x7f:
			return fmt.Errorf("host_pattern không hợp lệ: chứa xuống dòng hoặc ký tự điều khiển (%q)", clip(s))
		case c == ' ' || c >= 0x80:
			return fmt.Errorf("host_pattern không hợp lệ: chứa khoảng trắng hoặc ký tự ngoài ASCII (%q)", clip(s))
		}
	}
	return nil
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// CheckCAURL applies the ca_url transport rule (https, or http on loopback
// only) to every CA request, not just discovery.
func CheckCAURL(caURL string) error {
	_, err := checkDiscoveryURL(caURL)
	return err
}

// checkDiscoveryURL refuses to discover over a channel an attacker can alter.
func checkDiscoveryURL(caURL string) (*url.URL, error) {
	u, err := url.Parse(caURL)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("ca_url không hợp lệ: %q", clip(caURL))
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
	default:
		return nil, errors.New("ca_url không dùng https nên không tự lấy cấu hình từ CA (kẻ tấn công trên đường truyền có thể đổi issuer)")
	}
	return u, nil
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// discoveryHTTPClient follows redirects only within the same host (and never
// from https to http).
func discoveryHTTPClient(base *http.Client) *http.Client {
	c := &http.Client{Timeout: discoveryTimeout}
	if base != nil {
		cp := *base
		c = &cp
		if c.Timeout == 0 || c.Timeout > discoveryTimeout {
			c.Timeout = discoveryTimeout
		}
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("quá nhiều chuyển hướng: %w", errRedirectRefused)
		}
		first := via[0].URL
		if req.URL.Host != first.Host || (first.Scheme == "https" && req.URL.Scheme != "https") {
			return fmt.Errorf("CA chuyển hướng sang %s, bị từ chối: %w", req.URL.Host, errRedirectRefused)
		}
		return nil
	}
	return c
}

// FetchClientConfig asks the CA for its client configuration. hc may be nil.
func FetchClientConfig(ctx context.Context, caURL string, hc *http.Client) (*ClientDiscovery, error) {
	base, err := checkDiscoveryURL(caURL)
	if err != nil {
		return nil, err
	}
	u := *base
	u.Path = strings.TrimRight(u.Path, "/") + discoveryPath
	u.RawQuery, u.Fragment = "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := discoveryHTTPClient(hc).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, discoveryMaxBody))
		return nil, ErrDiscoveryUnsupported
	case resp.StatusCode != http.StatusOK:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, discoveryMaxBody))
		return nil, &DiscoveryStatusError{Code: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, discoveryMaxBody+1))
	if err != nil {
		return nil, &bodyReadError{err}
	}
	if len(b) > discoveryMaxBody {
		return nil, errors.New("phản hồi quá lớn")
	}
	var d ClientDiscovery
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("phản hồi không phải JSON hợp lệ: %w", err)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

// DiscoveryCache is ~/.sshtrust/discovery.json. It is separate from config.json
// on purpose: the CA's answer is never written back as user configuration.
type DiscoveryCache struct {
	CAURL     string    `json:"ca_url"`
	FetchedAt time.Time `json:"fetched_at"`
	ClientDiscovery
}

// LoadDiscoveryCache reads the cache; a cache for another ca_url, an unreadable
// or an invalid file counts as absent (ErrNoCache).
func LoadDiscoveryCache(dir, caURL string) (*DiscoveryCache, error) {
	b, err := os.ReadFile(filepath.Join(dir, discoveryFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCache
	}
	if err != nil {
		return nil, err
	}
	var c DiscoveryCache
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCache, err)
	}
	if c.CAURL != caURL || c.Validate() != nil {
		return nil, ErrNoCache
	}
	return &c, nil
}

// SaveDiscoveryCache writes the cache atomically with mode 0600.
func SaveDiscoveryCache(dir string, c *DiscoveryCache) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, discoveryFile), b, 0o600)
}

// Fresh reports whether the cache is younger than ttl (and not from the future).
func (c *DiscoveryCache) Fresh(now time.Time, ttl time.Duration) bool {
	return c != nil && !c.FetchedAt.After(now.Add(time.Minute)) && now.Sub(c.FetchedAt) < ttl
}

// Discoverer resolves the CA's client configuration through the cache.
type Discoverer struct {
	Dir   string
	CAURL string
	HTTP  *http.Client     // nil: default client
	Now   func() time.Time // nil: time.Now
	Warn  func(msg string) // short notices (stale cache in use); nil: silent
}

func (d *Discoverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Cached returns the cached answer for CAURL (stale or not) without any
// network access, or nil.
func (d *Discoverer) Cached() *ClientDiscovery {
	if c, err := LoadDiscoveryCache(d.Dir, d.CAURL); err == nil {
		return &c.ClientDiscovery
	}
	return nil
}

// transientKind classifies a fetch failure: the only failures after which an
// old answer may stand in for the CA's are "the CA is unreachable" (network:
// connection, DNS, timeout) and "the CA is broken" (HTTP 5xx). A 404 (CA too
// old), another status, a refused redirect or a payload that was received and
// rejected say something about the CA's current answer; falling back to what it
// said before would hide that.
type transientKind int

const (
	notTransient transientKind = iota
	serverError                // HTTP 5xx
	networkError               // could not reach the CA
)

func classifyFetchError(err error) transientKind {
	if errors.Is(err, errRedirectRefused) || errors.Is(err, ErrDiscoveryUnsupported) {
		return notTransient
	}
	var se *DiscoveryStatusError
	if errors.As(err, &se) {
		if se.Code >= 500 {
			return serverError
		}
		return notTransient
	}
	var ue *url.Error
	var be *bodyReadError
	if errors.As(err, &ue) || errors.As(err, &be) {
		return networkError
	}
	return notTransient
}

// Get returns the CA's client configuration. A fresh cache is used as is unless
// force is set.
//
// When the CA cannot be asked, the cached answer for the same ca_url stands in
// only if (a) the failure is transient (network error or HTTP 5xx; not a 404 or
// a rejected payload), (b) the cache is at most DiscoveryMaxStale old, and
// (c) with force (`login`, which is where the user picks the issuer to type a
// password into) the failure is a network error, not a CA that answered. The
// reasons are spelled out in the warning. Otherwise the error is returned; for
// a CA without the endpoint it wraps ErrDiscoveryUnsupported.
func (d *Discoverer) Get(ctx context.Context, force bool) (*ClientDiscovery, error) {
	// An unsafe ca_url is refused outright: no cache is trusted for it either.
	if _, err := checkDiscoveryURL(d.CAURL); err != nil {
		return nil, err
	}
	now := d.now()
	cache, _ := LoadDiscoveryCache(d.Dir, d.CAURL)
	if !force && cache.Fresh(now, DiscoveryTTL) {
		return &cache.ClientDiscovery, nil
	}
	got, err := FetchClientConfig(ctx, d.CAURL, d.HTTP)
	if err != nil {
		if cache == nil || ctx.Err() != nil {
			return nil, err
		}
		kind := classifyFetchError(err)
		age := now.Sub(cache.FetchedAt)
		switch {
		case kind == notTransient:
			return nil, err
		case age < -time.Minute || age > DiscoveryMaxStale:
			return nil, fmt.Errorf("%w; bản cấu hình đã lưu quá cũ (tối đa %d ngày) nên không dùng", err, int(DiscoveryMaxStale/(24*time.Hour)))
		case force && kind != networkError:
			return nil, fmt.Errorf("%w; `login` không dùng bản đã lưu khi CA trả lỗi (chỉ khi không kết nối được)", err)
		}
		if d.Warn != nil {
			d.Warn(CleanLines(fmt.Sprintf("cảnh báo: không làm mới được cấu hình từ CA %s (%v); dùng bản đã lưu cách đây %s (tối đa %d ngày)",
				d.CAURL, err, age.Round(time.Minute), int(DiscoveryMaxStale/(24*time.Hour)))))
		}
		return &cache.ClientDiscovery, nil
	}
	if cache != nil && cache.Issuer != got.Issuer && d.Warn != nil {
		d.Warn(fmt.Sprintf("cảnh báo: CA %s đổi issuer từ %s sang %s", d.CAURL, clip(cache.Issuer), clip(got.Issuer)))
	}
	// Best effort: a read-only state dir must not break a working command.
	_ = SaveDiscoveryCache(d.Dir, &DiscoveryCache{CAURL: d.CAURL, FetchedAt: now, ClientDiscovery: *got})
	return got, nil
}
