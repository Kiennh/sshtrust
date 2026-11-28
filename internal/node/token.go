package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	maxTokenResponse = 64 << 10
	tokenSkew        = 30 * time.Second // refresh this long before expiry
	minTokenLife     = 10 * time.Second // lifetimes below this are treated as this
)

// ParseTokenURL validates the Keycloak token endpoint. Same rules as the CA
// URL: https, or http only with insecureDev (local stack); no credentials in
// the URL.
func ParseTokenURL(raw string, insecureDev bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("missing or invalid token URL (need https://host/realms/<realm>/protocol/openid-connect/token)")
	}
	if u.User != nil {
		return nil, errors.New("token URL must not contain credentials")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !insecureDev {
			return nil, errors.New("token URL uses http: refused (the client secret would travel unprotected); use https, or -insecure-dev for the local dev stack only")
		}
	default:
		return nil, fmt.Errorf("unsupported token URL scheme %q (need https)", u.Scheme)
	}
	return u, nil
}

// SecretFunc returns the client secret. It is called for every token request
// so a rotated secret file is picked up without a restart.
type SecretFunc func() (string, error)

// SecretFromFile reads the secret from path (surrounding whitespace trimmed).
// The content is never logged.
func SecretFromFile(path string) SecretFunc {
	return func() (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("reading client secret file: %w", err)
		}
		return nonEmptySecret(string(b))
	}
}

// SecretFromValue wraps a secret that came from the environment.
func SecretFromValue(v string) SecretFunc {
	return func() (string, error) { return nonEmptySecret(v) }
}

func nonEmptySecret(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("client secret is empty")
	}
	return s, nil
}

// TokenSource obtains and caches Keycloak access tokens for a service account
// (grant_type=client_credentials). Safe for concurrent use. Neither the secret
// nor the tokens are ever included in errors or logs.
type TokenSource struct {
	Client   *http.Client
	TokenURL string
	ClientID string
	Secret   SecretFunc
	Now      func() time.Time // for tests; nil = time.Now

	mu     sync.Mutex
	token  string
	expiry time.Time
}

func (ts *TokenSource) now() time.Time {
	if ts.Now != nil {
		return ts.Now()
	}
	return time.Now()
}

// Token returns a valid access token, fetching a new one when the cached one
// is close to expiry.
func (ts *TokenSource) Token(ctx context.Context) (string, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.token != "" && ts.now().Before(ts.expiry) {
		return ts.token, nil
	}
	tok, life, err := ts.fetch(ctx)
	if err != nil {
		return "", err
	}
	ts.token = tok
	ts.expiry = ts.now().Add(life - tokenSkew)
	return tok, nil
}

// Invalidate drops the cached token (call after a 401 from the CA).
func (ts *TokenSource) Invalidate() {
	ts.mu.Lock()
	ts.token, ts.expiry = "", time.Time{}
	ts.mu.Unlock()
}

// invalidateIf drops the cached token only if it is still tok. Several
// goroutines share one TokenSource: one of them may already have replaced the
// refused token, and that fresh token must not be thrown away.
func (ts *TokenSource) invalidateIf(tok string) {
	ts.mu.Lock()
	if ts.token == tok {
		ts.token, ts.expiry = "", time.Time{}
	}
	ts.mu.Unlock()
}

func (ts *TokenSource) fetch(ctx context.Context) (string, time.Duration, error) {
	secret, err := ts.Secret()
	if err != nil {
		return "", 0, err
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {ts.ClientID},
		"client_secret": {secret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, errors.New("building token request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sshtrust-node")
	resp, err := ts.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", 0, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponse+1))
	if err != nil {
		return "", 0, fmt.Errorf("token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("token endpoint answered %s", resp.Status)
	}
	if len(body) > maxTokenResponse {
		return "", 0, errors.New("token response too large")
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", 0, errors.New("token response is not valid JSON")
	}
	if tr.AccessToken == "" || (tr.TokenType != "" && !strings.EqualFold(tr.TokenType, "bearer")) {
		return "", 0, errors.New("token response has no bearer access_token")
	}
	life := time.Duration(tr.ExpiresIn) * time.Second
	if life < minTokenLife+tokenSkew {
		life = minTokenLife + tokenSkew
	}
	return tr.AccessToken, life, nil
}
