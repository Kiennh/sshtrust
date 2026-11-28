package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
)

// staleTokenMarker is the start of the CA's refusal (403) for an access token
// issued before the node client's secret was rotated (CA 0.13.1,
// policy.ErrNodeTokenRotated). Access tokens stay valid offline until exp, so
// the CA rejects them by iat; the node answers by fetching a new token with the
// current secret.
const staleTokenMarker = "token cấp trước khi xoay secret"

// HTTPError is a non-200 answer from the CA.
type HTTPError struct {
	Status int
	Msg    string
	// Detail is the CA's own reason ({"error": "..."}), sanitized and cut short;
	// empty when the answer had none. It is not part of Error().
	Detail string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("CA answered %d %s", e.Status, e.Msg) }

// isStaleTokenRefusal reports whether err is the CA refusing a token that was
// issued before the client secret was rotated.
func isStaleTokenRefusal(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == http.StatusForbidden && strings.Contains(he.Detail, staleTokenMarker)
}

// CAClient calls the authenticated node endpoints of sshtrust-ca with a
// service-account bearer token.
type CAClient struct {
	HTTP   *http.Client
	Tokens *TokenSource
	// Log receives the token-refresh decisions (never the token or secret).
	// nil discards them.
	Log *slog.Logger
}

func (c *CAClient) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.New(slog.DiscardHandler)
}

// do sends the request and returns the body of a 200 answer. Bodies larger
// than maxResp fail (never truncated silently). A 401 drops the cached token
// so the next attempt asks Keycloak again.
//
// If the CA refuses the cached token because the client secret was rotated
// (isStaleTokenRefusal), do drops that token, fetches a new one with the
// current secret and retries exactly once. A second refusal is returned as is.
// Other 403s are not retried.
func (c *CAClient) do(ctx context.Context, method, url string, body []byte, maxResp int64) ([]byte, error) {
	tok, err := c.Tokens.Token(ctx)
	if err != nil {
		return nil, err
	}
	b, err := c.send(ctx, method, url, tok, body, maxResp)
	if !isStaleTokenRefusal(err) {
		return b, err
	}
	c.log().Warn("CA refused the cached token issued before the node client secret was rotated; fetching a new token and retrying once", "status", http.StatusForbidden)
	c.Tokens.invalidateIf(tok)
	tok, err = c.Tokens.Token(ctx)
	if err != nil {
		c.log().Error("fetching a new token after the secret rotation failed; the secret file must hold the current client secret", "err", err)
		return nil, fmt.Errorf("token after secret rotation: %w", err)
	}
	b, err = c.send(ctx, method, url, tok, body, maxResp)
	var he *HTTPError
	if isStaleTokenRefusal(err) && errors.As(err, &he) {
		c.log().Error("CA still refuses the new token after one retry; not retrying again", "status", he.Status, "detail", he.Detail)
	}
	return b, err
}

// send performs one request with bearer token tok.
func (c *CAClient) send(ctx context.Context, method, url, tok string, body []byte, maxResp int64) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sshtrust-node")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			c.Tokens.Invalidate()
		}
		eb, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var ce struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(eb, &ce)
		return nil, &HTTPError{Status: resp.StatusCode, Msg: http.StatusText(resp.StatusCode), Detail: trunc(ce.Error, 300)}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxResp {
		return nil, errors.New("response too large")
	}
	return b, nil
}
