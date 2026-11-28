package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// HTTPError is a non-200 answer from the CA.
type HTTPError struct {
	Status int
	Msg    string
	// Detail is the CA's own reason ({"error": "..."}), sanitized and cut short;
	// empty when the answer had none. It is not part of Error().
	Detail string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("CA answered %d %s", e.Status, e.Msg) }

// CAClient calls the authenticated node endpoints of sshtrust-ca with a
// service-account bearer token.
type CAClient struct {
	HTTP   *http.Client
	Tokens *TokenSource
}

// do sends the request and returns the body of a 200 answer. Bodies larger
// than maxResp fail (never truncated silently). A 401 drops the cached token
// so the next attempt asks Keycloak again.
func (c *CAClient) do(ctx context.Context, method, url string, body []byte, maxResp int64) ([]byte, error) {
	tok, err := c.Tokens.Token(ctx)
	if err != nil {
		return nil, err
	}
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
