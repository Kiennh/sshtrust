package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MaxBody bounds any downloaded payload.
const MaxBody = 16 << 20

// NewHTTPClient returns the client used to talk to the CA. Redirects are
// refused when they change scheme (https -> http would drop transport
// protection) or host (the CA URL is configured explicitly; a redirect to
// another host is never legitimate for these endpoints) and are capped at 5.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: checkRedirect}
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme {
		return fmt.Errorf("refusing redirect that changes scheme (%s -> %s)", first.Scheme, req.URL.Scheme)
	}
	if !strings.EqualFold(req.URL.Host, first.Host) {
		return fmt.Errorf("refusing redirect that changes host (%s -> %s)", first.Host, req.URL.Host)
	}
	return nil
}

// ParseCAURL validates the configured CA base URL. https is required; plain
// http is accepted only with insecureDev (local docker-compose stack), because
// the user CA key and the KRL are trust anchors and must not travel unprotected.
func ParseCAURL(raw string, insecureDev bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("missing or invalid CA URL (need https://host)")
	}
	if u.User != nil {
		return nil, errors.New("CA URL must not contain credentials")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !insecureDev {
			return nil, errors.New("CA URL uses http: refused (user CA and KRL would be fetched without protection); use https, or -insecure-dev for the local dev stack only")
		}
	default:
		return nil, fmt.Errorf("unsupported CA URL scheme %q (need https)", u.Scheme)
	}
	return u, nil
}

// Fetch downloads url with a GET and returns the body. It fails on non-200,
// on bodies larger than MaxBody (never truncates silently) and on empty
// bodies.
func Fetch(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sshtrust-node")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("status %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBody {
		return nil, fmt.Errorf("response larger than %d bytes", MaxBody)
	}
	if len(b) == 0 {
		return nil, errors.New("empty response")
	}
	return b, nil
}

// WriteFileAtomic replaces path with data (temp file in the same directory,
// fsync, chmod, rename) and reports whether the content changed. If the file
// already holds identical bytes nothing is rewritten (only the mode is
// corrected). The previous file stays intact on any error.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) (changed bool, err error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm() != mode {
			if err := os.Chmod(path, mode); err != nil {
				return false, err
			}
		}
		return false, nil
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".sshtrust-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	// Best effort: persist the rename itself.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return true, nil
}
