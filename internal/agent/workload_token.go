package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Token sources of a workload (docs/vi/dev/plans/agent-clients.md section 7).
// The source is detected from the environment of the platform that runs the
// job; the token is held in memory for one command and is never written to the
// token store of a user, a file or a log.

// WorkloadAudience is the aud a platform token must carry for sshtrust-ca.
const WorkloadAudience = "sshtrust-ca"

// Source names (--source values).
const (
	WorkloadSourceAuto     = "auto"
	WorkloadSourceGitHub   = "github"
	WorkloadSourceGitLab   = "gitlab"
	WorkloadSourceFile     = "file"
	WorkloadSourceKeycloak = "keycloak"
)

// Environment variables that select a source.
const (
	envGitHubRequestURL   = "ACTIONS_ID_TOKEN_REQUEST_URL"
	envGitHubRequestToken = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
	envGitLabToken        = "SSHTRUST_ID_TOKEN"
	envTokenFile          = "SSHTRUST_ID_TOKEN_FILE"
	envKeycloakClientID   = "SSHTRUST_KEYCLOAK_CLIENT_ID"
	envKeycloakSecretFile = "SSHTRUST_KEYCLOAK_CLIENT_SECRET_FILE"
	envKeycloakTokenURL   = "SSHTRUST_KEYCLOAK_TOKEN_URL"
)

// maxWorkloadTokenBytes bounds a token or a platform answer that carries one.
const maxWorkloadTokenBytes = 64 << 10

// WorkloadTokenSource fetches a platform token on demand.
type WorkloadTokenSource struct {
	Kind  string
	fetch func(ctx context.Context) (string, error)
}

// Get returns a token for this command. The value must never be printed.
func (s *WorkloadTokenSource) Get(ctx context.Context) (string, error) {
	tok, err := s.fetch(ctx)
	if err != nil {
		return "", err
	}
	if !plausibleJWT(tok) {
		return "", workloadErr(WorkloadTokenError, "wl.err.token_format", s.Kind)
	}
	return tok, nil
}

// plausibleJWT checks the shape only (three dot-separated parts, no control or
// space characters); the CA verifies the signature and every claim.
func plausibleJWT(tok string) bool {
	if tok == "" || len(tok) > maxWorkloadTokenBytes || strings.Count(tok, ".") != 2 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if c := tok[i]; c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// ResolveWorkloadSource picks the source. choice is a --source value (auto when
// empty). Under auto exactly one source must be present in the environment; two
// or more are refused rather than guessed. getenv is os.Getenv in production; hc
// is used for the HTTPS requests of the GitHub and Keycloak sources (nil: a
// default client that refuses redirects).
func ResolveWorkloadSource(choice string, getenv func(string) string, hc *http.Client) (*WorkloadTokenSource, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	hc2 := *hc
	hc2.CheckRedirect = refuseRedirect // a redirect would carry the request token or secret on
	hc = &hc2

	var present []string
	if getenv(envGitHubRequestURL) != "" {
		present = append(present, WorkloadSourceGitHub)
	}
	if getenv(envGitLabToken) != "" {
		present = append(present, WorkloadSourceGitLab)
	}
	if getenv(envTokenFile) != "" {
		present = append(present, WorkloadSourceFile)
	}
	if getenv(envKeycloakClientID) != "" || getenv(envKeycloakSecretFile) != "" {
		present = append(present, WorkloadSourceKeycloak)
	}

	kind := choice
	switch choice {
	case "", WorkloadSourceAuto:
		switch len(present) {
		case 0:
			return nil, workloadErr(WorkloadTokenError, "wl.err.no_source")
		case 1:
			kind = present[0]
		default:
			return nil, workloadErr(WorkloadTokenError, "wl.err.multi_source", strings.Join(present, ", "))
		}
	case WorkloadSourceGitHub, WorkloadSourceGitLab, WorkloadSourceFile, WorkloadSourceKeycloak:
	default:
		return nil, workloadErr(WorkloadUsage, "wl.err.bad_source", Clean(choice))
	}

	switch kind {
	case WorkloadSourceGitHub:
		return githubSource(getenv, hc)
	case WorkloadSourceGitLab:
		tok := getenv(envGitLabToken)
		if tok == "" {
			return nil, workloadErr(WorkloadTokenError, "wl.err.source_env", envGitLabToken, kind)
		}
		return &WorkloadTokenSource{Kind: kind, fetch: func(context.Context) (string, error) { return tok, nil }}, nil
	case WorkloadSourceFile:
		path := getenv(envTokenFile)
		if path == "" {
			return nil, workloadErr(WorkloadTokenError, "wl.err.source_env", envTokenFile, kind)
		}
		return &WorkloadTokenSource{Kind: kind, fetch: func(context.Context) (string, error) {
			return readTokenFile(path)
		}}, nil
	default:
		return keycloakSource(getenv, hc)
	}
}

// githubSource requests an ID token from the Actions runner with the audience
// sshtrust-ca (the runner's request URL and bearer token are in the environment).
func githubSource(getenv func(string) string, hc *http.Client) (*WorkloadTokenSource, error) {
	raw := getenv(envGitHubRequestURL)
	reqTok := getenv(envGitHubRequestToken)
	if raw == "" || reqTok == "" {
		return nil, workloadErr(WorkloadTokenError, "wl.err.source_env", envGitHubRequestToken, WorkloadSourceGitHub)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, workloadErr(WorkloadTokenError, "wl.err.https_only", envGitHubRequestURL)
	}
	q := u.Query()
	q.Set("audience", WorkloadAudience)
	u.RawQuery = q.Encode()
	target := u.String()
	return &WorkloadTokenSource{Kind: WorkloadSourceGitHub, fetch: func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return "", workloadErr(WorkloadTokenError, "wl.err.token_fetch", WorkloadSourceGitHub, "0")
		}
		req.Header.Set("Authorization", "bearer "+reqTok)
		req.Header.Set("Accept", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return "", workloadErr(WorkloadRetry, "wl.err.token_fetch_network", WorkloadSourceGitHub)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", workloadErr(WorkloadTokenError, "wl.err.token_fetch", WorkloadSourceGitHub, strconv.Itoa(resp.StatusCode))
		}
		var body struct {
			Value string `json:"value"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxWorkloadTokenBytes)).Decode(&body); err != nil {
			return "", workloadErr(WorkloadTokenError, "wl.err.token_fetch", WorkloadSourceGitHub, strconv.Itoa(resp.StatusCode))
		}
		return body.Value, nil
	}}, nil
}

// keycloakSource uses the OAuth2 client credentials grant of a service account.
// The secret is read from a file that only its owner can read (0600), on every
// fetch, so a rotated secret needs no restart. The token endpoint is named
// explicitly: it is never derived from the user's own Keycloak login.
func keycloakSource(getenv func(string) string, hc *http.Client) (*WorkloadTokenSource, error) {
	clientID := getenv(envKeycloakClientID)
	secretPath := getenv(envKeycloakSecretFile)
	tokenURL := getenv(envKeycloakTokenURL)
	if clientID == "" {
		return nil, workloadErr(WorkloadTokenError, "wl.err.source_env", envKeycloakClientID, WorkloadSourceKeycloak)
	}
	if secretPath == "" {
		return nil, workloadErr(WorkloadTokenError, "wl.err.source_env", envKeycloakSecretFile, WorkloadSourceKeycloak)
	}
	if tokenURL == "" {
		return nil, workloadErr(WorkloadTokenError, "wl.err.source_env", envKeycloakTokenURL, WorkloadSourceKeycloak)
	}
	if u, err := url.Parse(tokenURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, workloadErr(WorkloadTokenError, "wl.err.https_only", envKeycloakTokenURL)
	}
	return &WorkloadTokenSource{Kind: WorkloadSourceKeycloak, fetch: func(ctx context.Context) (string, error) {
		secret, err := readSecretFile(secretPath)
		if err != nil {
			return "", err
		}
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return "", workloadErr(WorkloadTokenError, "wl.err.token_fetch", WorkloadSourceKeycloak, "0")
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return "", workloadErr(WorkloadRetry, "wl.err.token_fetch_network", WorkloadSourceKeycloak)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", workloadErr(WorkloadTokenError, "wl.err.keycloak_rejected", strconv.Itoa(resp.StatusCode))
		}
		var body struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxWorkloadTokenBytes)).Decode(&body); err != nil {
			return "", workloadErr(WorkloadTokenError, "wl.err.keycloak_rejected", strconv.Itoa(resp.StatusCode))
		}
		return body.AccessToken, nil
	}}, nil
}

// readTokenFile reads a projected token (Kubernetes). Its mode is the platform's
// business, so it is not checked; its content is trimmed and bounded.
func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", workloadErr(WorkloadTokenError, "wl.err.token_read", Clean(path))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxWorkloadTokenBytes+1))
	if err != nil || len(b) > maxWorkloadTokenBytes {
		return "", workloadErr(WorkloadTokenError, "wl.err.token_read", Clean(path))
	}
	return strings.TrimSpace(string(b)), nil
}

// readSecretFile reads a client secret that must not be readable by group or
// other users. Windows has no such mode bits; the check is skipped there.
func readSecretFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", workloadErr(WorkloadTokenError, "wl.err.secret_read", Clean(path))
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", workloadErr(WorkloadTokenError, "wl.err.secret_perm", Clean(path), fi.Mode().Perm().String())
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 4<<10 {
		return "", workloadErr(WorkloadTokenError, "wl.err.secret_read", Clean(path))
	}
	secret := strings.TrimSpace(string(b))
	if secret == "" {
		return "", workloadErr(WorkloadTokenError, "wl.err.secret_read", Clean(path))
	}
	return secret, nil
}
