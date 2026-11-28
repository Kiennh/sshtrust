package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/evgcorp/sshtrust/internal/api"
)

// CAClient talks to sshtrust-ca.
type CAClient struct {
	BaseURL string
	HTTP    *http.Client
}

func (c *CAClient) do(ctx context.Context, method, path, token string, in, out any) error {
	resp, err := c.request(ctx, method, path, token, in, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// request sends one authenticated call and returns the response for 2xx; any
// other status becomes an *HTTPError carrying the CA message.
func (c *CAClient) request(ctx context.Context, method, path, token string, in any, accept string) (*http.Response, error) {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	var body bytes.Buffer
	if in != nil {
		_ = json.NewEncoder(&body).Encode(in)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &NetworkError{URL: c.BaseURL, Err: err}
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		var e api.ErrorResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		return nil, &HTTPError{Method: method, Path: path, Status: resp.StatusCode, StatusText: resp.Status, Message: e.Error}
	}
	return resp, nil
}

func (c *CAClient) Enroll(ctx context.Context, token string, ks KeyStore, name string) (*api.DeviceResponse, error) {
	dev, err := ks.DeviceKey()
	if err != nil {
		return nil, err
	}
	ts := time.Now().Unix()
	proof, err := api.Prove(dev, api.EnrollMessage(ts, dev.PublicKey()))
	if err != nil {
		return nil, err
	}
	req := api.EnrollRequest{
		Name: name, Platform: platform(), OSVersion: osVersion(), Serial: serialNumber(),
		DevicePublicKey: string(ssh.MarshalAuthorizedKey(dev.PublicKey())),
		KeyProtection:   ks.Protection(), Timestamp: ts, Proof: proof,
		// Attestation: filled by hardware keystores in phase 2.
	}
	var out api.DeviceResponse
	return &out, c.do(ctx, http.MethodPost, "/v1/devices", token, req, &out)
}

func (c *CAClient) Devices(ctx context.Context, token string) ([]api.DeviceResponse, error) {
	var out []api.DeviceResponse
	return out, c.do(ctx, http.MethodGet, "/v1/devices", token, nil, &out)
}

func (c *CAClient) Sign(ctx context.Context, token string, ks KeyStore, deviceID string, principals []string) (*api.SignResponse, *ssh.Certificate, error) {
	dev, err := ks.DeviceKey()
	if err != nil {
		return nil, nil, err
	}
	user, _, err := ks.UserKey()
	if err != nil {
		return nil, nil, err
	}
	ts := time.Now().Unix()
	proof, err := api.Prove(dev, api.SignMessage(ts, deviceID, user.PublicKey()))
	if err != nil {
		return nil, nil, err
	}
	req := api.SignRequest{
		DeviceID: deviceID, SSHPublicKey: string(ssh.MarshalAuthorizedKey(user.PublicKey())),
		Principals: principals, Timestamp: ts, Proof: proof,
	}
	var out api.SignResponse
	if err := c.do(ctx, http.MethodPost, "/v1/ssh/sign", token, req, &out); err != nil {
		return nil, nil, err
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(out.Certificate))
	if err != nil {
		return nil, nil, err
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, nil, fmt.Errorf("CA returned a non-certificate")
	}
	return &out, cert, nil
}

// InstallCert writes <key>-cert.pub next to the user key (works with `ssh -i`
// and on Windows without an agent) and loads key+cert into ssh-agent: the unix
// socket in SSH_AUTH_SOCK, or on Windows that named pipe / the OpenSSH default
// pipe `\\.\pipe\openssh-ssh-agent` (see dialAgent). On Windows the pipe
// server must belong to the current user or LocalSystem, or be the genuine
// ssh-agent service per the SCM (anything unverifiable is refused); otherwise
// nothing is sent and the returned error satisfies errors.Is(err, ErrUntrustedAgent) (the
// certificate file has still been written, so `ssh -i` keeps working).
func InstallCert(keyPath string, raw any, cert *ssh.Certificate) (agentLoaded bool, err error) {
	if err := os.WriteFile(keyPath+"-cert.pub", ssh.MarshalAuthorizedKey(cert), 0o644); err != nil {
		return false, err
	}
	if raw == nil {
		return false, nil // hardware-backed key: nothing exportable to load
	}
	conn, err := dialAgentFn(os.Getenv("SSH_AUTH_SOCK"))
	if errors.Is(err, ErrUntrustedAgent) {
		return false, err
	}
	if err != nil {
		return false, nil // no agent is not an error: cert is on disk for `ssh -i`
	}
	defer conn.Close()
	remaining := time.Until(time.Unix(int64(cert.ValidBefore), 0))
	if remaining <= 0 {
		return false, errors.New("certificate already expired")
	}
	life := uint32(remaining.Seconds())
	err = sshagent.NewClient(conn).Add(sshagent.AddedKey{
		PrivateKey: raw, Certificate: cert, LifetimeSecs: life, Comment: cert.KeyId,
	})
	return err == nil, err
}

// dialAgentFn is dialAgent; a variable so tests can simulate an untrusted
// pipe server on every platform.
var dialAgentFn = dialAgent

// WriteKnownHosts stores the host CA so clients trust host certificates.
//
// Both values end up in one line "@cert-authority <pattern> <key>": a pattern
// or key with a newline or control character could add lines of its own (e.g.
// trust another key for every host), so such values are refused.
func WriteKnownHosts(dir, hostPattern, hostCA string) (string, error) {
	if hostCA == "" {
		return "", nil
	}
	hostCA = strings.TrimSpace(hostCA)
	if err := ValidateHostPattern(hostPattern); err != nil {
		return "", err
	}
	for i := 0; i < len(hostCA); i++ {
		if c := hostCA[i]; c < ' ' || c == 0x7f {
			return "", errors.New("khóa host CA chứa xuống dòng hoặc ký tự điều khiển")
		}
	}
	path := filepath.Join(dir, "known_hosts")
	line := fmt.Sprintf("@cert-authority %s %s\n", hostPattern, hostCA)
	return path, os.WriteFile(path, []byte(line), 0o644)
}

// SyncKnownHosts brings <dir>/known_hosts in line with the host_pattern the CA
// published. The client never substitutes a pattern of its own: "*" would make
// the Host CA trusted for every host (docs/keys.md mục 9).
//
//   - hostPattern "" (the CA publishes none): the file is removed, so no Host
//     CA is trusted. A file left by an older version, which fell back to "*",
//     is removed too.
//   - hostCA "": the stored key is kept; only a stale pattern is corrected. A
//     file whose content is not the single @cert-authority line is removed.
//   - otherwise the file is written with hostPattern and hostCA.
//
// It returns the path when a known_hosts file remains, "" otherwise.
func SyncKnownHosts(dir, hostPattern, hostCA string) (string, error) {
	path := filepath.Join(dir, "known_hosts")
	if hostPattern == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		return "", nil
	}
	if hostCA == "" {
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		// Exactly one line "@cert-authority <pattern> <type> <base64> [comment]".
		line := strings.TrimSpace(string(b))
		f := strings.Fields(line)
		if strings.ContainsAny(line, "\r\n") || len(f) < 4 || f[0] != "@cert-authority" {
			if err := os.Remove(path); err != nil {
				return "", err
			}
			return "", nil
		}
		if f[1] == hostPattern {
			return path, nil
		}
		hostCA = strings.Join(f[2:], " ")
	}
	return WriteKnownHosts(dir, hostPattern, hostCA)
}

func platform() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	default:
		return "linux"
	}
}
