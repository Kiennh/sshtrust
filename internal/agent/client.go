package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/evgcorp/sshtrust/internal/i18n"
	"io"
	"net/http"
	"os"
	"runtime"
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

// maxCAResponseBytes bounds a successful answer of the CA API. The largest
// legitimate answers (a signed certificate, a device or server list) are a few
// KiB; anything beyond this is refused rather than buffered (R4-03).
const maxCAResponseBytes = 4 << 20

func (c *CAClient) do(ctx context.Context, method, path, token string, in, out any) error {
	resp, err := c.request(ctx, method, path, token, in, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out != nil {
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxCAResponseBytes+1))
		if err != nil {
			return &NetworkError{URL: c.BaseURL, Err: err}
		}
		if len(b) > maxCAResponseBytes {
			return fmt.Errorf(i18n.T("agent.response_too_large"), maxCAResponseBytes>>20)
		}
		return json.NewDecoder(bytes.NewReader(b)).Decode(out)
	}
	return nil
}

// refuseRedirect ends a redirect chain at the first answer. The CA API never
// redirects. Following one would resend the bearer token and, for 307/308, the
// request body (the sign request) to wherever the redirect points, including
// a plain http URL (R4-03).
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// caHTTPClient is the client used for one CA call: c.HTTP (or the default), with
// redirects refused. The caller's client is copied, never changed.
func (c *CAClient) caHTTPClient() *http.Client {
	base := c.HTTP
	if base == nil {
		base = &http.Client{Timeout: 30 * time.Second}
	}
	hc := *base
	hc.CheckRedirect = refuseRedirect
	return &hc
}

// request sends one authenticated call and returns the response for 2xx; any
// other status (a redirect included) becomes an *HTTPError carrying the CA
// message.
func (c *CAClient) request(ctx context.Context, method, path, token string, in any, accept string) (*http.Response, error) {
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
	resp, err := c.caHTTPClient().Do(req)
	if err != nil {
		return nil, &NetworkError{URL: c.BaseURL, Err: err}
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		var e api.ErrorResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		// The message is the CA's text, and so is the reason phrase (a proxy writes
		// its own): both are cleaned here, so that no path that prints them can
		// carry control sequences to the terminal (R4-05, R5-03).
		code, params := cleanErrorBody(e)
		return nil, &HTTPError{Method: method, Path: path, Status: resp.StatusCode, StatusText: Clean(resp.Status), Message: Clean(e.Error), Code: code, Params: params}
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
