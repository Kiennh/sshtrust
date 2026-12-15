package agent

import (
	"bytes"
	"context"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// Workload endpoints (api/openapi.yaml 0.18.x). They take a platform token, never
// a user's session token, and go through CAClient.do (bearer header, no redirect
// followed, bounded answers). Paths are fixed here; the API types are not changed
// by the client.

// WorkloadEnroll registers the workload or adds requests to it (POST
// /v1/workload/enroll). Nothing is granted by this call.
func (c *CAClient) WorkloadEnroll(ctx context.Context, token string, req api.WorkloadEnrollRequest) (*api.WorkloadResponse, error) {
	var out api.WorkloadResponse
	if err := c.do(ctx, http.MethodPost, "/v1/workload/enroll", token, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WorkloadMe reads the workload of this token and its entries (GET /v1/workload/me).
func (c *CAClient) WorkloadMe(ctx context.Context, token string) (*api.WorkloadResponse, error) {
	var out api.WorkloadResponse
	if err := c.do(ctx, http.MethodGet, "/v1/workload/me", token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WorkloadCertificate is an issued workload certificate with the fields a
// person or a log needs. The key itself stays with the caller.
type WorkloadCertificate struct {
	Cert    *ssh.Certificate
	Serial  uint64
	HostCA  string
	KeyID   string
	Expires time.Time
}

// WorkloadSign asks the CA for a certificate for key, for one approved entry and
// the given servers (POST /v1/workload/ssh/sign). The proof is made here with the
// same key, over api.WorkloadSignMessage; now sets the proof timestamp.
func (c *CAClient) WorkloadSign(ctx context.Context, token string, key *WorkloadKey, access string, servers []string, now time.Time) (*WorkloadCertificate, error) {
	ts := now.Unix()
	proof, err := key.Proof(ts, access, servers)
	if err != nil {
		return nil, err
	}
	req := api.WorkloadSignRequest{
		Access:       access,
		Servers:      servers,
		SSHPublicKey: string(ssh.MarshalAuthorizedKey(key.PublicKey())),
		Timestamp:    ts,
		Proof:        proof,
	}
	var out api.WorkloadSignResponse
	if err := c.do(ctx, http.MethodPost, "/v1/workload/ssh/sign", token, req, &out); err != nil {
		return nil, err
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(out.Certificate))
	if err != nil {
		return nil, workloadErr(WorkloadFailed, "wl.err.cert_unreadable")
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, workloadErr(WorkloadFailed, "wl.err.cert_not_user")
	}
	// The certificate must certify the key this run holds, or nothing can be
	// done with it: refuse rather than load someone else's certificate.
	if !bytes.Equal(cert.Key.Marshal(), key.PublicKey().Marshal()) {
		return nil, workloadErr(WorkloadFailed, "wl.err.cert_other_key")
	}
	return &WorkloadCertificate{
		Cert:    cert,
		Serial:  out.Serial,
		HostCA:  out.HostCA,
		KeyID:   cert.KeyId,
		Expires: time.Unix(int64(cert.ValidBefore), 0),
	}, nil
}
