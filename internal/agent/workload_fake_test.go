package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// wlFakeCA is an HTTPS stand-in for the workload endpoints of the CA. It checks
// the proof of each sign request with api.VerifyProof, as the real CA does, and
// issues a certificate with its own user CA key.
type wlFakeCA struct {
	t        *testing.T
	userCA   ssh.Signer
	hostCA   ssh.Signer
	token    string // the only bearer token accepted
	lastAuth string
	// onSign, when set, replaces the sign handler (to test refusals).
	onSign http.HandlerFunc
	// onEnroll, onMe replace the other handlers when set.
	onEnroll http.HandlerFunc
	onMe     http.HandlerFunc
	srv      *httptest.Server
}

func newWLFakeCA(t *testing.T, token string) (*wlFakeCA, *CAClient) {
	t.Helper()
	ca := &wlFakeCA{t: t, userCA: wlSigner(t), hostCA: wlSigner(t), token: token}
	ca.srv = httptest.NewTLSServer(http.HandlerFunc(ca.serve))
	t.Cleanup(ca.srv.Close)
	return ca, &CAClient{BaseURL: ca.srv.URL, HTTP: ca.srv.Client()}
}

func wlSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wlWriteErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.ErrorResponse{Error: "CA message", Code: code})
}

func (ca *wlFakeCA) serve(w http.ResponseWriter, r *http.Request) {
	ca.lastAuth = r.Header.Get("Authorization")
	if ca.lastAuth != "Bearer "+ca.token {
		wlWriteErr(w, http.StatusUnauthorized, api.ErrCodeTokenInvalid)
		return
	}
	switch r.URL.Path {
	case "/v1/workload/me":
		if ca.onMe != nil {
			ca.onMe(w, r)
			return
		}
		wlWriteJSON(w, wlActiveWorkload())
	case "/v1/workload/enroll":
		if ca.onEnroll != nil {
			ca.onEnroll(w, r)
			return
		}
		wlWriteJSON(w, wlActiveWorkload())
	case "/v1/workload/ssh/sign":
		if ca.onSign != nil {
			ca.onSign(w, r)
			return
		}
		ca.sign(w, r)
	default:
		http.NotFound(w, r)
	}
}

func wlWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// sign verifies the proof the way the CA does, then issues the certificate.
func (ca *wlFakeCA) sign(w http.ResponseWriter, r *http.Request) {
	var req api.WorkloadSignRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		wlWriteErr(w, http.StatusBadRequest, api.ErrCodeBadRequest)
		return
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.SSHPublicKey))
	if err != nil {
		wlWriteErr(w, http.StatusBadRequest, api.ErrCodeInvalidPublicKey)
		return
	}
	msg := api.WorkloadSignMessage(req.Timestamp, req.Access, req.Servers, pub)
	if err := api.VerifyProof(pub, msg, req.Timestamp, req.Proof, time.Unix(req.Timestamp, 0)); err != nil {
		wlWriteErr(w, http.StatusForbidden, api.ErrCodeProofInvalid)
		return
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          7,
		CertType:        ssh.UserCert,
		KeyId:           api.WorkloadKeyID("web-deploy", pub),
		ValidPrincipals: []string{req.Servers[0] + ":deploy"},
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(5 * time.Minute).Unix()),
		Permissions:     ssh.Permissions{CriticalOptions: map[string]string{"force-command": api.WorkloadForceCommand("deploy-web", 1)}},
	}
	if err := cert.SignCert(rand.Reader, ca.userCA); err != nil {
		ca.t.Error(err)
		wlWriteErr(w, http.StatusInternalServerError, "")
		return
	}
	wlWriteJSON(w, api.WorkloadSignResponse{
		Certificate: string(ssh.MarshalAuthorizedKey(cert)),
		Serial:      7,
		Principals:  cert.ValidPrincipals,
		ValidUntil:  time.Unix(int64(cert.ValidBefore), 0),
		UserCA:      string(ssh.MarshalAuthorizedKey(ca.userCA.PublicKey())),
		HostCA:      string(ssh.MarshalAuthorizedKey(ca.hostCA.PublicKey())),
	})
}

// wlActiveWorkload is an active workload with one approved entry for web-stg-1.
func wlActiveWorkload() api.WorkloadResponse {
	return api.WorkloadResponse{
		ID: "w1", Name: "web-deploy", Kind: api.WorkloadKindCI, Issuer: "github", Subject: "repo:evgcorp/web:ref:refs/heads/main",
		Status: api.WorkloadStatusActive,
		Access: []api.WorkloadAccessResponse{{
			ID: "a1", Name: "web-deploy-staging", TargetType: "server", Account: "deploy",
			Servers: []api.ServerRef{{ID: "s1", Name: "web-stg-1"}}, Profile: "deploy-web", ProfileVersion: 1,
			TTLSeconds: 300, Status: api.AccessStatusApproved,
		}},
	}
}
