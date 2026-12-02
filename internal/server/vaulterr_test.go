package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/ca"
)

// failingIssuer wraps a real issuer for the CA public keys but fails every
// signing call with err.
type failingIssuer struct {
	ca.Issuer
	err error
}

func (f failingIssuer) IssueUser(context.Context, ca.UserCertRequest) (*ssh.Certificate, error) {
	return nil, f.err
}

func (f failingIssuer) IssueHost(context.Context, ca.HostCertRequest) (*ssh.Certificate, error) {
	return nil, f.err
}

// vaultDetail mimics the detailed (Vietnamese) message VaultIssuer wraps
// around ErrVaultTokenRejected; it must never reach the client.
const vaultDetail = "HTTP 403 khi ký qua ssh-host/sign/sshtrust-host: token có thể đã hết hạn"

func TestIssuerErrorsLogging(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantError bool // one ERROR "internal error" line per request
	}{
		{"vault token rejected", fmt.Errorf("%w (%s)", ca.ErrVaultTokenRejected, vaultDetail), false},
		{"other issuer error", errors.New("vault sign: HTTP 503 [Vault is sealed]"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostServer(t)
			srv.Issuer = failingIssuer{Issuer: srv.Issuer, err: tc.err}
			var logs bytes.Buffer
			srv.Log = slog.New(slog.NewJSONHandler(&logs, nil)) // Info and up
			h := srv.Handler()

			const n = 3
			for range n {
				rec := do(t, h, "POST", "/v1/hosts/sign", "node",
					hostReq(t, signer(t), []string{"db1.prod.evg.internal"}, time.Now().Unix()))
				if rec.Code != http.StatusInternalServerError {
					t.Fatalf("code %d %s, want 500", rec.Code, rec.Body)
				}
				var er api.ErrorResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &er); err != nil || er.Error != "internal error" || er.Code != api.ErrCodeInternal {
					t.Fatalf("body %q, want internal error", rec.Body)
				}
				for _, leak := range []string{"vault", "Vault", "token", "403", "503"} {
					if strings.Contains(rec.Body.String(), leak) {
						t.Fatalf("response leaks %q: %s", leak, rec.Body)
					}
				}
			}
			got := strings.Count(logs.String(), `"level":"ERROR","msg":"internal error"`)
			want := 0
			if tc.wantError {
				want = n
			}
			if got != want {
				t.Fatalf("ERROR internal error lines = %d, want %d: %s", got, want, logs.String())
			}
		})
	}
}
