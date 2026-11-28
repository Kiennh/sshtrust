package server

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/evgcorp/sshtrust/internal/ca"
)

// krlCacheTTL is how long a built KRL is reused (security review M2): building
// one runs ssh-keygen, and both KRL endpoints are public. A revocation
// therefore reaches the KRL at most this long after it is committed, on each
// replica.
const krlCacheTTL = 5 * time.Second

// krlBuildTimeout bounds one ssh-keygen run; the build is detached from the
// request that triggered it, so a client that hangs up cannot fail the build
// that other waiting requests share.
const krlBuildTimeout = 30 * time.Second

// krlCache holds the last KRL of one CA. Zero value is ready. The mutex is held
// while building, so concurrent requests share one build (single flight).
type krlCache struct {
	mu   sync.Mutex
	at   time.Time
	body []byte
}

// get returns the cached KRL if it is younger than krlCacheTTL at now, else
// builds a new one. A build error is returned and nothing is cached.
func (c *krlCache) get(now time.Time, build func() ([]byte, error)) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if age := now.Sub(c.at); c.body != nil && age >= 0 && age < krlCacheTTL {
		return c.body, nil
	}
	b, err := build()
	if err != nil {
		return nil, err
	}
	c.at, c.body = now, b
	return b, nil
}

// krl is GET /v1/krl: the User CA's KRL (revoked, unexpired user certs).
func (s *Server) krl(w http.ResponseWriter, r *http.Request) {
	if s.rateLimited(w, s.lim.krl, "krl", s.ipKey(r)) {
		return
	}
	b, err := s.userKRL.get(s.Now(), func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), krlBuildTimeout)
		defer cancel()
		now := s.Now()
		serials, err := s.Store.RevokedSerials(ctx, now)
		if err != nil {
			return nil, err
		}
		return ca.BuildKRL(ctx, s.Issuer.UserCAPublicKey(), serials, ca.KRLVersion(now))
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	writeKRL(w, b)
}

// hostKRL is GET /v1/krl/host: the Host CA's KRL (revoked, unexpired host
// certs; docs/keys.md section 9). 404 when the CA has no Host CA.
func (s *Server) hostKRL(w http.ResponseWriter, r *http.Request) {
	if s.rateLimited(w, s.lim.krl, "krl", s.ipKey(r)) {
		return
	}
	hostCA := s.Issuer.HostCAPublicKey()
	if hostCA == nil {
		writeErr(w, http.StatusNotFound, "CA không có Host CA nên không có KRL của host certificate")
		return
	}
	b, err := s.hostKRLCache.get(s.Now(), func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), krlBuildTimeout)
		defer cancel()
		now := s.Now()
		serials, err := s.Store.RevokedHostSerials(ctx, now)
		if err != nil {
			return nil, err
		}
		return ca.BuildKRL(ctx, hostCA, serials, ca.KRLVersion(now))
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	writeKRL(w, b)
}

func writeKRL(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "application/octet-stream")
	// A proxy must not serve a stale KRL: the CA already caches it briefly.
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}
