package server

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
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

// krlErrorTTL is how long a failed build is remembered (R2-03). Without it
// every request waiting behind a failing build (30 s when ssh-keygen hangs)
// would run its own build in turn, so a few requests keep the CA busy for
// minutes. A request that arrives within this time of a failure shares it.
const krlErrorTTL = 2 * time.Second

// krlCache holds the last KRL of one CA. Zero value is ready. Only one build
// runs at a time (single flight): the others wait for it, but only as long as
// their own request lives.
type krlCache struct {
	once sync.Once
	sem  chan struct{} // 1 slot: held while the cache is read or rebuilt

	at    time.Time // of the cached body
	body  []byte
	errAt time.Time // of the cached failure
	err   error
}

// get returns the cached KRL if it is younger than krlCacheTTL, the cached
// failure if one is younger than krlErrorTTL, else builds. now is read after
// the wait, so entry ages count from when the build ended. A caller whose ctx
// ends while waiting, or already ended when its turn comes, gets ctx.Err()
// and builds nothing: a client that went away must not cost a build.
func (c *krlCache) get(ctx context.Context, now func() time.Time, build func() ([]byte, error)) ([]byte, error) {
	c.once.Do(func() { c.sem = make(chan struct{}, 1) })
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-c.sem }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t := now()
	if age := t.Sub(c.at); c.body != nil && age >= 0 && age < krlCacheTTL {
		return c.body, nil
	}
	if age := t.Sub(c.errAt); c.err != nil && age >= 0 && age < krlErrorTTL {
		return nil, c.err
	}
	b, err := build()
	if err != nil {
		c.errAt, c.err = now(), err
		return nil, err
	}
	c.at, c.body, c.err = now(), b, nil
	return b, nil
}

// krl is GET /v1/krl: the User CA's KRL (revoked, unexpired user certs).
func (s *Server) krl(w http.ResponseWriter, r *http.Request) {
	if s.rateLimited(w, s.lim.krl, "krl", s.ipKey(r)) {
		return
	}
	b, err := s.userKRL.get(r.Context(), s.Now, func() ([]byte, error) {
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
		if r.Context().Err() != nil {
			return // the client is gone: nothing to answer
		}
		s.internal(w, err)
		return
	}
	writeKRL(w, b)
}

// hostKRL is GET /v1/krl/host: the Host CA's KRL (revoked, unexpired host
// certs; docs/vi/dev/keys.md section 9). 404 when the CA has no Host CA.
func (s *Server) hostKRL(w http.ResponseWriter, r *http.Request) {
	if s.rateLimited(w, s.lim.krl, "krl", s.ipKey(r)) {
		return
	}
	hostCA := s.Issuer.HostCAPublicKey()
	if hostCA == nil {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeHostCAMissing, "CA không có Host CA nên không có KRL của host certificate")
		return
	}
	b, err := s.hostKRLCache.get(r.Context(), s.Now, func() ([]byte, error) {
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
		if r.Context().Err() != nil {
			return // the client is gone: nothing to answer
		}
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
