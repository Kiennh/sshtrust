package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeOIDC is a minimal Keycloak stand-in: discovery, authorize (auto-approves
// and redirects back), token (authorization_code with PKCE, refresh_token,
// device_code) and device authorization.
type fakeOIDC struct {
	*httptest.Server

	mu        sync.Mutex
	challenge string // PKCE challenge seen at /auth
	refreshes int
	revoked   bool // refresh tokens are rejected
	// denyOffline emulates Keycloak refusing the offline_access scope: the
	// first code/device exchange fails with not_allowed, and (as in Keycloak,
	// where the code is single-use) any further attempt with the same code
	// fails with invalid_code. A client that retries masks the real error.
	denyOffline bool
	denied      bool
	tokenCalls  []url.Values
	reqs        atomic.Int32 // every request of any kind

	// Logout support: discovery advertises revocation_endpoint and
	// end_session_endpoint unless noLogoutMeta; revokeStatus (default 200)
	// is the revocation response code; revokeCalls records the form posts.
	noLogoutMeta bool
	revokeStatus int
	revokeCalls  []url.Values

	// authEndpoint and verificationURI, when set, replace the advertised
	// authorization_endpoint and the device verification_uri (R5-04 tests).
	authEndpoint    string
	verificationURI string
	// verificationURIComplete, when set, is advertised as verification_uri_complete.
	verificationURIComplete string
}

func (f *fakeOIDC) authURL() string {
	if f.authEndpoint != "" {
		return f.authEndpoint
	}
	return f.URL + "/auth"
}

func (f *fakeOIDC) verificationURIOr() string {
	if f.verificationURI != "" {
		return f.verificationURI
	}
	return f.URL + "/activate"
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	f := &fakeOIDC{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"issuer":                        f.URL,
			"authorization_endpoint":        f.authURL(),
			"token_endpoint":                f.URL + "/token",
			"device_authorization_endpoint": f.URL + "/device",
			"jwks_uri":                      f.URL + "/jwks",
		}
		f.mu.Lock()
		if !f.noLogoutMeta {
			doc["revocation_endpoint"] = f.URL + "/revoke"
			doc["end_session_endpoint"] = f.URL + "/logout"
		}
		f.mu.Unlock()
		json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" {
			f.revokeCalls = append(f.revokeCalls, r.PostForm)
		}
		if f.revokeStatus != 0 {
			w.WriteHeader(f.revokeStatus)
		}
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		f.challenge = q.Get("code_challenge")
		f.mu.Unlock()
		if q.Get("code_challenge_method") != "S256" {
			http.Error(w, "PKCE S256 required", http.StatusBadRequest)
			return
		}
		cb, _ := url.Parse(q.Get("redirect_uri"))
		cq := cb.Query()
		cq.Set("code", "code-1")
		cq.Set("state", q.Get("state"))
		cb.RawQuery = cq.Encode()
		http.Redirect(w, r, cb.String(), http.StatusFound)
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"device_code": "dev-1", "user_code": "ABCD-EFGH", "verification_uri": f.verificationURIOr(),
			"expires_in": 60, "interval": 1,
		}
		if f.verificationURIComplete != "" {
			doc["verification_uri_complete"] = f.verificationURIComplete
		}
		json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokenCalls = append(f.tokenCalls, r.PostForm)
		fail := func(code, desc string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
		}
		ok := func(access, refresh string) {
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "expires_in": 300,
			}
			// Like Keycloak, the id_token comes with the initial grants;
			// the refresh response here deliberately omits it.
			if r.PostForm.Get("grant_type") != "refresh_token" {
				resp["id_token"] = "id-token-1"
			}
			json.NewEncoder(w).Encode(resp)
		}
		if f.denyOffline && r.PostForm.Get("grant_type") != "refresh_token" {
			if f.denied {
				fail("invalid_code", "Code not valid")
				return
			}
			f.denied = true
			fail("not_allowed", "Offline tokens not allowed for the user or client")
			return
		}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge || r.PostForm.Get("code") != "code-1" {
				fail("invalid_grant", "bad code or PKCE verifier")
				return
			}
			ok("access-1", "refresh-1")
		case "refresh_token":
			if f.revoked || r.PostForm.Get("refresh_token") != "refresh-1" {
				fail("invalid_grant", "Token is not active")
				return
			}
			f.refreshes++
			ok("access-refreshed", "refresh-1")
		case "urn:ietf:params:oauth:grant-type:device_code":
			if r.PostForm.Get("device_code") != "dev-1" {
				fail("invalid_grant", "bad device code")
				return
			}
			ok("access-dev", "refresh-1")
		default:
			fail("unsupported_grant_type", "")
		}
	})
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.reqs.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}
