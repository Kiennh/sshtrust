// Package kctest is an in-memory fake of the Keycloak token endpoint and the
// client part of the Admin REST API, for tests only.
package kctest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

const (
	Realm          = "corp"
	ProvisionerID  = "sshtrust-provisioner"
	ProvisionerKey = "provisioner-secret-value"
	adminToken     = "fake-admin-token"
)

// Client is a stored client representation (subset).
type Client struct {
	ID                        string            `json:"id"`
	ClientID                  string            `json:"clientId"`
	Enabled                   bool              `json:"enabled"`
	Protocol                  string            `json:"protocol"`
	PublicClient              bool              `json:"publicClient"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	ImplicitFlowEnabled       bool              `json:"implicitFlowEnabled"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	Attributes                map[string]string `json:"attributes,omitempty"`
	ProtocolMappers           []struct {
		Name           string            `json:"name"`
		ProtocolMapper string            `json:"protocolMapper"`
		Config         map[string]string `json:"config"`
	} `json:"protocolMappers,omitempty"`
	Secret string `json:"-"`
}

// Fake is a fake Keycloak. Fail* fields make the matching call answer 500.
type Fake struct {
	*httptest.Server

	mu         sync.Mutex
	Clients    map[string]*Client // by internal ID
	TokenCalls int
	FailToken  bool
	FailCreate bool
	FailSecret bool
	FailFind   bool
	FailDelete bool
	FailRotate bool
	// RotatedSecret, if set, is returned by the next rotations instead of a
	// random secret (tests of secret validation).
	RotatedSecret string
	// FailAfterCreate stores the client but answers 500 (Keycloak failing
	// after commit); NoLocation omits the Location header of a 201.
	FailAfterCreate bool
	NoLocation      bool
	// OnCreate, if set, runs after a client is stored (lock held: it must
	// not call back into the fake).
	OnCreate    func(clientID string)
	Deleted     []string // clientIds deleted
	SecretCalls int
	RotateCalls int
}

func New() *Fake {
	f := &Fake{Clients: map[string]*Client{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Issuer is the realm issuer URL of the fake.
func (f *Fake) Issuer() string { return f.URL + "/realms/" + Realm }

// TokenURL is the token endpoint of the fake.
func (f *Fake) TokenURL() string { return f.Issuer() + "/protocol/openid-connect/token" }

// Add stores a client as if created by hand (attrs may be nil).
func (f *Fake) Add(clientID string, attrs map[string]string) *Client {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &Client{ID: randHex(8) + "-" + randHex(4), ClientID: clientID, Attributes: attrs, Secret: randHex(16)}
	f.Clients[c.ID] = c
	return c
}

// ByClientID returns the client with that clientId, or nil.
func (f *Fake) ByClientID(clientID string) *Client {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.Clients {
		if c.ClientID == clientID {
			return c
		}
	}
	return nil
}

func (f *Fake) Set(fn func(f *Fake)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/realms/"+Realm+"/protocol/openid-connect/token" && r.Method == http.MethodPost {
		f.TokenCalls++
		_ = r.ParseForm()
		if f.FailToken || r.PostForm.Get("grant_type") != "client_credentials" ||
			r.PostForm.Get("client_id") != ProvisionerID || r.PostForm.Get("client_secret") != ProvisionerKey {
			http.Error(w, `{"error":"unauthorized_client"}`, http.StatusUnauthorized)
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": adminToken, "token_type": "Bearer", "expires_in": 300})
		return
	}
	base := "/admin/realms/" + Realm + "/clients"
	if !strings.HasPrefix(r.URL.Path, base) {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+adminToken {
		http.Error(w, "", http.StatusUnauthorized)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, base)
	switch {
	case rest == "" && r.Method == http.MethodPost:
		if f.FailCreate {
			http.Error(w, "boom", 500)
			return
		}
		var c Client
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, "bad", 400)
			return
		}
		for _, e := range f.Clients {
			if e.ClientID == c.ClientID {
				writeJSON(w, 409, map[string]string{"errorMessage": "Client " + c.ClientID + " already exists"})
				return
			}
		}
		c.ID, c.Secret = randHex(8)+"-"+randHex(4), randHex(16)
		f.Clients[c.ID] = &c
		if f.OnCreate != nil {
			f.OnCreate(c.ClientID)
		}
		if f.FailAfterCreate {
			http.Error(w, "boom", 500)
			return
		}
		if !f.NoLocation {
			w.Header().Set("Location", f.URL+base+"/"+c.ID)
		}
		w.WriteHeader(http.StatusCreated)
	case rest == "" && r.Method == http.MethodGet:
		if f.FailFind {
			http.Error(w, "boom", 500)
			return
		}
		out := []*Client{}
		for _, c := range f.Clients {
			if c.ClientID == r.URL.Query().Get("clientId") {
				out = append(out, c)
			}
		}
		writeJSON(w, 200, out)
	case strings.HasSuffix(rest, "/client-secret") && r.Method == http.MethodGet:
		f.SecretCalls++
		c := f.Clients[strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/client-secret")]
		if f.FailSecret || c == nil {
			http.Error(w, "boom", 500)
			return
		}
		writeJSON(w, 200, map[string]string{"type": "secret", "value": c.Secret})
	case strings.HasSuffix(rest, "/client-secret") && r.Method == http.MethodPost:
		f.RotateCalls++
		c := f.Clients[strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/client-secret")]
		if f.FailRotate || c == nil {
			http.Error(w, "boom", 500)
			return
		}
		c.Secret = randHex(16)
		if f.RotatedSecret != "" {
			c.Secret = f.RotatedSecret
		}
		writeJSON(w, 200, map[string]string{"type": "secret", "value": c.Secret})
	case r.Method == http.MethodDelete:
		if f.FailDelete {
			http.Error(w, "boom", 500)
			return
		}
		id := strings.TrimPrefix(rest, "/")
		c := f.Clients[id]
		if c == nil {
			http.NotFound(w, r)
			return
		}
		delete(f.Clients, id)
		f.Deleted = append(f.Deleted, c.ClientID)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
