// Package kctest is an in-memory fake of the client and user parts of the
// Keycloak Admin REST API, for tests only.
//
// Callers are admins presenting their own access token: a token registered
// with Allow gets the realm-management roles given there (manage-clients
// for /clients, view-users for GET /users; 403 otherwise); any other token
// gets 401. Every Authorization header received is recorded in Seen.
package kctest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const Realm = "corp"

// Roles are the realm-management roles of a token.
type Roles struct {
	ManageClients bool
	ViewUsers     bool
}

// AllRoles: manage-clients and view-users.
var AllRoles = Roles{ManageClients: true, ViewUsers: true}

// User is a stored user (subset of UserRepresentation).
type User struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"firstName,omitempty"`
	LastName  string `json:"lastName,omitempty"`
	Email     string `json:"email,omitempty"`
	Enabled   bool   `json:"enabled"`
}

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
	// Rotated: the previous secret kept alive by SecretRotationPolicy.
	Rotated string `json:"-"`
	// ServiceAccountUserID: ID (token sub) of the client's service-account
	// user, set on creation when serviceAccountsEnabled.
	ServiceAccountUserID string `json:"-"`
}

// Fake is a fake Keycloak. Fail* fields make the matching call answer 500.
type Fake struct {
	*httptest.Server

	mu sync.Mutex
	// Tokens: admin access tokens Keycloak accepts, with their roles.
	Tokens map[string]Roles
	// Seen: the bearer token of every admin API request, in order.
	Seen []string
	// Reject401, if set, answers every request with 401 (token revoked).
	Reject401  bool
	Clients    map[string]*Client // by internal ID
	FailCreate bool
	FailSecret bool
	FailFind   bool
	FailDelete bool
	FailRotate bool
	// SecretRotationPolicy emulates a realm with the secret-rotation client
	// policy: a rotation keeps the previous secret as Client.Rotated, valid
	// (see SecretValid) until DELETE .../client-secret/rotated.
	SecretRotationPolicy bool
	// FailPurge answers DELETE .../client-secret/rotated with 500; PurgeStatus,
	// if non-zero, answers it with that status (404/405: no such endpoint)
	// without deleting anything.
	FailPurge   bool
	PurgeStatus int
	PurgeCalls  int
	// FailServiceAccount answers GET .../service-account-user with 500;
	// ServiceAccountUsername, if set, replaces the username it returns.
	FailServiceAccount     bool
	ServiceAccountUsername string
	ServiceAccountCalls    int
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

	// Users: the realm's users. UserQueries records the raw query of every
	// GET /users; FailUsers answers it with 500; UsersBody, if set, is
	// returned verbatim (status 200) instead of the matching users.
	Users       []User
	UserQueries []string
	FailUsers   bool
	UsersBody   string
	// UsersStatus, if non-zero, is the status of GET /users (body
	// "{\"error\":\"leaky-detail\"}").
	UsersStatus int
}

func New() *Fake {
	f := &Fake{Clients: map[string]*Client{}, Tokens: map[string]Roles{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Issuer is the realm issuer URL of the fake.
func (f *Fake) Issuer() string { return f.URL + "/realms/" + Realm }

// Allow makes Keycloak accept token with roles.
func (f *Fake) Allow(token string, roles Roles) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Tokens[token] = roles
}

// SeenTokens returns a copy of Seen.
func (f *Fake) SeenTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Seen)
}

// Requests returns how many admin API requests were received.
func (f *Fake) Requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.Seen)
}

// Add stores a client as if created by hand (attrs may be nil).
func (f *Fake) Add(clientID string, attrs map[string]string) *Client {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &Client{ID: randHex(8) + "-" + randHex(4), ClientID: clientID, Attributes: attrs, Secret: randHex(16)}
	f.Clients[c.ID] = c
	return c
}

// AddUser stores a user.
func (f *Fake) AddUser(u User) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u.ID == "" {
		u.ID = randHex(8)
	}
	f.Users = append(f.Users, u)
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

// SecretValid reports whether Keycloak would still accept secret for the
// client: the current secret, or the rotated one until it is purged.
func (f *Fake) SecretValid(clientID, secret string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.Clients {
		if c.ClientID == clientID {
			return secret != "" && (c.Secret == secret || c.Rotated == secret)
		}
	}
	return false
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
	auth := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	f.Seen = append(f.Seen, tok)
	roles, known := f.Tokens[tok]
	if !ok || !known || f.Reject401 {
		http.Error(w, `{"error":"HTTP 401 Unauthorized leaky-detail"}`, http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/admin/realms/"+Realm+"/users" {
		if !roles.ViewUsers || r.Method != http.MethodGet {
			http.Error(w, `{"error":"unknown_error leaky-detail"}`, http.StatusForbidden)
			return
		}
		f.serveUsers(w, r)
		return
	}
	base := "/admin/realms/" + Realm + "/clients"
	if !strings.HasPrefix(r.URL.Path, base) {
		http.NotFound(w, r)
		return
	}
	if !roles.ManageClients {
		http.Error(w, `{"error":"unknown_error leaky-detail"}`, http.StatusForbidden)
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
		if c.ServiceAccountsEnabled {
			c.ServiceAccountUserID = randHex(8) + "-" + randHex(4) + "-" + randHex(4)
		}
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
	case strings.HasSuffix(rest, "/service-account-user") && r.Method == http.MethodGet:
		f.ServiceAccountCalls++
		c := f.Clients[strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/service-account-user")]
		if f.FailServiceAccount || c == nil {
			http.Error(w, "boom", 500)
			return
		}
		if c.ServiceAccountUserID == "" {
			writeJSON(w, 400, map[string]string{"error": "Service account not enabled for the client"})
			return
		}
		name := "service-account-" + strings.ToLower(c.ClientID)
		if f.ServiceAccountUsername != "" {
			name = f.ServiceAccountUsername
		}
		writeJSON(w, 200, map[string]any{"id": c.ServiceAccountUserID, "username": name, "enabled": true})
	case strings.HasSuffix(rest, "/client-secret") && r.Method == http.MethodPost:
		f.RotateCalls++
		c := f.Clients[strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/client-secret")]
		if f.FailRotate || c == nil {
			http.Error(w, "boom", 500)
			return
		}
		if f.SecretRotationPolicy {
			c.Rotated = c.Secret
		}
		c.Secret = randHex(16)
		if f.RotatedSecret != "" {
			c.Secret = f.RotatedSecret
		}
		writeJSON(w, 200, map[string]string{"type": "secret", "value": c.Secret})
	case strings.HasSuffix(rest, "/client-secret/rotated") && r.Method == http.MethodDelete:
		f.PurgeCalls++
		c := f.Clients[strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/client-secret/rotated")]
		switch {
		case f.FailPurge || c == nil:
			http.Error(w, "boom", 500)
		case f.PurgeStatus != 0:
			http.Error(w, "no such endpoint", f.PurgeStatus)
		default:
			c.Rotated = ""
			w.WriteHeader(http.StatusNoContent)
		}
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

// serveUsers implements GET /users: search= (case-insensitive prefix of
// username, first/last name or email), username=&exact=true, first, max.
// Lock held.
func (f *Fake) serveUsers(w http.ResponseWriter, r *http.Request) {
	f.UserQueries = append(f.UserQueries, r.URL.RawQuery)
	if f.FailUsers {
		http.Error(w, `{"error":"leaky-detail"}`, http.StatusInternalServerError)
		return
	}
	if f.UsersStatus != 0 {
		http.Error(w, `{"error":"leaky-detail"}`, f.UsersStatus)
		return
	}
	if f.UsersBody != "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(f.UsersBody))
		return
	}
	q := r.URL.Query()
	max := 100
	if v, err := strconv.Atoi(q.Get("max")); err == nil && v >= 0 {
		max = v
	}
	out := []User{}
	for _, u := range f.Users {
		var ok bool
		switch {
		case q.Has("username") && q.Get("exact") == "true":
			ok = u.Username == strings.ToLower(q.Get("username"))
		case q.Has("username"):
			ok = strings.Contains(u.Username, strings.ToLower(q.Get("username")))
		case q.Has("search"):
			s := strings.ToLower(q.Get("search"))
			ok = slices.ContainsFunc([]string{u.Username, u.FirstName, u.LastName, u.Email}, func(v string) bool {
				return strings.HasPrefix(strings.ToLower(v), s)
			})
		default:
			ok = true
		}
		if ok && len(out) < max {
			out = append(out, u)
		}
	}
	writeJSON(w, 200, out)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
