// Package keycloakadmin talks to the Keycloak Admin REST API with a
// dedicated service account (client_credentials). Two roles use it, each
// with its own Client and Keycloak client:
//
//   - "provisioner" (realm-management/manage-clients): creates, deletes and
//     rotates the secret of the Keycloak clients of sshtrust-node;
//   - "directory" (realm-management/view-users only): searches and looks up
//     users so admins can only grant access to users that exist (users.go).
//
// Secrets: the service account secret is read from a file on every token
// fetch and a generated node client secret is returned to the caller only.
// Neither (nor any access token or Keycloak response body) ever appears in
// an error.
package keycloakadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ManagedAttribute marks a Keycloak client as created by SSHTrust for one
// server; its value is the server ID. DeleteNodeClient never deletes a client
// without the matching value.
const ManagedAttribute = "sshtrust_server_id"

const (
	// maxResponse bounds every Keycloak response body read.
	maxResponse = 1 << 20
	// maxSecretLen bounds the client secret accepted from Keycloak.
	maxSecretLen = 512
	tokenSkew    = 30 * time.Second
	minTokenLife = 10 * time.Second
	httpTimeout  = 15 * time.Second
	// cleanupTimeout bounds the removal of a half-created client; it runs on
	// a context detached from the (possibly expired) request context.
	cleanupTimeout = 15 * time.Second
)

var (
	// ErrClientExists: a client with that clientId already exists. SSHTrust
	// never adopts or overwrites an existing client.
	ErrClientExists = errors.New("keycloak: client already exists")
	// ErrOrphanedClient: creation failed midway and the client SSHTrust may
	// have created could not be removed; it may remain in Keycloak (marked
	// with ManagedAttribute) and needs manual cleanup.
	ErrOrphanedClient = errors.New("keycloak: client có thể còn sót lại trên Keycloak, cần xóa thủ công")

	// clientIDRe matches node client IDs (same rule as ServerRequest.node_client).
	clientIDRe = regexp.MustCompile(ClientIDPattern)
	// uuidRe matches Keycloak internal client IDs before they go into a path.
	uuidRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	// realmPathRe splits an issuer path into prefix and realm.
	realmPathRe = regexp.MustCompile(`^(/[^?#]*)?/realms/([^/?#]+)/?$`)
)

// ClientIDPattern is the only client ID shape this package acts on (create,
// delete, rotate). Callers that must refuse early use the same pattern.
const ClientIDPattern = `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`

// DeleteOutcome is the result of DeleteNodeClient when it returns no error.
type DeleteOutcome int

const (
	Removed    DeleteOutcome = iota + 1 // managed client deleted
	NotFound                            // no client with that clientId
	NotManaged                          // client exists but is not ours for this server: left untouched
)

// AdminBaseURL derives the realm admin API base from the issuer:
// https://host[/prefix]/realms/<r> -> https://host[/prefix]/admin/realms/<r>.
// Only https is accepted (http for localhost/127.0.0.1/::1 in dev), without
// credentials, query or fragment.
func AdminBaseURL(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
		return "", errors.New("issuer phải là URL tuyệt đối dạng https://host/realms/<realm>")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("issuer không được chứa thông tin đăng nhập, query hay fragment")
	}
	if err := checkScheme(u); err != nil {
		return "", err
	}
	m := realmPathRe.FindStringSubmatch(u.EscapedPath())
	if m == nil {
		return "", errors.New("issuer phải kết thúc bằng /realms/<realm>")
	}
	return u.Scheme + "://" + u.Host + m[1] + "/admin/realms/" + m[2], nil
}

func checkScheme(u *url.URL) error {
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return errors.New("phải dùng https (http chỉ được phép với localhost/127.0.0.1 khi dev): CA gửi client secret của service account tới Keycloak")
	}
	return nil
}

func isLoopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// Client talks to the Keycloak Admin REST API of one realm. Safe for
// concurrent use; holds no state other than a cached access token.
type Client struct {
	adminBase  string
	tokenURL   string
	clientID   string
	secretFile string
	audience   string
	label      string // error/log prefix, e.g. "keycloak provisioner"
	http       *http.Client
	now        func() time.Time
	log        *slog.Logger

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// Config configures New.
type Config struct {
	Issuer           string // keycloak.issuer
	TokenURL         string // token endpoint of the realm
	ClientID         string // provisioner client ID
	ClientSecretFile string // file holding the provisioner secret (read on every token fetch)
	Audience         string // keycloak.audience (sshtrust-ca), added to node tokens
	HTTPClient       *http.Client
	Now              func() time.Time
	Log              *slog.Logger // nil = slog.Default()
	// Label prefixes errors and log lines ("keycloak provisioner" when
	// empty). The directory client uses LabelDirectory.
	Label string
}

// Labels of the two service accounts (Config.Label).
const (
	LabelProvisioner = "keycloak provisioner"
	LabelDirectory   = "keycloak directory"
)

func New(c Config) (*Client, error) {
	base, err := AdminBaseURL(c.Issuer)
	if err != nil {
		return nil, err
	}
	tu, err := url.Parse(c.TokenURL)
	if err != nil || tu.Host == "" || tu.User != nil {
		return nil, errors.New("token URL không hợp lệ")
	}
	if err := checkScheme(tu); err != nil {
		return nil, err
	}
	label := c.Label
	if label == "" {
		label = LabelProvisioner
	}
	if !clientIDRe.MatchString(c.ClientID) {
		return nil, errors.New(label + ": client_id không hợp lệ")
	}
	if c.ClientSecretFile == "" {
		return nil, errors.New(label + ": thiếu client_secret_file")
	}
	if c.Audience == "" {
		return nil, errors.New("thiếu audience")
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: httpTimeout}
	}
	// Never follow redirects: the bearer token / secret must only go to the
	// configured host.
	hcCopy := *hc
	hcCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := c.Now
	if now == nil {
		now = time.Now
	}
	log := c.Log
	if log == nil {
		log = slog.Default()
	}
	return &Client{
		adminBase: base, tokenURL: c.TokenURL, clientID: c.ClientID, secretFile: c.ClientSecretFile,
		audience: c.Audience, label: label, http: &hcCopy, now: now, log: log,
	}, nil
}

// ---- token ----

func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.expiry) {
		return c.token, nil
	}
	tok, life, err := c.fetchToken(ctx)
	if err != nil {
		return "", err
	}
	c.token, c.expiry = tok, c.now().Add(life-tokenSkew)
	return tok, nil
}

func (c *Client) invalidate() {
	c.mu.Lock()
	c.token, c.expiry = "", time.Time{}
	c.mu.Unlock()
}

// CheckSecretFile inspects the provisioner secret file without reading it
// (see checkSecretFile).
func CheckSecretFile(path string) (warning string, err error) {
	return checkSecretFile(LabelProvisioner, path)
}

// CheckSecretFile inspects this client's secret file without reading it.
func (c *Client) CheckSecretFile() (warning string, err error) {
	return checkSecretFile(c.label, c.secretFile)
}

// checkSecretFile inspects a service account secret file without reading it.
// It fails if the file is missing or not a regular file (symlinks are
// followed: Kubernetes secret volumes use them) and returns a warning when
// group/other permission bits are set. Loose permissions only warn, like
// sshtrust-node does: Kubernetes secret volumes default to 0644 and Docker
// bind mounts keep host modes, so refusing would break common deployments.
func checkSecretFile(label, path string) (warning string, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s: không đọc được client_secret_file: %w", label, errors.Unwrap(err))
	}
	if !st.Mode().IsRegular() {
		return "", errors.New(label + ": client_secret_file không phải file thường")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "client_secret_file đọc được bởi group/others (mode " + st.Mode().Perm().String() + "); nên chmod 0600 (Kubernetes: defaultMode 0400)", nil
	}
	return "", nil
}

func (c *Client) readSecret() (string, error) {
	warn, err := c.CheckSecretFile()
	if err != nil {
		return "", err
	}
	if warn != "" {
		c.log.Warn(c.label+": "+warn, "file", c.secretFile)
	}
	b, err := os.ReadFile(c.secretFile)
	if err != nil {
		// The path is config, not secret; the content never appears.
		return "", fmt.Errorf("%s: không đọc được client_secret_file: %w", c.label, errors.Unwrap(err))
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New(c.label + ": client_secret_file rỗng")
	}
	return s, nil
}

func (c *Client) fetchToken(ctx context.Context) (string, time.Duration, error) {
	secret, err := c.readSecret()
	if err != nil {
		return "", 0, err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.clientID}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, errors.New(c.label + ": không tạo được yêu cầu token")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	status, body, err := c.send(req)
	if err != nil {
		return "", 0, fmt.Errorf("%s: lấy token: %w", c.label, err)
	}
	if status != http.StatusOK {
		return "", 0, fmt.Errorf("%s: token endpoint trả về HTTP %d", c.label, status)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if json.Unmarshal(body, &tr) != nil || tr.AccessToken == "" ||
		(tr.TokenType != "" && !strings.EqualFold(tr.TokenType, "bearer")) {
		return "", 0, errors.New(c.label + ": phản hồi token không hợp lệ")
	}
	life := time.Duration(tr.ExpiresIn) * time.Second
	if life < minTokenLife+tokenSkew {
		life = minTokenLife + tokenSkew
	}
	return tr.AccessToken, life, nil
}

// send performs req and returns the status and a bounded body. Transport
// errors are reduced to their cause (no URL with possible query values).
func (c *Client) send(req *http.Request) (int, []byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return 0, nil, errors.New("đọc phản hồi thất bại")
	}
	if len(body) > maxResponse {
		return 0, nil, errors.New("phản hồi quá lớn")
	}
	return resp.StatusCode, body, nil
}

// adminDo calls the admin API with this client's service account token; on 401 it fetches
// a new token once and retries.
func (c *Client) adminDo(ctx context.Context, method, path string, payload any) (int, http.Header, []byte, error) {
	var raw []byte
	if payload != nil {
		var err error
		if raw, err = json.Marshal(payload); err != nil {
			return 0, nil, nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.accessToken(ctx)
		if err != nil {
			return 0, nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, c.adminBase+path, bytes.NewReader(raw))
		if err != nil {
			return 0, nil, nil, errors.New("keycloak admin: không tạo được yêu cầu")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return 0, nil, nil, fmt.Errorf("keycloak admin %s: %w", method, err)
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		resp.Body.Close()
		if rerr != nil || len(body) > maxResponse {
			return 0, nil, nil, fmt.Errorf("keycloak admin %s: phản hồi không đọc được hoặc quá lớn", method)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			c.invalidate()
			continue
		}
		return resp.StatusCode, resp.Header, body, nil
	}
}

// ---- node clients ----

type protocolMapper struct {
	Name           string            `json:"name"`
	Protocol       string            `json:"protocol"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

type clientRep struct {
	ID                        string            `json:"id,omitempty"`
	ClientID                  string            `json:"clientId"`
	Name                      string            `json:"name,omitempty"`
	Description               string            `json:"description,omitempty"`
	Enabled                   bool              `json:"enabled"`
	Protocol                  string            `json:"protocol,omitempty"`
	PublicClient              bool              `json:"publicClient"`
	BearerOnly                bool              `json:"bearerOnly"`
	ClientAuthenticatorType   string            `json:"clientAuthenticatorType,omitempty"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	ImplicitFlowEnabled       bool              `json:"implicitFlowEnabled"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	FrontchannelLogout        bool              `json:"frontchannelLogout"`
	Attributes                map[string]string `json:"attributes,omitempty"`
	ProtocolMappers           []protocolMapper  `json:"protocolMappers,omitempty"`
}

func (c *Client) nodeClientRep(clientID, serverID string) clientRep {
	return clientRep{
		ClientID:    clientID,
		Name:        "sshtrust-node " + clientID,
		Description: "Tạo tự động bởi SSHTrust CA cho sshtrust-node; xóa khi xóa server trên SSHTrust.",
		Enabled:     true, Protocol: "openid-connect", ClientAuthenticatorType: "client-secret",
		ServiceAccountsEnabled: true,
		Attributes:             map[string]string{ManagedAttribute: serverID},
		ProtocolMappers: []protocolMapper{{
			Name: "sshtrust-ca-audience", Protocol: "openid-connect", ProtocolMapper: "oidc-audience-mapper",
			Config: map[string]string{
				"included.client.audience": c.audience,
				"access.token.claim":       "true",
				"id.token.claim":           "false",
			},
		}},
	}
}

// CreateNodeClient creates a confidential service-account client clientID
// marked with ManagedAttribute=serverID and returns its secret. If a client
// with that clientId exists it returns ErrClientExists and changes nothing.
// If anything fails once the client may have been created (transport error
// or 5xx on create, unknown ID, secret fetch), the client is removed — only
// if it carries this server's marker — before returning; when that removal
// fails too the error also wraps ErrOrphanedClient.
func (c *Client) CreateNodeClient(ctx context.Context, clientID, serverID string) (string, error) {
	if !clientIDRe.MatchString(clientID) || serverID == "" {
		return "", errors.New("keycloak admin: client ID hoặc server ID không hợp lệ")
	}
	// Token first: a token failure means nothing was sent, nothing to clean.
	if _, err := c.accessToken(ctx); err != nil {
		return "", err
	}
	status, hdr, _, err := c.adminDo(ctx, http.MethodPost, "/clients", c.nodeClientRep(clientID, serverID))
	if err != nil {
		return "", c.cleanupManaged(ctx, clientID, serverID, err)
	}
	switch {
	case status == http.StatusCreated:
	case status == http.StatusConflict:
		return "", ErrClientExists
	case status >= 500:
		// Keycloak may have committed the client before failing.
		return "", c.cleanupManaged(ctx, clientID, serverID, fmt.Errorf("keycloak admin: tạo client trả về HTTP %d", status))
	default:
		return "", fmt.Errorf("keycloak admin: tạo client trả về HTTP %d", status)
	}
	uuid, err := c.createdUUID(ctx, hdr.Get("Location"), clientID, serverID)
	if err != nil {
		return "", c.cleanupManaged(ctx, clientID, serverID, err)
	}
	secret, err := c.clientSecret(ctx, uuid)
	if err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if derr := c.deleteByUUID(cctx, uuid); derr != nil {
			return "", fmt.Errorf("%w; %w (%v)", err, ErrOrphanedClient, derr)
		}
		return "", err
	}
	return secret, nil
}

// cleanupManaged removes clientID if it carries serverID's marker, on a
// detached context, and returns cause (wrapping ErrOrphanedClient if the
// removal itself failed).
func (c *Client) cleanupManaged(ctx context.Context, clientID, serverID string, cause error) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if _, err := c.DeleteNodeClient(cctx, clientID, serverID); err != nil {
		return fmt.Errorf("%w; %w (%v)", cause, ErrOrphanedClient, err)
	}
	return cause
}

// createdUUID takes the internal ID from the Location of the created client,
// or else looks the client up and checks it carries our marker.
func (c *Client) createdUUID(ctx context.Context, loc, clientID, serverID string) (string, error) {
	if i := strings.LastIndex(loc, "/clients/"); i >= 0 {
		if id := loc[i+len("/clients/"):]; uuidRe.MatchString(id) {
			return id, nil
		}
	}
	rep, err := c.findClient(ctx, clientID)
	if err != nil {
		return "", err
	}
	if rep == nil || rep.Attributes[ManagedAttribute] != serverID || !uuidRe.MatchString(rep.ID) {
		return "", errors.New("keycloak admin: không xác định được client vừa tạo")
	}
	return rep.ID, nil
}

func (c *Client) clientSecret(ctx context.Context, uuid string) (string, error) {
	status, _, body, err := c.adminDo(ctx, http.MethodGet, "/clients/"+uuid+"/client-secret", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("keycloak admin: đọc client secret trả về HTTP %d", status)
	}
	return parseSecret(body)
}

// parseSecret extracts the secret from a CredentialRepresentation body.
func parseSecret(body []byte) (string, error) {
	var cred struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	if json.Unmarshal(body, &cred) != nil || cred.Value == "" || len(cred.Value) > maxSecretLen || !printableASCII(cred.Value) {
		return "", errors.New("keycloak admin: phản hồi client secret không hợp lệ")
	}
	return cred.Value, nil
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// findClient returns the client whose clientId is exactly clientID, or nil.
func (c *Client) findClient(ctx context.Context, clientID string) (*clientRep, error) {
	q := url.Values{"clientId": {clientID}, "search": {"false"}, "max": {"10"}}
	status, _, body, err := c.adminDo(ctx, http.MethodGet, "/clients?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("keycloak admin: tìm client trả về HTTP %d", status)
	}
	var reps []clientRep
	if err := json.Unmarshal(body, &reps); err != nil {
		return nil, errors.New("keycloak admin: danh sách client không hợp lệ")
	}
	for i := range reps {
		if reps[i].ClientID == clientID {
			return &reps[i], nil
		}
	}
	return nil, nil
}

func (c *Client) deleteByUUID(ctx context.Context, uuid string) error {
	if !uuidRe.MatchString(uuid) {
		return errors.New("keycloak admin: ID client không hợp lệ")
	}
	status, _, _, err := c.adminDo(ctx, http.MethodDelete, "/clients/"+uuid, nil)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent && status != http.StatusOK && status != http.StatusNotFound {
		return fmt.Errorf("keycloak admin: xóa client trả về HTTP %d", status)
	}
	return nil
}

// DeleteNodeClient deletes client clientID only if it carries
// ManagedAttribute == serverID. Unmanaged clients (e.g. created by hand, or
// by SSHTrust for another server) are never touched.
func (c *Client) DeleteNodeClient(ctx context.Context, clientID, serverID string) (DeleteOutcome, error) {
	if !clientIDRe.MatchString(clientID) || serverID == "" {
		return 0, errors.New("keycloak admin: client ID hoặc server ID không hợp lệ")
	}
	rep, err := c.findClient(ctx, clientID)
	if err != nil {
		return 0, err
	}
	if rep == nil {
		return NotFound, nil
	}
	if rep.Attributes[ManagedAttribute] != serverID {
		return NotManaged, nil
	}
	if err := c.deleteByUUID(ctx, rep.ID); err != nil {
		return 0, err
	}
	return Removed, nil
}

// ErrNotManaged: the client does not exist, or is not marked as created by
// SSHTrust for this server; it was left untouched.
var ErrNotManaged = errors.New("keycloak: client không do SSHTrust tạo cho server này")

// managedClient returns the client clientID if it carries
// ManagedAttribute == serverID, ErrNotManaged otherwise.
func (c *Client) managedClient(ctx context.Context, clientID, serverID string) (*clientRep, error) {
	if !clientIDRe.MatchString(clientID) || serverID == "" {
		return nil, errors.New("keycloak admin: client ID hoặc server ID không hợp lệ")
	}
	rep, err := c.findClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if rep == nil || rep.Attributes[ManagedAttribute] != serverID {
		return nil, ErrNotManaged
	}
	if !uuidRe.MatchString(rep.ID) {
		return nil, errors.New("keycloak admin: ID client không hợp lệ")
	}
	return rep, nil
}

// IsManagedNodeClient reports whether client clientID exists and carries
// ManagedAttribute == serverID, i.e. RotateNodeClientSecret would act on it.
func (c *Client) IsManagedNodeClient(ctx context.Context, clientID, serverID string) (bool, error) {
	_, err := c.managedClient(ctx, clientID, serverID)
	if errors.Is(err, ErrNotManaged) {
		return false, nil
	}
	return err == nil, err
}

// RotateNodeClientSecret generates a new secret for client clientID and
// returns it, only if the client carries ManagedAttribute == serverID (same
// rule as DeleteNodeClient); otherwise it returns ErrNotManaged and changes
// nothing. The old secret stops working immediately. The new secret is
// returned to the caller only, never logged or put in an error.
func (c *Client) RotateNodeClientSecret(ctx context.Context, clientID, serverID string) (string, error) {
	rep, err := c.managedClient(ctx, clientID, serverID)
	if err != nil {
		return "", err
	}
	status, _, body, err := c.adminDo(ctx, http.MethodPost, "/clients/"+rep.ID+"/client-secret", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("keycloak admin: tạo lại client secret trả về HTTP %d", status)
	}
	return parseSecret(body)
}
