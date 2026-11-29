// Package keycloakadmin talks to the Keycloak Admin REST API with the access
// token of the admin who is making the current CA request. The CA holds no
// Keycloak credential of its own: no service account, no secret file, no
// cached token. Every call takes the admin's raw bearer token from the
// context (WithToken); without one it fails with ErrNoToken. Keycloak then
// authorizes the call with the admin's own realm-management roles:
//
//   - manage-clients: create, delete and rotate the secret of the Keycloak
//     clients of sshtrust-node (only clients marked with ManagedAttribute);
//   - view-users: search and look up users so admins can only grant access
//     to users that exist (users.go).
//
// A 401 from Keycloak (token not accepted) yields ErrUnauthorized, a 403
// (admin lacks the role) ErrForbidden; nothing is retried. Tokens, generated
// node client secrets and Keycloak response bodies never appear in an error
// or a log line.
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
	"regexp"
	"strings"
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
	// maxTokenLen bounds the admin token forwarded to Keycloak.
	maxTokenLen = 16 << 10
	httpTimeout = 15 * time.Second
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
		return errors.New("phải dùng https (http chỉ được phép với localhost/127.0.0.1 khi dev): CA gửi access token của admin tới Keycloak")
	}
	return nil
}

func isLoopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// Client talks to the Keycloak Admin REST API of one realm. It is stateless
// (no credential, no token cache) and safe for concurrent use.
type Client struct {
	adminBase string
	audience  string
	http      *http.Client
	log       *slog.Logger
}

// Config configures New.
type Config struct {
	Issuer     string // keycloak.issuer
	Audience   string // keycloak.audience (sshtrust-ca), added to node tokens
	HTTPClient *http.Client
	Log        *slog.Logger // nil = slog.Default()
}

func New(c Config) (*Client, error) {
	base, err := AdminBaseURL(c.Issuer)
	if err != nil {
		return nil, err
	}
	if c.Audience == "" {
		return nil, errors.New("thiếu audience")
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: httpTimeout}
	}
	// Never follow redirects: the admin's bearer token must only go to the
	// configured host.
	hcCopy := *hc
	hcCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	log := c.Log
	if log == nil {
		log = slog.Default()
	}
	return &Client{adminBase: base, audience: c.Audience, http: &hcCopy, log: log}, nil
}

// ---- admin token ----

var (
	// ErrNoToken: the context carries no admin token (WithToken). Nothing
	// was sent to Keycloak.
	ErrNoToken = errors.New("keycloak admin: thiếu token của admin trong request")
	// ErrUnauthorized: Keycloak answered 401, i.e. did not accept the admin's
	// token (expired, revoked session, other realm).
	ErrUnauthorized = errors.New("keycloak admin: Keycloak không chấp nhận token của admin (HTTP 401)")
	// ErrForbidden: Keycloak answered 403, i.e. the admin's account lacks
	// the realm-management role the call needs (manage-clients/view-users).
	ErrForbidden = errors.New("keycloak admin: tài khoản admin thiếu quyền realm-management trên Keycloak (HTTP 403)")
)

// tokenKey carries the admin token. The value is a pointer to a type with
// redacting String/GoString, so a context printed by mistake (any fmt verb,
// including %#v) does not show the token.
type tokenKey struct{}

type adminToken struct{ raw string }

func (*adminToken) String() string   { return "[redacted-token]" }
func (*adminToken) GoString() string { return "[redacted-token]" }

// WithToken returns ctx carrying raw, the bearer token of the admin whose
// request is being served. It must only ever be the token of that request:
// never a stored token or another user's. Derived contexts (including
// context.WithoutCancel for cleanup) keep it.
func WithToken(ctx context.Context, raw string) context.Context {
	return context.WithValue(ctx, tokenKey{}, &adminToken{raw: raw})
}

// tokenFrom returns the admin token of ctx, or ErrNoToken. The token must be
// a visible-ASCII string without spaces (a JWT), so it cannot break the
// Authorization header.
func tokenFrom(ctx context.Context) (string, error) {
	t, ok := ctx.Value(tokenKey{}).(*adminToken)
	if !ok || t == nil || t.raw == "" || len(t.raw) > maxTokenLen || !printableASCII(t.raw) {
		return "", ErrNoToken
	}
	return t.raw, nil
}

// HasToken reports whether ctx carries a usable admin token.
func HasToken(ctx context.Context) bool {
	_, err := tokenFrom(ctx)
	return err == nil
}

// IsAuthError reports whether err comes from Keycloak refusing the admin's
// token (ErrUnauthorized), the admin's permissions (ErrForbidden), or the
// token being absent (ErrNoToken): in all three cases nothing was changed.
func IsAuthError(err error) bool {
	return errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrNoToken)
}

// adminDo calls the admin API with the admin token of ctx. 401 and 403 are
// returned as errors wrapping ErrUnauthorized / ErrForbidden; other statuses
// are returned to the caller. Errors never carry the token or the body.
func (c *Client) adminDo(ctx context.Context, method, path string, payload any) (int, http.Header, []byte, error) {
	tok, err := tokenFrom(ctx)
	if err != nil {
		return 0, nil, nil, err
	}
	var raw []byte
	if payload != nil {
		if raw, err = json.Marshal(payload); err != nil {
			return 0, nil, nil, err
		}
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
			err = ue.Err // no URL (it may carry query values)
		}
		return 0, nil, nil, fmt.Errorf("keycloak admin %s: %w", method, err)
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return resp.StatusCode, nil, nil, ErrUnauthorized
	case http.StatusForbidden:
		return resp.StatusCode, nil, nil, ErrForbidden
	}
	if rerr != nil || len(body) > maxResponse {
		return 0, nil, nil, fmt.Errorf("keycloak admin %s: phản hồi không đọc được hoặc quá lớn", method)
	}
	return resp.StatusCode, resp.Header, body, nil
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
	// Token first: without one nothing is sent, nothing to clean.
	if _, err := tokenFrom(ctx); err != nil {
		return "", err
	}
	status, hdr, _, err := c.adminDo(ctx, http.MethodPost, "/clients", c.nodeClientRep(clientID, serverID))
	if err != nil {
		if IsAuthError(err) {
			// Keycloak refused the token or the admin's permissions before
			// creating anything.
			return "", err
		}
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
// context detached from cancellation but carrying the same admin token (the
// token of this request, never another), and returns cause (wrapping
// ErrOrphanedClient if the removal itself failed).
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

// ServiceAccountSubject returns the ID (the access token's `sub`) of the
// service-account user of client clientID, only if the client carries
// ManagedAttribute == serverID; otherwise ErrNotManaged. Read only
// (GET /clients/{id}/service-account-user, needs view-clients, implied by
// manage-clients). The user must be named "service-account-<clientID>"
// (lowercased), as Keycloak names it and as policy.IsServiceAccount expects.
func (c *Client) ServiceAccountSubject(ctx context.Context, clientID, serverID string) (string, error) {
	rep, err := c.managedClient(ctx, clientID, serverID)
	if err != nil {
		return "", err
	}
	status, _, body, err := c.adminDo(ctx, http.MethodGet, "/clients/"+rep.ID+"/service-account-user", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("keycloak admin: đọc service account của client trả về HTTP %d", status)
	}
	var u struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	}
	if json.Unmarshal(body, &u) != nil || !uuidRe.MatchString(u.ID) ||
		u.Username != "service-account-"+strings.ToLower(clientID) {
		return "", errors.New("keycloak admin: phản hồi service account của client không hợp lệ")
	}
	return u.ID, nil
}

// ReadNodeClientSecret returns the current secret of client clientID, only
// if the client carries ManagedAttribute == serverID (same rule as
// RotateNodeClientSecret); otherwise it returns ErrNotManaged. Nothing
// changes in Keycloak (GET only): the node keeps working with this secret.
// The secret is returned to the caller only, never logged or put in an error.
func (c *Client) ReadNodeClientSecret(ctx context.Context, clientID, serverID string) (string, error) {
	rep, err := c.managedClient(ctx, clientID, serverID)
	if err != nil {
		return "", err
	}
	return c.clientSecret(ctx, rep.ID)
}

// PurgeRotatedSecret deletes the "rotated secret" of client clientID, only if
// the client carries ManagedAttribute == serverID (otherwise ErrNotManaged),
// via DELETE /clients/{id}/client-secret/rotated (R3-03). A realm with the
// client policy executor secret-rotation (Keycloak >= 21) keeps the previous
// secret valid for a grace period after RotateNodeClientSecret, so whoever
// held it could still ask for new tokens. 404 and 405 (an older Keycloak
// without the endpoint, a proxy blocking the path, or nothing to delete) are
// not errors, but they are reported: skippedStatus is that HTTP status (0
// when Keycloak answered 200/204), so the caller can audit it (R4-01). Any
// other failure is returned: the caller must report it (the new secret is
// not lost; the rotated one has to be removed by hand). Needs manage-clients.
func (c *Client) PurgeRotatedSecret(ctx context.Context, clientID, serverID string) (skippedStatus int, err error) {
	rep, err := c.managedClient(ctx, clientID, serverID)
	if err != nil {
		return 0, err
	}
	status, _, _, err := c.adminDo(ctx, http.MethodDelete, "/clients/"+rep.ID+"/client-secret/rotated", nil)
	if err != nil {
		return 0, err
	}
	switch status {
	case http.StatusOK, http.StatusNoContent:
		return 0, nil
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return status, nil
	}
	return 0, fmt.Errorf("keycloak admin: xóa rotated secret của client trả về HTTP %d", status)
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
