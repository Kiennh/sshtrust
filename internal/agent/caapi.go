package agent

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

// This file holds the typed CA endpoints beyond enroll/sign: the server list,
// the caller's own audit log and the admin API. Paths follow api/openapi.yaml.

// Servers lists the servers the caller may log into (GET /v1/servers). q is an
// optional server-side filter (case-insensitive on name/hostname/description).
func (c *CAClient) Servers(ctx context.Context, token, q string) ([]api.MyServer, error) {
	path := "/v1/servers"
	if q != "" {
		path += "?" + url.Values{"q": {q}}.Encode()
	}
	var out []api.MyServer
	return out, c.do(ctx, http.MethodGet, path, token, nil, &out)
}

// AuditQuery are the filters of GET /v1/audit/me and GET /v1/admin/audit.
type AuditQuery struct {
	// Admin-only (the /me endpoint answers 400 to them).
	User, Actor, Source string

	Actions                           []string
	Server, Account, DeviceID, Serial string
	Result                            string
	From, To                          time.Time
	Limit                             int
	Cursor                            string
}

// Values encodes the query; admin selects whether admin-only fields are sent.
func (q AuditQuery) Values(admin bool) url.Values {
	v := url.Values{}
	set := func(k, val string) {
		if val != "" {
			v.Set(k, val)
		}
	}
	if admin {
		set("user", q.User)
		set("actor", q.Actor)
		set("source", q.Source)
	}
	for _, a := range q.Actions {
		v.Add("action", a)
	}
	set("server", q.Server)
	set("account", q.Account)
	set("device_id", q.DeviceID)
	set("serial", q.Serial)
	set("result", q.Result)
	if !q.From.IsZero() {
		v.Set("from", q.From.UTC().Format(time.RFC3339))
	}
	if !q.To.IsZero() {
		v.Set("to", q.To.UTC().Format(time.RFC3339))
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	set("cursor", q.Cursor)
	return v
}

func withQuery(path string, v url.Values) string {
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

// AuditMe returns the caller's own events, newest first (GET /v1/audit/me).
func (c *CAClient) AuditMe(ctx context.Context, token string, q AuditQuery) (*api.AuditPage, error) {
	var out api.AuditPage
	return &out, c.do(ctx, http.MethodGet, withQuery("/v1/audit/me", q.Values(false)), token, nil, &out)
}

// ---- admin ----

func (c *CAClient) AdminDevices(ctx context.Context, token, status, owner string) ([]api.DeviceResponse, error) {
	v := url.Values{}
	if status != "" {
		v.Set("status", status)
	}
	if owner != "" {
		v.Set("owner", owner)
	}
	var out []api.DeviceResponse
	return out, c.do(ctx, http.MethodGet, withQuery("/v1/admin/devices", v), token, nil, &out)
}

func (c *CAClient) ApproveDevice(ctx context.Context, token, id string) error {
	return c.do(ctx, http.MethodPost, "/v1/admin/devices/"+url.PathEscape(id)+"/approve", token, nil, nil)
}

// RevokeDevice revokes a device (owner or admin); its live certs go on the KRL.
func (c *CAClient) RevokeDevice(ctx context.Context, token, id string) error {
	return c.do(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(id)+"/revoke", token, nil, nil)
}

func (c *CAClient) AdminServers(ctx context.Context, token string) ([]api.ServerResponse, error) {
	var out []api.ServerResponse
	return out, c.do(ctx, http.MethodGet, "/v1/admin/servers", token, nil, &out)
}

func (c *CAClient) CreateServer(ctx context.Context, token string, req api.ServerRequest) (*api.ServerResponse, error) {
	var out api.ServerResponse
	return &out, c.do(ctx, http.MethodPost, "/v1/admin/servers", token, req, &out)
}

// UpdateServer replaces every field of the server except its name.
func (c *CAClient) UpdateServer(ctx context.Context, token, id string, req api.ServerRequest) (*api.ServerUpdateResponse, error) {
	var out api.ServerUpdateResponse
	return &out, c.do(ctx, http.MethodPut, "/v1/admin/servers/"+url.PathEscape(id), token, req, &out)
}

func (c *CAClient) DeleteServer(ctx context.Context, token, id string) (*api.RevocationResponse, error) {
	var out api.RevocationResponse
	return &out, c.do(ctx, http.MethodDelete, "/v1/admin/servers/"+url.PathEscape(id), token, nil, &out)
}

// AdminGrants lists grants; empty filters are omitted.
func (c *CAClient) AdminGrants(ctx context.Context, token, serverID, subjectType, subject string) ([]api.GrantResponse, error) {
	v := url.Values{}
	if serverID != "" {
		v.Set("server_id", serverID)
	}
	if subjectType != "" {
		v.Set("subject_type", subjectType)
	}
	if subject != "" {
		v.Set("subject", subject)
	}
	var out []api.GrantResponse
	return out, c.do(ctx, http.MethodGet, withQuery("/v1/admin/grants", v), token, nil, &out)
}

func (c *CAClient) CreateGrant(ctx context.Context, token string, req api.GrantRequest) (*api.GrantResponse, error) {
	var out api.GrantResponse
	return &out, c.do(ctx, http.MethodPost, "/v1/admin/grants", token, req, &out)
}

func (c *CAClient) DeleteGrant(ctx context.Context, token, id string) (*api.RevocationResponse, error) {
	var out api.RevocationResponse
	return &out, c.do(ctx, http.MethodDelete, "/v1/admin/grants/"+url.PathEscape(id), token, nil, &out)
}

func (c *CAClient) AdminUsers(ctx context.Context, token string) ([]api.UserSummary, error) {
	var out []api.UserSummary
	return out, c.do(ctx, http.MethodGet, "/v1/admin/users", token, nil, &out)
}

func (c *CAClient) UserAccess(ctx context.Context, token, username string) (*api.UserAccessResponse, error) {
	var out api.UserAccessResponse
	return &out, c.do(ctx, http.MethodGet, "/v1/admin/users/"+url.PathEscape(username)+"/access", token, nil, &out)
}

func (c *CAClient) AdminAudit(ctx context.Context, token string, q AuditQuery) (*api.AuditPage, error) {
	var out api.AuditPage
	return &out, c.do(ctx, http.MethodGet, withQuery("/v1/admin/audit", q.Values(true)), token, nil, &out)
}

// AdminAuditCSV streams the CSV export (format=csv, at most api.AuditCSVMaxRows
// rows) to w and reports whether the CA truncated it.
func (c *CAClient) AdminAuditCSV(ctx context.Context, token string, q AuditQuery, w io.Writer) (truncated bool, err error) {
	v := q.Values(true)
	v.Set("format", "csv")
	v.Del("limit") // ignored by the CA for csv
	resp, err := c.request(ctx, http.MethodGet, withQuery("/v1/admin/audit", v), token, nil, "text/csv")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	truncated = resp.Header.Get("X-SSHTrust-Truncated") == "true"
	_, err = io.Copy(w, resp.Body)
	return truncated, err
}
