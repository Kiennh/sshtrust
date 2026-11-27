package agent

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

// This file holds the typed CA endpoints beyond enroll/sign: the server list,
// the caller's own audit log and device revocation. The CLI never calls
// /v1/admin/* (the CA rejects CLI tokens there; admins use the admin portal).
// Paths follow api/openapi.yaml.

// Servers lists the servers the caller may log into (GET /v1/servers). q is an
// optional server-side filter (case-insensitive on name/hostname/description).
// deviceID, when non-empty, is this machine's enrolled device: the list then
// also holds servers granted to that device alone (account via "device"). The
// CA answers 404 when the device is unknown or not the caller's; callers
// should retry without deviceID (see IsNotFound).
func (c *CAClient) Servers(ctx context.Context, token, q, deviceID string) ([]api.MyServer, error) {
	v := url.Values{}
	if q != "" {
		v.Set("q", q)
	}
	if deviceID != "" {
		v.Set("device_id", deviceID)
	}
	path := withQuery("/v1/servers", v)
	var out []api.MyServer
	return out, c.do(ctx, http.MethodGet, path, token, nil, &out)
}

// AuditQuery are the filters of GET /v1/audit/me.
type AuditQuery struct {
	Actions                           []string
	Server, Account, DeviceID, Serial string
	Result                            string
	From, To                          time.Time
	Limit                             int
	Cursor                            string
}

// Values encodes the query.
func (q AuditQuery) Values() url.Values {
	v := url.Values{}
	set := func(k, val string) {
		if val != "" {
			v.Set(k, val)
		}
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
	return &out, c.do(ctx, http.MethodGet, withQuery("/v1/audit/me", q.Values()), token, nil, &out)
}

// ---- devices ----

// RevokeDevice revokes a device (owner or admin); its live certs go on the KRL.
func (c *CAClient) RevokeDevice(ctx context.Context, token, id string) error {
	return c.do(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(id)+"/revoke", token, nil, nil)
}
