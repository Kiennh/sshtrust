package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
)

// HostnameResolver finds the host names to certify when none are configured
// (-host-names / SSHTRUST_HOST_NAMES unset). The CA (>= 0.7.0) lets the node of
// a server obtain a host certificate for exactly the hostname of that server in
// its registry, and reports it in GET /v1/node/principals (servers[].hostname).
// Against an older CA, or when no server/hostname is reported, it falls back to
// os.Hostname() (the previous behaviour) and says so.
//
// It is asked on every renewal check, so renaming a server in the CA takes
// effect without restarting the node: the certificate then no longer matches
// the name and is renewed.
type HostnameResolver struct {
	CA     *CAClient
	URL    string // full URL of /v1/node/principals
	Server string // -server: which server this host is (see BuildPrincipals)
	Log    *slog.Logger
	// OSHostname is the fallback; nil = os.Hostname.
	OSHostname func() (string, error)

	last string // what was logged last, to log only changes
}

// Resolve returns the (normalized) names. An unreachable CA or an answer that
// cannot be used is an error, never a silent fallback: the caller keeps the
// current certificate and retries.
func (h *HostnameResolver) Resolve(ctx context.Context) ([]string, error) {
	body, err := h.CA.do(ctx, http.MethodGet, h.URL, nil, maxPrincipalsBody)
	if err != nil {
		return nil, fmt.Errorf("fetching the server's hostname from the CA: %w", err)
	}
	name, err := ServerHostname(body, h.Server)
	if err != nil {
		return nil, fmt.Errorf("host names from the CA: %w", err)
	}
	if name != "" {
		h.note("ca:"+name, false, "host names not set: using the hostname of this server in the CA registry (the only name the CA certifies for it); set -host-names / SSHTRUST_HOST_NAMES to override",
			"hostnames", []string{name})
		return []string{name}, nil
	}
	osName := h.OSHostname
	if osName == nil {
		osName = os.Hostname
	}
	n, err := osName()
	if err != nil || strings.TrimSpace(n) == "" {
		return nil, errors.New("no -host-names / SSHTRUST_HOST_NAMES, the CA reported no hostname for this server and os.Hostname() failed")
	}
	norm, err := normalizeHostname(n)
	if err != nil {
		return nil, fmt.Errorf("no -host-names / SSHTRUST_HOST_NAMES, the CA reported no hostname for this server and os.Hostname() is unusable: %w", err)
	}
	h.note("os:"+norm, true, "host names not set and the CA reported no hostname for this server (CA older than 0.7.0, no server bound to this client, or an empty hostname): using os.Hostname(); the CA must allow exactly this name (the server's hostname in the registry within policy.host_allow, or a policy.hosts entry), otherwise set -host-names / SSHTRUST_HOST_NAMES",
		"hostnames", []string{norm})
	return []string{norm}, nil
}

func (h *HostnameResolver) note(key string, warn bool, msg string, args ...any) {
	if key == h.last {
		return
	}
	h.last = key
	log := h.Log
	if log == nil {
		log = slog.Default()
	}
	if warn {
		log.Warn(msg, args...)
	} else {
		log.Info(msg, args...)
	}
}
