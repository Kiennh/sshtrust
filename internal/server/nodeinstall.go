package server

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/deploy"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
)

// NodeInstall configures GET /install.sh and GET /dl/{name}, which let an
// admin bootstrap a node with `curl -fsSL https://<ca>/install.sh | sudo bash`.
// Zero PublicURL = both routes answer 404.
//
// Nothing here is secret: the script carries only public URLs and the public
// User CA fingerprint, so the routes need no authentication (like
// /v1/ca/user.pub). URLs come from config only, never from Host or
// X-Forwarded-* headers, so a client cannot make the CA serve a script that
// points elsewhere.
//
// The one-time install session (POST /v1/admin/servers/{id}/install-sessions,
// GET /i/{token}, see installsession.go) serves the same template with the
// node client ID, server name and the client's current secret (read with
// the admin's token when the session was created, never rotated) embedded;
// it also needs PublicURL and keycloak.admin_api (Server.NodeClients).
type NodeInstall struct {
	PublicURL string // e.g. https://ca.evgcorp.net (no trailing '/')
	TokenURL  string // <keycloak.issuer>/protocol/openid-connect/token
	DistDir   string // directory with the files in distFiles
	// Script is the install script template; empty = deploy.InstallNodeScript.
	Script string
}

func (n NodeInstall) enabled() bool { return n.PublicURL != "" }

// distFiles is the exact allowlist for /dl/{name} with each file's type.
// User input is never used as a path: only these names reach the filesystem.
var distFiles = map[string]string{
	"sshtrust-node-linux-amd64": "application/octet-stream",
	"sshtrust-node-linux-arm64": "application/octet-stream",
	"SHA256SUMS":                "text/plain; charset=utf-8",
}

// scriptSafe mirrors config.ScriptSafe (defense in depth: config validates
// on load, the server re-checks right before embedding into shell code).
var scriptSafe = regexp.MustCompile(`^[A-Za-z0-9:/._+=-]+$`)

const (
	phCAURL    = "@@CA_URL@@"
	phTokenURL = "@@TOKEN_URL@@"
	phUserCAFP = "@@USER_CA_FP@@"
	// Filled only by the one-time install session (GET /i/{token}); the
	// generic /install.sh leaves them in place and the script treats a value
	// starting with "@@" as unset.
	phClientID     = "@@CLIENT_ID@@"
	phServer       = "@@SERVER@@"
	phClientSecret = "@@CLIENT_SECRET@@"
)

// Strict patterns for the install session values, checked right before
// embedding (never trust stored data). None allows '@', quotes, '$', '`',
// '\', whitespace or '/'. The client ID pattern is keycloakadmin's, so a
// session is refused at creation (409) for any client the rotation would
// refuse later.
var (
	installClientIDRe = regexp.MustCompile(keycloakadmin.ClientIDPattern)
	installServerRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	installSecretRe   = regexp.MustCompile(`^[A-Za-z0-9._~+=-]{16,256}$`)
)

// scriptValue is one placeholder and the value replacing it. secret values
// never appear in errors.
type scriptValue struct {
	ph, v  string
	re     *regexp.Regexp
	secret bool
}

// renderScript replaces every placeholder of vals in tmpl in a single pass
// (substituted values are never rescanned). Every value must match its
// pattern and every placeholder must be present; otherwise it returns an
// error and nothing must be served.
func renderScript(tmpl string, vals []scriptValue) (string, error) {
	args := make([]string, 0, 2*len(vals))
	for _, p := range vals {
		if !p.re.MatchString(p.v) {
			if p.secret {
				return "", fmt.Errorf("install script: unsafe value for %s (%d bytes)", p.ph, len(p.v))
			}
			return "", fmt.Errorf("install script: unsafe value for %s: %q", p.ph, p.v)
		}
		if !strings.Contains(tmpl, p.ph) {
			return "", fmt.Errorf("install script: template lacks %s", p.ph)
		}
		args = append(args, p.ph, p.v)
	}
	return strings.NewReplacer(args...).Replace(tmpl), nil
}

func baseScriptValues(caURL, tokenURL, userCAFP string) []scriptValue {
	return []scriptValue{
		{ph: phCAURL, v: caURL, re: scriptSafe},
		{ph: phTokenURL, v: tokenURL, re: scriptSafe},
		{ph: phUserCAFP, v: userCAFP, re: scriptSafe},
	}
}

// renderInstallScript renders the generic /install.sh: the three public
// placeholders only; @@CLIENT_ID@@, @@SERVER@@ and @@CLIENT_SECRET@@ stay.
func renderInstallScript(tmpl, caURL, tokenURL, userCAFP string) (string, error) {
	return renderScript(tmpl, baseScriptValues(caURL, tokenURL, userCAFP))
}

// renderSessionScript renders the script of a one-time install session: all
// six placeholders, with the node client credentials embedded.
func renderSessionScript(tmpl, caURL, tokenURL, userCAFP, clientID, server, secret string) (string, error) {
	return renderScript(tmpl, append(baseScriptValues(caURL, tokenURL, userCAFP),
		scriptValue{ph: phClientID, v: clientID, re: installClientIDRe},
		scriptValue{ph: phServer, v: server, re: installServerRe},
		scriptValue{ph: phClientSecret, v: secret, re: installSecretRe, secret: true},
	))
}

// installTemplate is the install script template in use.
func (n NodeInstall) installTemplate() string {
	if n.Script == "" {
		return deploy.InstallNodeScript
	}
	return n.Script
}

func (s *Server) installScript(w http.ResponseWriter, r *http.Request) {
	n := s.NodeInstall
	if !n.enabled() {
		http.NotFound(w, r)
		return
	}
	if s.rateLimited(w, s.lim.install, "install.sh", s.ipKey(r)) {
		return
	}
	body, err := renderInstallScript(n.installTemplate(), n.PublicURL, n.TokenURL, ssh.FingerprintSHA256(s.Issuer.UserCAPublicKey()))
	if err != nil {
		s.internal(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/x-shellscript; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(body))
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	n := s.NodeInstall
	name := r.PathValue("name")
	ctype, ok := distFiles[name]
	if !n.enabled() || n.DistDir == "" || !ok {
		http.NotFound(w, r)
		return
	}
	// Binaries (MB each) get a much lower budget than the small text files.
	lim, what := s.lim.install, "dl SHA256SUMS"
	if name != "SHA256SUMS" {
		lim, what = s.lim.binary, "dl binary"
	}
	if s.rateLimited(w, lim, what, s.ipKey(r)) {
		return
	}
	// os.Root confines every lookup to DistDir: "..", absolute paths and
	// symlinks that leave the directory all fail.
	root, err := os.OpenRoot(n.DistDir)
	if err != nil {
		s.Log.Warn("node download: dist dir unavailable", "err", err)
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.Log.Warn("node download: open failed", "file", name, "err", err)
		}
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		s.Log.Warn("node download: not a regular file", "file", name)
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-cache")
	if name != "SHA256SUMS" {
		h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	http.ServeContent(w, r, name, st.ModTime(), f)
}
