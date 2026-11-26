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
)

// renderInstallScript replaces the three placeholders in tmpl. Every value
// must match scriptSafe and every placeholder must be present; otherwise it
// returns an error and nothing must be served.
func renderInstallScript(tmpl, caURL, tokenURL, userCAFP string) (string, error) {
	pairs := []struct{ ph, v string }{{phCAURL, caURL}, {phTokenURL, tokenURL}, {phUserCAFP, userCAFP}}
	args := make([]string, 0, 2*len(pairs))
	for _, p := range pairs {
		if !scriptSafe.MatchString(p.v) {
			return "", fmt.Errorf("install script: unsafe value for %s: %q", p.ph, p.v)
		}
		if !strings.Contains(tmpl, p.ph) {
			return "", fmt.Errorf("install script: template lacks %s", p.ph)
		}
		args = append(args, p.ph, p.v)
	}
	// Single pass: substituted values are never rescanned.
	return strings.NewReplacer(args...).Replace(tmpl), nil
}

func (s *Server) installScript(w http.ResponseWriter, r *http.Request) {
	n := s.NodeInstall
	if !n.enabled() {
		http.NotFound(w, r)
		return
	}
	if s.rateLimited(w, s.lim.install, "install.sh", ipKey(r)) {
		return
	}
	tmpl := n.Script
	if tmpl == "" {
		tmpl = deploy.InstallNodeScript
	}
	body, err := renderInstallScript(tmpl, n.PublicURL, n.TokenURL, ssh.FingerprintSHA256(s.Issuer.UserCAPublicKey()))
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
	if s.rateLimited(w, lim, what, ipKey(r)) {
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
