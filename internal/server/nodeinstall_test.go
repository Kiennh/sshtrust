package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/deploy"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

const testTmpl = "#!/usr/bin/env bash\nCA_URL=\"@@CA_URL@@\"\nTOKEN_URL=\"@@TOKEN_URL@@\"\nFP=\"@@USER_CA_FP@@\"\necho \"$CA_URL/dl\" @@CA_URL@@\n"

// nodeInstallServer returns a handler with node install enabled, its dist
// directory (containing the allowlisted files) and the User CA fingerprint.
func nodeInstallServer(t *testing.T, mut func(*NodeInstall)) (http.Handler, string, string) {
	t.Helper()
	return nodeInstallServerLimits(t, mut, Limits{InstallPerMinute: -1, BinaryPerMinute: -1})
}

func nodeInstallServerLimits(t *testing.T, mut func(*NodeInstall), limits Limits) (http.Handler, string, string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"sshtrust-node-linux-amd64": "\x7fELF-amd64",
		"sshtrust-node-linux-arm64": "\x7fELF-arm64",
		"SHA256SUMS":                "abc  sshtrust-node-linux-amd64\n",
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	userCA := signer(t)
	pol := &policy.Config{}
	pol.Defaults()
	ni := NodeInstall{
		PublicURL: "https://ca.example.test",
		TokenURL:  "https://sso.example.test/realms/corp/protocol/openid-connect/token",
		DistDir:   dir,
		Script:    testTmpl,
	}
	if mut != nil {
		mut(&ni)
	}
	srv := &Server{
		Tokens: fakeTokens{}, Issuer: ca.NewLocalIssuerFromSigners(userCA, signer(t)),
		Store: registry.NewMemoryStore(), Policy: pol, NodeInstall: ni,
		Limits: limits,
	}
	return srv.Handler(), dir, ssh.FingerprintSHA256(userCA.PublicKey())
}

func TestNodeInstallDisabled(t *testing.T) {
	for _, ni := range []NodeInstall{{}, {DistDir: "/nonexistent", Script: testTmpl}} {
		h, _, _ := nodeInstallServer(t, func(n *NodeInstall) { *n = ni })
		for _, p := range []string{"/install.sh", "/dl/SHA256SUMS", "/dl/sshtrust-node-linux-amd64"} {
			if rec := do(t, h, "GET", p, "", nil); rec.Code != http.StatusNotFound {
				t.Errorf("%+v %s: got %d, want 404", ni, p, rec.Code)
			}
		}
	}
	// public_url set but dist dir unset: script on, downloads 404.
	h, _, _ := nodeInstallServer(t, func(n *NodeInstall) { n.DistDir = "" })
	if rec := do(t, h, "GET", "/dl/SHA256SUMS", "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("no dist dir: got %d", rec.Code)
	}
}

func TestInstallScriptRender(t *testing.T) {
	h, _, fp := nodeInstallServer(t, nil)
	rec := do(t, h, "GET", "/install.sh", "", nil) // no Authorization header
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	want := "#!/usr/bin/env bash\nCA_URL=\"https://ca.example.test\"\n" +
		"TOKEN_URL=\"https://sso.example.test/realms/corp/protocol/openid-connect/token\"\n" +
		"FP=\"" + fp + "\"\necho \"$CA_URL/dl\" https://ca.example.test\n"
	if got := rec.Body.String(); got != want {
		t.Fatalf("script:\n%s\nwant:\n%s", got, want)
	}
	for k, v := range map[string]string{
		"Content-Type":           "text/x-shellscript; charset=utf-8",
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}

	// Host / X-Forwarded-* must not influence the script.
	req := httptest.NewRequest("GET", "/install.sh", nil)
	req.Host = "evil.example"
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("Forwarded", "host=evil.example;proto=http")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK || rec2.Body.String() != want {
		t.Fatalf("spoofed host changed script: %d\n%s", rec2.Code, rec2.Body)
	}
}

// The embedded template must contain every placeholder the CA fills in.
func TestInstallScriptEmbeddedTemplate(t *testing.T) {
	h, _, fp := nodeInstallServer(t, func(n *NodeInstall) { n.Script = "" })
	rec := do(t, h, "GET", "/install.sh", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("embedded template: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, s := range []string{"https://ca.example.test", "/protocol/openid-connect/token", fp} {
		if !strings.Contains(body, s) {
			t.Errorf("rendered script lacks %q", s)
		}
	}
	for _, ph := range []string{phCAURL, phTokenURL, phUserCAFP} {
		if strings.Contains(body, ph) {
			t.Errorf("placeholder %s left in script", ph)
		}
	}
	if !strings.Contains(deploy.InstallNodeScript, phCAURL) {
		t.Fatal("deploy.InstallNodeScript lacks @@CA_URL@@")
	}
}

func TestRenderInstallScriptRejectsUnsafe(t *testing.T) {
	good := "https://ca.example.test"
	fp := "SHA256:abcDEF+/0123="
	for name, c := range map[string][3]string{
		"semicolon": {good + ";id", good, fp},
		"subshell":  {good, good + "/$(id)", fp},
		"backtick":  {good, good, fp + "`id`"},
		"quote":     {good + `"`, good, fp},
		"newline":   {good + "\nid", good, fp},
		"query":     {good + "?x=1", good, fp},
		"fragment":  {good, good + "#x", fp},
		"space":     {good + " x", good, fp},
		"empty":     {"", good, fp},
	} {
		if _, err := renderInstallScript(testTmpl, c[0], c[1], c[2]); err == nil {
			t.Errorf("%s: unsafe value accepted", name)
		}
	}
	if _, err := renderInstallScript("no placeholders", good, good, fp); err == nil {
		t.Error("template without placeholders accepted")
	}
	// '@' is not script-safe, so a value can never smuggle in a placeholder.
	if _, err := renderInstallScript(testTmpl, good, good+"/@@CA_URL@@", fp); err == nil {
		t.Error("value containing a placeholder accepted")
	}
}

// Unsafe config reaching the server anyway (config validation bypassed)
// yields 500 and no script.
func TestInstallScriptUnsafeConfig500(t *testing.T) {
	h, _, _ := nodeInstallServer(t, func(n *NodeInstall) { n.TokenURL = "https://sso/$(reboot)" })
	rec := do(t, h, "GET", "/install.sh", "", nil)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "reboot") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

func TestDownload(t *testing.T) {
	h, dir, _ := nodeInstallServer(t, nil)
	for name, want := range map[string][2]string{
		"sshtrust-node-linux-amd64": {"\x7fELF-amd64", "application/octet-stream"},
		"sshtrust-node-linux-arm64": {"\x7fELF-arm64", "application/octet-stream"},
		"SHA256SUMS":                {"abc  sshtrust-node-linux-amd64\n", "text/plain; charset=utf-8"},
	} {
		rec := do(t, h, "GET", "/dl/"+name, "", nil) // no Authorization header
		if rec.Code != http.StatusOK || rec.Body.String() != want[0] {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); ct != want[1] {
			t.Errorf("%s: Content-Type %q", name, ct)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing nosniff", name)
		}
	}

	// Files outside the allowlist, even if present in or next to the dir.
	secret := filepath.Join(filepath.Dir(dir), "secret")
	if err := os.WriteFile(secret, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other"), []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "SHA256SUMS"), []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/dl/../secret", "/dl/..%2fsecret", "/dl/..%2Fsecret", "/dl/%2e%2e%2fsecret", "/dl/other",
		"/dl/sha256sums", "/dl/SHA256SUMS.sig", "/dl/Sshtrust-node-linux-amd64", "/dl/sshtrust-node-linux-amd64%00",
		"/dl/sub/SHA256SUMS", "/dl/sub%2fSHA256SUMS", "/dl/", "/dl", "/dl/.", "/dl/..", "/dl/%2fetc%2fpasswd",
	} {
		rec := do(t, h, "GET", p, "", nil)
		if strings.Contains(rec.Body.String(), "TOP-SECRET") {
			t.Errorf("%s leaked content", p)
		}
		// ServeMux redirects unclean paths ("/dl/../x" -> "/x", "/dl/." ->
		// "/dl/") instead of routing them; the target must serve nothing.
		if rec.Code/100 == 3 {
			loc := rec.Header().Get("Location")
			rec = do(t, h, "GET", loc, "", nil)
			if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "TOP-SECRET") {
				t.Errorf("%s -> %s: got %d", p, loc, rec.Code)
			}
			continue
		}
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), dir) {
			t.Errorf("%s: response reveals dist dir", p)
		}
	}
}

func TestDownloadSymlinkAndMissing(t *testing.T) {
	h, dir, _ := nodeInstallServer(t, nil)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	amd := filepath.Join(dir, "sshtrust-node-linux-amd64")
	os.Remove(amd)
	if err := os.Symlink(outside, amd); err != nil {
		t.Skip("symlink unsupported:", err)
	}
	rec := do(t, h, "GET", "/dl/sshtrust-node-linux-amd64", "", nil)
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "TOP-SECRET") {
		t.Fatalf("symlink escape: %d %q", rec.Code, rec.Body)
	}
	// Relative symlink climbing out of the dir.
	arm := filepath.Join(dir, "sshtrust-node-linux-arm64")
	os.Remove(arm)
	rel, _ := filepath.Rel(dir, outside)
	if err := os.Symlink(rel, arm); err != nil {
		t.Fatal(err)
	}
	if rec := do(t, h, "GET", "/dl/sshtrust-node-linux-arm64", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("relative symlink escape: %d %q", rec.Code, rec.Body)
	}
	// Missing file and a directory in place of a file.
	os.Remove(filepath.Join(dir, "SHA256SUMS"))
	if rec := do(t, h, "GET", "/dl/SHA256SUMS", "", nil); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), dir) {
		t.Fatalf("missing: %d %q", rec.Code, rec.Body)
	}
	if err := os.Mkdir(filepath.Join(dir, "SHA256SUMS"), 0o755); err != nil {
		t.Fatal(err)
	}
	if rec := do(t, h, "GET", "/dl/SHA256SUMS", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("directory: %d", rec.Code)
	}
	// Dist dir itself missing.
	h2, _, _ := nodeInstallServer(t, func(n *NodeInstall) { n.DistDir = filepath.Join(dir, "nope") })
	if rec := do(t, h2, "GET", "/dl/sshtrust-node-linux-amd64", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("missing dir: %d", rec.Code)
	}
}

// get issues GET path from remote address addr ("ip:port").
func get(t *testing.T, h http.Handler, path, addr string) int {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

const (
	amd64Path = "/dl/sshtrust-node-linux-amd64"
	arm64Path = "/dl/sshtrust-node-linux-arm64"
	sumsPath  = "/dl/SHA256SUMS"
)

func TestDownloadRateLimitSeparateBudgets(t *testing.T) {
	h, _, _ := nodeInstallServerLimits(t, nil, Limits{InstallPerMinute: 4, BinaryPerMinute: 2})
	const a, b = "198.51.100.7:4000", "198.51.100.8:4000"
	// Both binaries share the low binary budget.
	if c := get(t, h, amd64Path, a); c != 200 {
		t.Fatalf("amd64 #1: %d", c)
	}
	if c := get(t, h, arm64Path, a); c != 200 {
		t.Fatalf("arm64 #1: %d", c)
	}
	if c := get(t, h, amd64Path, a); c != http.StatusTooManyRequests {
		t.Fatalf("binary over budget: %d", c)
	}
	// The script and SHA256SUMS are unaffected and share the install budget.
	for i, p := range []string{"/install.sh", sumsPath, "/install.sh", sumsPath} {
		if c := get(t, h, p, a); c != 200 {
			t.Fatalf("install budget #%d %s: %d", i, p, c)
		}
	}
	if c := get(t, h, "/install.sh", a); c != http.StatusTooManyRequests {
		t.Fatalf("install over budget: %d", c)
	}
	// Exhausting the install budget does not touch binaries of another IP,
	// and other IPs keep their own budgets.
	if c := get(t, h, arm64Path, b); c != 200 {
		t.Fatalf("other ip binary: %d", c)
	}
	if c := get(t, h, sumsPath, b); c != 200 {
		t.Fatalf("other ip sums: %d", c)
	}
	// Retry-After on 429.
	req := httptest.NewRequest("GET", amd64Path, nil)
	req.RemoteAddr = a
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("429 without Retry-After: %d %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestDownloadRateLimitDefaults(t *testing.T) {
	var l Limits
	l.applyDefaults()
	if l.InstallPerMinute != 120 || l.BinaryPerMinute != 10 {
		t.Fatalf("defaults %+v", l)
	}
	h, _, _ := nodeInstallServerLimits(t, nil, Limits{})
	const a = "203.0.113.9:1"
	for i := range 10 {
		if c := get(t, h, amd64Path, a); c != 200 {
			t.Fatalf("binary #%d: %d", i, c)
		}
	}
	if c := get(t, h, amd64Path, a); c != http.StatusTooManyRequests {
		t.Fatalf("binary #11: %d", c)
	}
	if c := get(t, h, "/install.sh", a); c != 200 {
		t.Fatalf("script after binary limit: %d", c)
	}
}

func TestDownloadRateLimitDisabled(t *testing.T) {
	// Negative disables only that limit.
	h, _, _ := nodeInstallServerLimits(t, nil, Limits{InstallPerMinute: 1, BinaryPerMinute: -1})
	const a = "203.0.113.10:1"
	for i := range 50 {
		if c := get(t, h, amd64Path, a); c != 200 {
			t.Fatalf("binary #%d with limit off: %d", i, c)
		}
	}
	if c := get(t, h, "/install.sh", a); c != 200 {
		t.Fatalf("script #1: %d", c)
	}
	if c := get(t, h, sumsPath, a); c != http.StatusTooManyRequests {
		t.Fatalf("sums over install budget: %d", c)
	}
	h, _, _ = nodeInstallServerLimits(t, nil, Limits{InstallPerMinute: -1, BinaryPerMinute: 1})
	for i := range 50 {
		if c := get(t, h, "/install.sh", a); c != 200 {
			t.Fatalf("script #%d with limit off: %d", i, c)
		}
	}
}

func TestDownloadRateLimitIPv6Per64(t *testing.T) {
	h, _, _ := nodeInstallServerLimits(t, nil, Limits{InstallPerMinute: -1, BinaryPerMinute: 1})
	if c := get(t, h, amd64Path, "[2001:db8:1:2::1]:443"); c != 200 {
		t.Fatalf("first: %d", c)
	}
	// Another address in the same /64 shares the budget.
	if c := get(t, h, amd64Path, "[2001:db8:1:2:ffff:ffff:ffff:fffe]:443"); c != http.StatusTooManyRequests {
		t.Fatalf("same /64: %d", c)
	}
	// A different /64 has its own.
	if c := get(t, h, amd64Path, "[2001:db8:1:3::1]:443"); c != 200 {
		t.Fatalf("other /64: %d", c)
	}
}
