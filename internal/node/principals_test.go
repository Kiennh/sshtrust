package node

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuildPrincipals(t *testing.T) {
	body := `{"servers":[
	  {"name":"sshd-1","accounts":{"ubuntu-dev":["sshd-1:ubuntu-dev"],"deploy":["sshd-1:deploy"]}},
	  {"name":"sshd-2","accounts":{"ubuntu-dev":["sshd-2:ubuntu-dev","sshd-1:ubuntu-dev"],"empty":[]}}
	]}`
	want, problems, err := BuildPrincipals([]byte(body), "")
	if err != nil || len(problems) != 0 {
		t.Fatalf("err=%v problems=%v", err, problems)
	}
	exp := map[string][]string{
		"ubuntu-dev": {"sshd-1:ubuntu-dev", "sshd-2:ubuntu-dev"}, // merged, de-duplicated, sorted
		"deploy":     {"sshd-1:deploy"},
	}
	if !reflect.DeepEqual(want, exp) {
		t.Fatalf("got %v", want)
	}
	if _, ok := want["empty"]; ok {
		t.Fatal("account with no principals must be omitted")
	}
	// Server filter.
	want, _, _ = BuildPrincipals([]byte(body), "sshd-2")
	if !reflect.DeepEqual(want, map[string][]string{"ubuntu-dev": {"sshd-1:ubuntu-dev", "sshd-2:ubuntu-dev"}}) {
		t.Fatalf("filter: %v", want)
	}
}

func TestBuildPrincipalsRejectsHostileNames(t *testing.T) {
	accounts := []string{"../x", "a/b", "..", ".managed", "", "Root", "a b", "-x", strings.Repeat("a", 33), "x\x00y", "x\ny", "/etc/passwd", `a\b`}
	for _, a := range accounts {
		body := fmt.Sprintf(`{"servers":[{"name":"s","accounts":{%s:["s:ok"]}}]}`, jstr(a))
		want, problems, err := BuildPrincipals([]byte(body), "")
		if err != nil {
			t.Fatalf("%q: %v", a, err)
		}
		if len(want) != 0 || len(problems) != 1 {
			t.Errorf("account %q accepted: want=%v problems=%v", a, want, problems)
		}
	}
	for _, p := range []string{"", "nocolon", "s:", ":a", "s:a b", "s:a\nb", "#s:a", "s:a:b", "s:../x", "S:a", "s:a,b", " s:a", "s:a\tb"} {
		body := fmt.Sprintf(`{"servers":[{"name":"s","accounts":{"ok":[%s,"s:ok"]}}]}`, jstr(p))
		want, problems, err := BuildPrincipals([]byte(body), "")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(want["ok"], []string{"s:ok"}) || len(problems) != 1 {
			t.Errorf("principal %q: want=%v problems=%v", p, want, problems)
		}
	}
}

func TestBuildPrincipalsBadDocuments(t *testing.T) {
	for _, b := range []string{``, `{`, `{"servers":[{"name":"s","accounts":{"a":["s:a"]}}`, `[]`, `{}`, `{"servers":null}`, `{"servers":"x"}`, `null`} {
		if _, _, err := BuildPrincipals([]byte(b), ""); err == nil {
			t.Errorf("document %q accepted", b)
		}
	}
	// Explicit empty list is a valid "no access" answer.
	if want, _, err := BuildPrincipals([]byte(`{"servers":[]}`), ""); err != nil || len(want) != 0 {
		t.Fatalf("%v %v", want, err)
	}
}

func jstr(s string) string { b, _ := json.Marshal(s); return string(b) }

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestApplyPrincipals(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "principals")
	res, err := ApplyPrincipals(dir, map[string][]string{"alice": {"s:alice"}, "bob": {"s:bob", "t:bob"}})
	if err != nil || res.Written != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := readFile(t, filepath.Join(dir, "bob")); got != "s:bob\nt:bob\n" {
		t.Fatalf("bob: %q", got)
	}
	if st, _ := os.Stat(filepath.Join(dir, "alice")); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	if m := readFile(t, filepath.Join(dir, managedFile)); !strings.Contains(m, "alice\n") || !strings.Contains(m, "bob\n") {
		t.Fatalf("manifest: %q", m)
	}

	// Idempotent.
	res, err = ApplyPrincipals(dir, map[string][]string{"alice": {"s:alice"}, "bob": {"s:bob", "t:bob"}})
	if err != nil || res.Written != 0 || res.Unchanged != 2 {
		t.Fatalf("%+v %v", res, err)
	}

	// Operator file: never touched, neither overwritten nor deleted.
	op := filepath.Join(dir, "carol")
	os.WriteFile(op, []byte("hand-written\n"), 0o644)
	_, err = ApplyPrincipals(dir, map[string][]string{"alice": {"s:alice"}, "carol": {"s:carol"}})
	if err == nil || !strings.Contains(err.Error(), "not created by sshtrust-node") {
		t.Fatalf("expected conflict error, got %v", err)
	}
	if readFile(t, op) != "hand-written\n" {
		t.Fatal("operator file overwritten")
	}
	// bob vanished from the CA answer: his file goes, carol's stays.
	if exists(filepath.Join(dir, "bob")) {
		t.Fatal("revoked account's file must be removed")
	}
	_, _ = ApplyPrincipals(dir, map[string][]string{})
	if !exists(op) {
		t.Fatal("operator file deleted")
	}
	if exists(filepath.Join(dir, "alice")) {
		t.Fatal("alice should be removed after an empty answer")
	}
	if m := readFile(t, filepath.Join(dir, managedFile)); strings.Contains(m, "alice") || strings.Contains(m, "carol") {
		t.Fatalf("manifest should be empty, got %q", m)
	}
}

func TestApplyPrincipalsOperatorFileNotInManifestSurvivesEmptyList(t *testing.T) {
	dir := t.TempDir()
	op := filepath.Join(dir, "dave")
	os.WriteFile(op, []byte("mine\n"), 0o644)
	// CA lists dave with no principals: we never claimed it, so we must not delete it.
	if _, err := ApplyPrincipals(dir, map[string][]string{"dave": {}}); err != nil {
		t.Fatal(err)
	}
	if !exists(op) {
		t.Fatal("unmanaged file deleted")
	}
}

func TestApplyPrincipalsSymlinkAndHostileKeys(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "p")
	outside := filepath.Join(root, "outside")
	os.WriteFile(outside, []byte("precious\n"), 0o644)
	os.MkdirAll(dir, 0o755)
	os.Symlink(outside, filepath.Join(dir, "eve"))
	_, err := ApplyPrincipals(dir, map[string][]string{"eve": {"s:eve"}, "../outside": {"s:x"}, "a/b": {"s:x"}})
	if err == nil {
		t.Fatal("expected errors")
	}
	if readFile(t, outside) != "precious\n" {
		t.Fatal("wrote through a symlink or outside the directory")
	}
	if exists(filepath.Join(root, "outside2")) || exists(filepath.Join(dir, "a")) {
		t.Fatal("hostile account created something")
	}
}

func TestApplyPrincipalsKeepsFilesWhenRemovalFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	if _, err := ApplyPrincipals(dir, map[string][]string{"alice": {"s:alice"}}); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o555)
	defer os.Chmod(dir, 0o755)
	if _, err := ApplyPrincipals(dir, nil); err == nil {
		t.Fatal("expected an error")
	}
	os.Chmod(dir, 0o755)
	// The failed removal must stay in the manifest so it is retried.
	if _, err := ApplyPrincipals(dir, nil); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dir, "alice")) {
		t.Fatal("alice should be removed on retry")
	}
}

// ---- HTTP level ----

func nodeCA(t *testing.T, principals http.HandlerFunc) (*CAClient, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"access_token":"t","token_type":"Bearer","expires_in":300}`))
	})
	mux.HandleFunc("/v1/node/principals", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		principals(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	hc := NewHTTPClient(2 * time.Second)
	return &CAClient{HTTP: hc, Tokens: &TokenSource{Client: hc, TokenURL: srv.URL + "/token", ClientID: "n", Secret: SecretFromValue("s")}}, srv.URL + "/v1/node/principals"
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestPrincipalsSyncerFailSafe(t *testing.T) {
	var mode atomicString
	mode.Store("good")
	ca, url := nodeCA(t, func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case "good":
			w.Write([]byte(`{"servers":[{"name":"sshd-1","accounts":{"ubuntu-dev":["sshd-1:ubuntu-dev"]}}]}`))
		case "500":
			http.Error(w, "boom", 500)
		case "403":
			http.Error(w, "no", 403)
		case "badjson":
			w.Write([]byte(`<html>`))
		case "truncated":
			w.Header().Set("Content-Length", "200")
			w.Write([]byte(`{"servers":[{"name":"sshd-1","acc`))
		case "huge":
			w.Write([]byte(`{"servers":[],"pad":"` + strings.Repeat("a", maxPrincipalsBody) + `"}`))
		case "hollow":
			w.Write([]byte(`{}`))
		case "revoked":
			w.Write([]byte(`{"servers":[{"name":"sshd-1","accounts":{"ubuntu-dev":[]}}]}`))
		}
	})
	dir := filepath.Join(t.TempDir(), "principals")
	ps := &PrincipalsSyncer{CA: ca, Log: quiet(), URL: url, Dir: dir}
	if err := ps.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "ubuntu-dev")
	if readFile(t, f) != "sshd-1:ubuntu-dev\n" {
		t.Fatalf("got %q", readFile(t, f))
	}
	for _, m := range []string{"500", "403", "badjson", "truncated", "huge", "hollow"} {
		mode.Store(m)
		if err := ps.Run(context.Background()); err == nil {
			t.Errorf("%s: expected an error", m)
		}
		if readFile(t, f) != "sshd-1:ubuntu-dev\n" {
			t.Fatalf("%s: existing file changed to %q", m, readFile(t, f))
		}
	}
	// CA down.
	ps.URL = "http://127.0.0.1:1/v1/node/principals"
	if err := ps.Run(context.Background()); err == nil || !exists(f) {
		t.Fatalf("CA down: err=%v exists=%v", err, exists(f))
	}
	ps.URL = url
	// A successful empty answer for the account revokes it.
	mode.Store("revoked")
	if err := ps.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exists(f) {
		t.Fatal("revocation did not remove the file")
	}
}

func TestPrincipalsSyncerHostileAnswerWritesNothingOutside(t *testing.T) {
	ca, url := nodeCA(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"servers":[{"name":"s","accounts":{"../evil":["s:x"],"ok":["s:ok","bad principal"]}}]}`))
	})
	root := t.TempDir()
	dir := filepath.Join(root, "principals")
	ps := &PrincipalsSyncer{CA: ca, Log: quiet(), URL: url, Dir: dir}
	if err := ps.Run(context.Background()); err == nil {
		t.Fatal("invalid entries should be reported as an error")
	}
	if exists(filepath.Join(root, "evil")) {
		t.Fatal("path traversal")
	}
	if readFile(t, filepath.Join(dir, "ok")) != "s:ok\n" {
		t.Fatal("valid part must still be applied")
	}
}

type atomicString struct{ v atomic.Value }

func (a *atomicString) Store(s string) { a.v.Store(s) }
func (a *atomicString) Load() string   { return a.v.Load().(string) }
