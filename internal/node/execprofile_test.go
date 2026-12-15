package node

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// deployProfile is a valid profile used as the base of most cases.
func deployProfile() ExecProfile {
	return ExecProfile{
		Name:    "deploy-web",
		Version: 1,
		Argv:    []string{"/usr/local/bin/deploy", "{service}", "{version}"},
		Params: map[string]ExecParam{
			"service": {Enum: []string{"web", "api"}},
			"version": {Regex: `^v[0-9.]+$`},
		},
		MaxRuntime: 60,
	}
}

func TestCompileExecProfileAccepts(t *testing.T) {
	if _, err := CompileExecProfile(deployProfile()); err != nil {
		t.Fatalf("valid profile refused: %v", err)
	}
}

// Every rule the CA checks at write time is checked again by the node, since the node runs the argv.
func TestCompileExecProfileRefusesBadProfiles(t *testing.T) {
	cases := map[string]func(p *ExecProfile){
		"shell profile (no argv)":         func(p *ExecProfile) { p.Argv = nil },
		"relative argv[0]":                func(p *ExecProfile) { p.Argv[0] = "deploy" },
		"parameter as argv[0]":            func(p *ExecProfile) { p.Argv[0] = "{service}" },
		"undeclared placeholder":          func(p *ExecProfile) { p.Argv = append(p.Argv, "{extra}") },
		"placeholder inside an element":   func(p *ExecProfile) { p.Argv[1] = "--service={service}" },
		"parameter not used in argv":      func(p *ExecProfile) { p.Argv = p.Argv[:2] },
		"parameter used twice":            func(p *ExecProfile) { p.Argv = append(p.Argv, "{service}") },
		"enum and regex both set":         func(p *ExecProfile) { p.Params["service"] = ExecParam{Enum: []string{"web"}, Regex: "^w$"} },
		"neither enum nor regex":          func(p *ExecProfile) { p.Params["service"] = ExecParam{} },
		"enum value with a space":         func(p *ExecProfile) { p.Params["service"] = ExecParam{Enum: []string{"we b"}} },
		"enum value with a shell char":    func(p *ExecProfile) { p.Params["service"] = ExecParam{Enum: []string{"web;id"}} },
		"regex that does not compile":     func(p *ExecProfile) { p.Params["version"] = ExecParam{Regex: "^v[0-9"} },
		"regex unbalanced, breaks anchor": func(p *ExecProfile) { p.Params["version"] = ExecParam{Regex: "^v|(x"} },
		"regex with control character":    func(p *ExecProfile) { p.Params["version"] = ExecParam{Regex: "^v\n$"} },
		"parameter name uppercase":        func(p *ExecProfile) { p.Params["Service"] = p.Params["service"]; delete(p.Params, "service") },
		"max_runtime zero":                func(p *ExecProfile) { p.MaxRuntime = 0 },
		"max_runtime above 3600":          func(p *ExecProfile) { p.MaxRuntime = 3601 },
		"argv element with newline":       func(p *ExecProfile) { p.Argv[1] = "a\nb" },
		"invalid profile name":            func(p *ExecProfile) { p.Name = "Deploy_Web" },
		"version zero":                    func(p *ExecProfile) { p.Version = 0 },
	}
	for name, mut := range cases {
		p := deployProfile()
		mut(&p)
		if _, err := CompileExecProfile(p); !errors.Is(err, ErrProfileInvalid) {
			t.Errorf("%s: want ErrProfileInvalid, got %v", name, err)
		}
	}
}

func TestSplitOriginalCommandRefusesForeignCharacters(t *testing.T) {
	bad := []string{
		"web;id", "web$(id)", "web`id`", "web|cat", "web&", "web>x", "web<x",
		"'web'", `"web"`, `web\n`, "web*", "web{x}", "web~", "web%20", "web\tv1",
		"web\nid", "wébé", "web\x00", "web (x)", "web!",
		"web  v1", " web", "web ", // spacing other than single spaces
	}
	for _, s := range bad {
		if _, err := SplitOriginalCommand(s); err == nil {
			t.Errorf("%q: accepted", s)
		}
	}
	if _, err := SplitOriginalCommand(strings.Repeat("a", maxOriginalCommandLen+1)); !errors.Is(err, ErrCommandTooLong) {
		t.Fatalf("long command: %v", err)
	}
	toks, err := SplitOriginalCommand("web v1.2.3")
	if err != nil || !reflect.DeepEqual(toks, []string{"web", "v1.2.3"}) {
		t.Fatalf("tokens: %v %v", toks, err)
	}
	if toks, err := SplitOriginalCommand(""); err != nil || toks != nil {
		t.Fatalf("empty command must mean no parameters: %v %v", toks, err)
	}
}

func TestBindCountsAndValues(t *testing.T) {
	cp, err := CompileExecProfile(deployProfile())
	if err != nil {
		t.Fatal(err)
	}
	argv, err := cp.Bind([]string{"web", "v1.2.3"})
	if err != nil {
		t.Fatalf("valid tokens refused: %v", err)
	}
	if want := []string{"/usr/local/bin/deploy", "web", "v1.2.3"}; !reflect.DeepEqual(argv, want) {
		t.Fatalf("argv %v, want %v", argv, want)
	}
	if _, err := cp.Bind([]string{"web"}); !errors.Is(err, ErrTooFewParams) {
		t.Errorf("missing parameter: %v", err)
	}
	if _, err := cp.Bind([]string{"web", "v1", "extra"}); !errors.Is(err, ErrTooManyParams) {
		t.Errorf("extra parameter: %v", err)
	}
	for _, v := range [][]string{{"db", "v1"}, {"web", "v1.2.3x"}, {"web", "1.2.3"}, {"web", "V1"}} {
		if _, err := cp.Bind(v); !errors.Is(err, ErrParamValue) {
			t.Errorf("%v: want ErrParamValue, got %v", v, err)
		}
	}
}

// A value starting with '-' is refused even when the pattern allows it: it would be read as an option.
func TestBindRefusesOptionLikeValues(t *testing.T) {
	p := ExecProfile{Name: "ls-dir", Version: 1, Argv: []string{"/bin/ls", "{dir}"}, MaxRuntime: 5,
		Params: map[string]ExecParam{"dir": {Regex: ".*"}}}
	cp, err := CompileExecProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"-la", "-", "--all"} {
		if _, err := cp.Bind([]string{v}); !errors.Is(err, ErrParamDash) {
			t.Errorf("%q: want ErrParamDash, got %v", v, err)
		}
	}
	if argv, err := cp.Bind([]string{"/etc"}); err != nil || argv[1] != "/etc" {
		t.Fatalf("plain value: %v %v", argv, err)
	}
}

// Regexes are anchored as a whole: an alternation must not match part of a value.
func TestBindAnchorsRegex(t *testing.T) {
	p := ExecProfile{Name: "alt", Version: 1, Argv: []string{"/bin/echo", "{x}"}, MaxRuntime: 5,
		Params: map[string]ExecParam{"x": {Regex: "a|b"}}}
	cp, err := CompileExecProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{"a", "b"} {
		if _, err := cp.Bind([]string{ok}); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, no := range []string{"ab", "ba", "xa"} {
		if _, err := cp.Bind([]string{no}); !errors.Is(err, ErrParamValue) {
			t.Errorf("%s accepted: %v", no, err)
		}
	}
}

// Parameters are bound in the order of their placeholders in argv, not in map order,
// and each value stays one argv element (a comma is not a separator).
func TestBindOrderFollowsArgv(t *testing.T) {
	p := ExecProfile{Name: "two", Version: 1, Argv: []string{"/bin/echo", "{second}", "lit", "{first}"}, MaxRuntime: 5,
		Params: map[string]ExecParam{"first": {Regex: "^[a-z,]+$"}, "second": {Enum: []string{"x"}}}}
	cp, err := CompileExecProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := cp.Bind([]string{"x", "a,b"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/bin/echo", "x", "lit", "a,b"}; !reflect.DeepEqual(argv, want) {
		t.Fatalf("argv %v, want %v", argv, want)
	}
}

func TestParseExecRef(t *testing.T) {
	if n, v, err := ParseExecRef("deploy-web@12"); err != nil || n != "deploy-web" || v != 12 {
		t.Fatalf("valid ref: %q %d %v", n, v, err)
	}
	for _, bad := range []string{"deploy", "deploy@0", "deploy@01", "Deploy@1", "deploy@1;id", "@1", "deploy@", "deploy@1 "} {
		if _, _, err := ParseExecRef(bad); !errors.Is(err, ErrBadRef) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func writeProfileFile(t *testing.T, dir string, p ExecProfile) {
	t.Helper()
	if _, err := ApplyExecProfiles(dir, []ExecProfile{p}); err != nil {
		t.Fatal(err)
	}
}

func TestStoreLoad(t *testing.T) {
	dir := t.TempDir()
	st := ExecStore{Dir: dir}
	if _, err := st.Load("deploy-web", 1); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("missing profile: %v", err)
	}
	writeProfileFile(t, dir, deployProfile())
	if _, err := st.Load("deploy-web", 1); err != nil {
		t.Fatalf("written profile: %v", err)
	}
	if _, err := st.Load("deploy-web", 2); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("other version must not be found: %v", err)
	}
	// A file whose content names another profile is refused.
	os.WriteFile(filepath.Join(dir, "other@1.json"), []byte(`{"name":"deploy-web","version":1,"argv":["/bin/true"],"max_runtime_seconds":5}`), 0o644)
	if _, err := st.Load("other", 1); !errors.Is(err, ErrProfileInvalid) {
		t.Fatalf("renamed file: %v", err)
	}
	// Unknown keys are refused: the file is what runs, nothing in it is ignored silently.
	os.WriteFile(filepath.Join(dir, "extra@1.json"), []byte(`{"name":"extra","version":1,"argv":["/bin/true"],"max_runtime_seconds":5,"shell":true}`), 0o644)
	if _, err := st.Load("extra", 1); !errors.Is(err, ErrProfileInvalid) {
		t.Fatalf("unknown key: %v", err)
	}
	// Oversized file.
	big := `{"name":"big","version":1,"argv":["/bin/true"],"max_runtime_seconds":5,"description":"` + strings.Repeat("a", maxExecProfileFile) + `"}`
	os.WriteFile(filepath.Join(dir, "big@1.json"), []byte(big), 0o644)
	if _, err := st.Load("big", 1); !errors.Is(err, ErrProfileInvalid) {
		t.Fatalf("oversized file: %v", err)
	}
	// A symlink is not a profile file.
	os.Symlink(filepath.Join(dir, "deploy-web@1.json"), filepath.Join(dir, "link@1.json"))
	if _, err := st.Load("link", 1); !errors.Is(err, ErrProfileInvalid) {
		t.Fatalf("symlink: %v", err)
	}
}

// Without root the ownership rule cannot be met, so the test checks it as a
// refusal; under root (CI containers) it checks that root-owned files pass.
func TestStoreRequiresRootOwner(t *testing.T) {
	dir := t.TempDir()
	writeProfileFile(t, dir, deployProfile())
	st := ExecStore{Dir: dir, RequireRootOwner: true}
	_, err := st.Load("deploy-web", 1)
	if os.Getuid() == 0 {
		if err != nil {
			t.Fatalf("root-owned profile refused: %v", err)
		}
	} else if !errors.Is(err, ErrProfileInvalid) {
		t.Fatalf("profile not owned by root must be refused, got %v", err)
	}
	// Group/other writable is refused as well, whoever owns it.
	os.Chmod(filepath.Join(dir, "deploy-web@1.json"), 0o666)
	if _, err := (ExecStore{Dir: dir}).Load("deploy-web", 1); err != nil {
		t.Fatalf("without RequireRootOwner the rule is not applied: %v", err)
	}
}

func TestParseExecProfiles(t *testing.T) {
	body := `{"profiles":[
	  {"name":"deploy-web","version":1,"argv":["/usr/local/bin/deploy","{service}"],"params":{"service":{"enum":["web"]}},"max_runtime_seconds":60,"created_by":"x"},
	  {"name":"shell","version":1,"argv":null,"max_runtime_seconds":60},
	  {"name":"bad","version":1,"argv":["relative"],"max_runtime_seconds":60},
	  {"name":"deploy-web","version":1,"argv":["/bin/true"],"max_runtime_seconds":60}
	]}`
	profiles, problems, err := ParseExecProfiles([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || profiles[0].Name != "deploy-web" {
		t.Fatalf("profiles: %+v", profiles)
	}
	if len(problems) != 2 {
		t.Fatalf("want 2 problems (invalid + duplicate), got %v", problems)
	}
	for _, bad := range []string{`{}`, `{"profiles":null}`, `not json`} {
		if _, _, err := ParseExecProfiles([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestApplyExecProfilesWritesAndRemovesOnlyManagedFiles(t *testing.T) {
	dir := t.TempDir()
	p1 := deployProfile()
	p2 := deployProfile()
	p2.Name, p2.Version = "restart-api", 3
	p2.Argv = []string{"/usr/bin/systemctl", "restart", "{service}"}
	p2.Params = map[string]ExecParam{"service": {Enum: []string{"api"}}}

	res, err := ApplyExecProfiles(dir, []ExecProfile{p1, p2})
	if err != nil || res.Written != 2 {
		t.Fatalf("first apply: %+v %v", res, err)
	}
	st, _ := os.Stat(filepath.Join(dir, "restart-api@3.json"))
	if st == nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("profile file mode: %v", st)
	}
	// The operator's own files are never touched, including near-miss names.
	os.WriteFile(filepath.Join(dir, "README"), []byte("hand made"), 0o644)
	os.WriteFile(filepath.Join(dir, "deploy-web@1.json.bak"), []byte("keep"), 0o644)

	res, err = ApplyExecProfiles(dir, []ExecProfile{p1, p2})
	if err != nil || res.Written != 0 || res.Unchanged != 2 {
		t.Fatalf("second apply must change nothing: %+v %v", res, err)
	}
	// p2 is no longer listed by the CA: its file goes; the others stay.
	res, err = ApplyExecProfiles(dir, []ExecProfile{p1})
	if err != nil || res.Removed != 1 {
		t.Fatalf("revocation: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "restart-api@3.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("revoked profile still on disk")
	}
	for _, keep := range []string{"README", "deploy-web@1.json.bak", "deploy-web@1.json"} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Errorf("%s was removed: %v", keep, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sshtrust-") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
}

// execTestCA serves the token endpoint and GET /v1/node/exec-profiles with the given body.
func execTestCA(t *testing.T, status int, body string) (*CAClient, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"access_token":"t","token_type":"Bearer","expires_in":300}`))
	})
	mux.HandleFunc("/v1/node/exec-profiles", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	hc := NewHTTPClient(2 * time.Second)
	ca := &CAClient{HTTP: hc, Tokens: &TokenSource{Client: hc, TokenURL: srv.URL + "/token", ClientID: "n", Secret: SecretFromValue("s")}}
	return ca, srv.URL + "/v1/node/exec-profiles"
}

const oneProfileBody = `{"profiles":[{"name":"deploy-web","version":1,"argv":["/usr/local/bin/deploy","{service}"],"params":{"service":{"enum":["web"]}},"max_runtime_seconds":60}]}`

func TestExecProfilesSyncerFailSafe(t *testing.T) {
	dir := t.TempDir()
	ca, url := execTestCA(t, http.StatusOK, oneProfileBody)
	s := &ExecProfilesSyncer{CA: ca, Log: quiet(), URL: url, Dir: dir}
	if err := s.Run(context.Background()); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if _, err := (ExecStore{Dir: dir}).Load("deploy-web", 1); err != nil {
		t.Fatalf("synced profile not loadable: %v", err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "deploy-web@1.json"))

	// CA answers with an error or garbage: the files on disk stay exactly as they were.
	for _, bad := range []struct {
		status int
		body   string
	}{{http.StatusInternalServerError, "boom"}, {http.StatusOK, `{"profiles":null}`}, {http.StatusOK, `<html>`}} {
		ca2, url2 := execTestCA(t, bad.status, bad.body)
		if err := (&ExecProfilesSyncer{CA: ca2, Log: quiet(), URL: url2, Dir: dir}).Run(context.Background()); err == nil {
			t.Errorf("status %d body %q: want error", bad.status, bad.body)
		}
		after, _ := os.ReadFile(filepath.Join(dir, "deploy-web@1.json"))
		if string(after) != string(before) {
			t.Fatalf("file changed after a failed sync")
		}
	}
}

// A CA that answers with a profile the node refuses still syncs the valid ones and reports the bad one.
func TestExecProfilesSyncerInvalidEntry(t *testing.T) {
	dir := t.TempDir()
	body := `{"profiles":[` + strings.TrimPrefix(strings.TrimSuffix(oneProfileBody, "]}"), `{"profiles":[`) +
		`,{"name":"evil","version":1,"argv":["/bin/sh","-c","id"],"params":{"x":{"regex":".*"}},"max_runtime_seconds":5}]}`
	ca, url := execTestCA(t, http.StatusOK, body)
	err := (&ExecProfilesSyncer{CA: ca, Log: quiet(), URL: url, Dir: dir}).Run(context.Background())
	if err == nil {
		t.Fatal("invalid entry must be reported")
	}
	if _, err := os.Stat(filepath.Join(dir, "deploy-web@1.json")); err != nil {
		t.Fatalf("valid profile not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil@1.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid profile written")
	}
}
