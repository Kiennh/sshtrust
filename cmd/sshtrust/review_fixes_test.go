package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// F1: when two CAs' host_patterns overlap, sync-config removes the Host CA line
// of both CAs from their known_hosts, and refuses to write.
func TestSyncConfigClearsBothHostCALines(t *testing.T) {
	root, a, b := twoCAs(t)
	a.learnHostCA(t)
	b.learnHostCA(t)
	setPattern(t, a, "*.b.test")
	fleetOf(a, a, b)
	if code := a.exec("sync-config"); code == 0 {
		t.Fatal("overlapping patterns must refuse sync-config")
	}
	for _, name := range []string{"a", "b"} {
		raw, err := os.ReadFile(filepath.Join(profileDir(root, name), "known_hosts"))
		if err == nil && strings.Contains(string(raw), "@cert-authority") {
			t.Errorf("CA %s keeps its Host CA line:\n%s", name, raw)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "ssh_config")); err == nil {
		t.Error("ssh_config written despite the overlap")
	}
}

// dpapiLike is a token blob bound to the directory it was written in (as the
// DPAPI entropy is): it decrypts only there.
type dpapiLike struct{ dir string }

func (s dpapiLike) path() string { return filepath.Join(s.dir, "token.dpapi") }

func (s dpapiLike) Load() (*oauth2.Token, error) {
	b, err := os.ReadFile(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, agent.ErrNoToken
	}
	if err != nil {
		return nil, err
	}
	if string(b) != "blob-for:"+s.dir {
		return nil, errors.New("không giải mã được")
	}
	return &oauth2.Token{AccessToken: "dpapi"}, nil
}

func (s dpapiLike) Save(*oauth2.Token) error {
	return os.WriteFile(s.path(), []byte("blob-for:"+s.dir), 0o600)
}

func (s dpapiLike) Delete() error {
	if err := os.Remove(s.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// F2 + F3: the root token blob is not moved before the save succeeded, and a
// failed save keeps the marker, so the next run retries and finishes the move.
func TestTokenMoveRetriedAfterSaveFailure(t *testing.T) {
	home := t.TempDir()
	writeLegacyState(t, home, "https://trust-dev.wpublishing.io")
	target := profileDir(home, "trust-dev")
	if err := os.WriteFile(filepath.Join(home, "token.dpapi"), []byte("blob-for:"+home), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := true
	old := tokenStoreFor
	tokenStoreFor = func(dir string) agent.TokenStore {
		if dir == target && broken {
			return brokenStore{}
		}
		return dpapiLike{dir: dir}
	}
	t.Cleanup(func() { tokenStoreFor = old })

	var warn bytes.Buffer
	if _, err := prepareProfiles(home, &warn); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "token.dpapi")); err != nil {
		t.Fatalf("the root token blob must stay until the save succeeded: %v", err)
	}
	if !pathExists(filepath.Join(target, pendingTokenMarker)) {
		t.Fatal("a failed save must keep the marker")
	}
	if !strings.Contains(warn.String(), "sẽ thử lại") {
		t.Errorf("the retry must be said: %s", warn.String())
	}

	broken = false
	if _, err := prepareProfiles(home, io.Discard); err != nil {
		t.Fatal(err)
	}
	if tok, err := (dpapiLike{dir: target}).Load(); err != nil || tok == nil {
		t.Fatalf("token not in the profile after the retry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "token.dpapi")); err == nil {
		t.Error("legacy blob left behind")
	}
	if pathExists(filepath.Join(target, pendingTokenMarker)) {
		t.Error("marker not removed after the retry")
	}
}

// F4: the state lock is not held while ca add waits for the CA's answer.
func TestCAAddDoesNotHoldLockOnNetwork(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/client-config" {
			http.NotFound(w, r)
			return
		}
		entered <- struct{}{}
		<-release
		_ = json.NewEncoder(w).Encode(agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: "*.slow.test"})
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(release) }) // runs first (LIFO), so the server can finish

	done := make(chan int, 1)
	go func() {
		var out, errw bytes.Buffer
		done <- run(context.Background(), []string{"ca", "add", ts.URL, "--name", "slow"}, &out, &errw)
	}()
	<-entered
	state := make(chan error, 1)
	go func() {
		_, err := openState(root, io.Discard)
		state <- err
	}()
	select {
	case err := <-state:
		if err != nil {
			t.Fatalf("state unavailable while ca add waits for the CA: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("the state lock is held while ca add waits for the network")
	}
	release <- struct{}{}
	if code := <-done; code != 0 {
		t.Fatalf("ca add: exit %d", code)
	}
}

// Lock timeout: while another process holds the state lock, a command fails
// (after the wait) and writes nothing.
func TestStateLockTimeoutFailsClosed(t *testing.T) {
	if !agent.LockSupported() {
		t.Skip("no file lock on this platform")
	}
	root := t.TempDir()
	unlock, err := agent.LockState(filepath.Join(root, stateLockName))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	start := time.Now()
	_, err = prepareProfiles(root, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "tiến trình sshtrust khác") {
		t.Fatalf("a held lock must fail closed: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("the wait is not bounded: %v", time.Since(start))
	}
	if pathExists(profilesPath(root)) {
		t.Fatal("state written without the lock")
	}
}

// __refresh never migrates.
func TestRefreshDoesNotMigrate(t *testing.T) {
	useKeyedTokens(t, dirKeyedTokens{})
	root := t.TempDir()
	writeLegacyState(t, root, "https://trust-dev.wpublishing.io")
	t.Setenv(envCA, "")
	t.Setenv(envCAURL, "")
	if code, _, errw := runIn(t, root, "__refresh"); code != 0 {
		t.Fatalf("__refresh: %d %s", code, errw)
	}
	if pathExists(profilesPath(root)) || !pathExists(filepath.Join(root, "config.json")) {
		t.Fatal("__refresh migrated the state")
	}
}

// F5: sync-config covers every CA; a selector is refused with the reason.
func TestSyncConfigRefusesSelector(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	if code, _, errw := runIn(t, root, "sync-config", "--ca", "a"); code != 2 || !strings.Contains(errw, "bỏ --ca") {
		t.Fatalf("--ca on sync-config: %d %s", code, errw)
	}
	t.Setenv(envCA, "a")
	if code, _, errw := runIn(t, root, "sync-config"); code != 2 || !strings.Contains(errw, "bỏ --ca") {
		t.Fatalf("SSHTRUST_CA on sync-config: %d %s", code, errw)
	}
}

// F6: SSHTRUST_CA_URL on a fleet command: a CA not listed is reported like the
// one-CA path does; a listed one narrows the fleet.
func TestFleetCommandHonoursEnvURL(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	t.Setenv(envCAURL, "https://nowhere.example")
	if code, _, errw := runIn(t, root, "servers"); code != 2 || !strings.Contains(errw, "ca add") {
		t.Fatalf("unlisted env CA: %d %s", code, errw)
	}
}
