package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// krlUnreachable is a transport for a CA that cannot be reached.
type krlUnreachable struct{}

func (krlUnreachable) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("CA không truy cập được (thử nghiệm)")
}

// R2-02: `cert` refreshes the Host CA KRL and names it for RevokedHostKeys next
// to UserKnownHostsFile.
func TestCertStoresKRLAndNamesIt(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	krl := filepath.Join(e.a.dir, "host_krl")
	if _, err := os.Stat(krl); err != nil {
		t.Fatalf("cert did not store the KRL: %v", err)
	}
	if out := e.out.String(); !strings.Contains(out, "RevokedHostKeys "+krl) {
		t.Fatalf("cert does not name the KRL:\n%s", out)
	}
}

// R2-02: the background refresh (__refresh) keeps the KRL current and prints
// nothing, whatever happens.
func TestBackgroundRefreshFetchesKRLQuietly(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	krl := filepath.Join(e.a.dir, "host_krl")
	for _, f := range []string{krl, filepath.Join(e.a.dir, "host_krl.json")} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	e.reset()
	e.a.cmdRefresh()
	if _, err := os.Stat(krl); err != nil {
		t.Fatalf("__refresh did not fetch the KRL: %v", err)
	}
	if e.out.Len() != 0 || e.errw.Len() != 0 {
		t.Fatalf("__refresh printed: out=%q err=%q", e.out, e.errw)
	}
}

// R2-02: sync-config writes a note that plain ssh uses the KRL as last refreshed,
// and warns when that KRL is older than the stale threshold.
func TestSyncConfigKRLNoteAndStaleWarning(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	// The CA cannot be asked, and the cache is 25 hours old.
	e.a.hostKRL.HTTP = &http.Client{Transport: krlUnreachable{}}
	e.a.hostKRL.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	e.reset()
	if code := e.exec("sync-config"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	cfg, err := os.ReadFile(filepath.Join(e.a.dir, "ssh_config"))
	if err != nil {
		t.Fatal(err)
	}
	krl := filepath.Join(e.a.dir, "host_krl")
	if !strings.Contains(string(cfg), "RevokedHostKeys "+krl) || !strings.Contains(string(cfg), "chỉ mới bằng lần chạy sshtrust gần nhất") {
		t.Fatalf("ssh_config lacks the KRL line or its note:\n%s", cfg)
	}
	if !strings.Contains(e.errw.String(), "đã cũ 25 giờ") {
		t.Fatalf("stale KRL not warned about by sync-config: %s", e.errw)
	}
}
