package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// ---- fakes ----

type fakePoster struct {
	mu      sync.Mutex
	batches [][]Event
	fail    func(call int, evs []Event) error
	calls   int
}

func (p *fakePoster) Post(_ context.Context, evs []Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.fail != nil {
		if err := p.fail(p.calls, evs); err != nil {
			return err
		}
	}
	p.batches = append(p.batches, append([]Event(nil), evs...))
	return nil
}

func (p *fakePoster) accounts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, b := range p.batches {
		for _, e := range b {
			out = append(out, e.Account)
		}
	}
	return out
}

// chanSource feeds items from a test.
type chanSource struct {
	initial Pos
	from    chan Pos
	feed    chan Item
}

func newChanSource() *chanSource {
	return &chanSource{initial: Pos{Kind: "file", Offset: 7}, from: make(chan Pos, 1), feed: make(chan Item)}
}
func (s *chanSource) Initial(context.Context) (Pos, error) { return s.initial, nil }
func (s *chanSource) Run(ctx context.Context, from Pos, out chan<- Item) error {
	s.from <- from
	for {
		select {
		case it := <-s.feed:
			select {
			case out <- it:
			case <-ctx.Done():
				return ctx.Err()
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func item(acct string, off int64) Item {
	e := Event{At: time.Unix(1_800_000_000+off, 0).UTC(), Kind: "login_failed", Account: acct, RemoteAddr: "1.2.3.4"}
	e.Finalize()
	return Item{Ev: e, Pos: Pos{Kind: "file", Inode: 1, Offset: off}}
}

func loginItem(acct string, off int64) Item {
	it := item(acct, off)
	it.Ev.Kind = "login"
	return it
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func runShipper(t *testing.T, sh *Shipper) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sh.Run(ctx) }()
	return func() error { cancel(); return <-done }
}

func fastShipper(src Source, p Poster, state string) *Shipper {
	return &Shipper{Src: src, Poster: p, StatePath: state, Log: quiet(), BatchWait: 20 * time.Millisecond, MinBack: 10 * time.Millisecond, MaxBack: 40 * time.Millisecond, QueueSize: 1000}
}

func statePos(t *testing.T, path string) Pos {
	t.Helper()
	p, have, err := loadPos(path)
	if err != nil || !have {
		t.Fatalf("state: %v %v", have, err)
	}
	return p
}

// ---- tests ----

func TestShipperRetriesAndPersistsOnlyAfterAck(t *testing.T) {
	src := newChanSource()
	var failing = true
	var mu sync.Mutex
	p := &fakePoster{fail: func(int, []Event) error {
		mu.Lock()
		defer mu.Unlock()
		if failing {
			return errors.New("CA down")
		}
		return nil
	}}
	state := filepath.Join(t.TempDir(), "ship.state")
	sh := fastShipper(src, p, state)
	sh.Server = "sshd-1"
	stop := runShipper(t, sh)

	if got := <-src.from; got != src.initial {
		t.Fatalf("first run must start at Initial, got %+v", got)
	}
	if statePos(t, state) != src.initial {
		t.Fatal("initial position not persisted")
	}
	src.feed <- item("a", 100)
	src.feed <- item("b", 200)
	waitFor(t, "retries", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.calls >= 3 })
	if statePos(t, state) != src.initial {
		t.Fatalf("position advanced without an ack: %+v", statePos(t, state))
	}
	mu.Lock()
	failing = false
	mu.Unlock()
	waitFor(t, "delivery", func() bool { return len(p.accounts()) == 2 })
	waitFor(t, "state", func() bool { return statePos(t, state).Offset == 200 })
	p.mu.Lock()
	if p.batches[0][0].Server != "sshd-1" {
		t.Error("server not set on events")
	}
	p.mu.Unlock()
	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Fatalf("stop: %v", err)
	}

	// Restart: resumes from the persisted position, does not replay.
	src2 := newChanSource()
	stop = runShipper(t, fastShipper(src2, &fakePoster{}, state))
	if got := <-src2.from; got.Offset != 200 || got.Inode != 1 {
		t.Fatalf("resume position %+v", got)
	}
	stop()
}

func TestShipperBatchesAtMost200(t *testing.T) {
	src := newChanSource()
	p := &fakePoster{}
	state := filepath.Join(t.TempDir(), "s")
	sh := fastShipper(src, p, state)
	sh.BatchWait = 300 * time.Millisecond
	stop := runShipper(t, sh)
	<-src.from
	for i := 1; i <= 450; i++ {
		src.feed <- loginItem(fmt.Sprintf("u%d", i), int64(i))
	}
	waitFor(t, "all events", func() bool { return len(p.accounts()) == 450 })
	stop()
	got := p.accounts()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.batches {
		if len(b) > MaxBatch {
			t.Fatalf("batch of %d", len(b))
		}
	}
	if len(p.batches) < 3 {
		t.Fatalf("expected >=3 batches, got %d", len(p.batches))
	}
	// Order is preserved.
	if got[0] != "u1" || got[449] != "u450" {
		t.Fatalf("order: %v ... %v", got[0], got[449])
	}
}

func TestShipperBadRequestIsolatesPoisonEvent(t *testing.T) {
	src := newChanSource()
	p := &fakePoster{fail: func(_ int, evs []Event) error {
		for _, e := range evs {
			if e.Account == "poison" {
				return &HTTPError{Status: 400, Msg: "Bad Request"}
			}
		}
		return nil
	}}
	state := filepath.Join(t.TempDir(), "s")
	stop := runShipper(t, fastShipper(src, p, state))
	<-src.from
	for i, a := range []string{"a", "poison", "c"} {
		src.feed <- item(a, int64(i+1))
	}
	waitFor(t, "a and c", func() bool { return len(p.accounts()) == 2 })
	waitFor(t, "state", func() bool { return statePos(t, state).Offset == 3 })
	stop()
	if got := p.accounts(); got[0] != "a" || got[1] != "c" {
		t.Fatalf("%v", got)
	}
}

func TestShipperQueueIsBounded(t *testing.T) {
	src := newChanSource()
	block := make(chan struct{})
	p := &fakePoster{fail: func(int, []Event) error { <-block; return nil }}
	sh := fastShipper(src, p, filepath.Join(t.TempDir(), "s"))
	sh.QueueSize = 5
	stop := runShipper(t, sh)
	<-src.from
	accepted := 0
	for i := 0; i < 1000; i++ {
		select {
		case src.feed <- loginItem("x", int64(i)): // logins are never coalesced
			accepted++
		case <-time.After(150 * time.Millisecond):
			i = 1000
		}
	}
	// In flight batch (<=200, here what collect took) + queue of 5 + one being forwarded.
	if accepted > MaxBatch+5+2 {
		t.Fatalf("source was not slowed down: %d accepted", accepted)
	}
	close(block)
	stop()
}

// ---- real sources ----

func TestFileSourceTailsRotationAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	line := func(acct string) string {
		return "Nov 26 09:00:00 h sshd[1]: Failed publickey for invalid user " + acct + " from 1.2.3.4 port 22 ssh2\n"
	}
	noise := "Nov 26 09:00:01 h CRON[2]: pam_unix(cron:session): session opened\n"
	if err := os.WriteFile(logPath, []byte(line("old1")+line("old2")), 0o644); err != nil {
		t.Fatal(err)
	}
	loc := time.UTC
	now := func() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, loc) }
	fs := &FileSource{Path: logPath, Poll: 10 * time.Millisecond, Now: now, Loc: loc, Log: quiet()}

	// First run: history is skipped.
	init0, err := fs.Initial(context.Background())
	if err != nil || init0.Offset == 0 || init0.Kind != "file" {
		t.Fatalf("%+v %v", init0, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan Item, 100)
	done := make(chan error, 1)
	go func() { done <- fs.Run(ctx, init0, out) }()

	appendTo := func(p, s string) {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	next := func(label string) Item {
		select {
		case it := <-out:
			return it
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for item: %s", label)
			return Item{}
		}
	}
	appendTo(logPath, noise+line("new1"))
	if it := next("new1"); it.Ev.Account != "new1" {
		t.Fatalf("got %q (history must be skipped)", it.Ev.Account)
	}
	// Partial line is not consumed until completed.
	appendTo(logPath, "Nov 26 09:00:02 h sshd[1]: Failed publickey for invalid user par")
	time.Sleep(50 * time.Millisecond)
	select {
	case it := <-out:
		t.Fatalf("partial line produced %q", it.Ev.Account)
	default:
	}
	appendTo(logPath, "tial from 1.2.3.4 port 22 ssh2\n")
	if it := next("partial"); it.Ev.Account != "partial" {
		t.Fatalf("got %q", it.Ev.Account)
	}
	// Rotation: lines written to the old file just before rotation are still read, then the new file.
	appendTo(logPath, line("last-old"))
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(logPath, line("first-new"))
	if it := next("last-old"); it.Ev.Account != "last-old" {
		t.Fatalf("got %q", it.Ev.Account)
	}
	it := next("first-new")
	if it.Ev.Account != "first-new" {
		t.Fatalf("got %q", it.Ev.Account)
	}
	// Truncation in place.
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond) // truncation is detected by size at the next poll
	appendTo(logPath, line("after-trunc"))
	if it := next("after-trunc"); it.Ev.Account != "after-trunc" {
		t.Fatalf("got %q", it.Ev.Account)
	}
	cancel()
	<-done

	// Resume from a saved position: only later lines are produced.
	st, _ := os.Stat(logPath)
	cur := Pos{Kind: "file", Inode: fileID(st), Offset: st.Size()}
	appendTo(logPath, line("while-down"))
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	out2 := make(chan Item, 10)
	go fs.Run(ctx2, cur, out2)
	select {
	case it := <-out2:
		if it.Ev.Account != "while-down" {
			t.Fatalf("resume produced %q", it.Ev.Account)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("resume timeout")
	}
	select {
	case it := <-out2:
		t.Fatalf("replayed %q", it.Ev.Account)
	case <-time.After(60 * time.Millisecond):
	}
}

func TestFileSourceMissingFileAndOverlongLine(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	fs := &FileSource{Path: logPath, Poll: 10 * time.Millisecond, Now: time.Now, Loc: time.UTC, Log: quiet()}
	init0, err := fs.Initial(context.Background())
	if err != nil || init0.Offset != 0 {
		t.Fatalf("%+v %v", init0, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Item, 10)
	go fs.Run(ctx, init0, out)
	time.Sleep(40 * time.Millisecond) // file does not exist yet: must not crash
	big := make([]byte, 200<<10)
	for i := range big {
		big[i] = 'x'
	}
	good := "2026-11-26T09:00:00Z h sshd[1]: Failed publickey for invalid user ok from 1.2.3.4 port 22 ssh2\n"
	os.WriteFile(logPath, append(append(big, '\n'), good...), 0o644)
	select {
	case it := <-out:
		if it.Ev.Account != "ok" {
			t.Fatalf("%q", it.Ev.Account)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
}

func TestJournalSource(t *testing.T) {
	msg := "Accepted publickey for ubuntu-dev from 10.0.0.5 port 50022 ssh2: " + certInfo("kien@dev1")
	l1, _ := json.Marshal(map[string]any{"MESSAGE": msg, "__REALTIME_TIMESTAMP": "1795600000000001", "__CURSOR": "c1", "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd-session"})
	l2, _ := json.Marshal(map[string]any{"MESSAGE": "Server listening", "__REALTIME_TIMESTAMP": "1795600000000002", "__CURSOR": "c2", "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd"})
	l3, _ := json.Marshal(map[string]any{"MESSAGE": "Failed password for invalid user x from 1.2.3.4 port 1 ssh2", "__REALTIME_TIMESTAMP": "1795600000000003", "__CURSOR": "c3", "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd"})

	var mu sync.Mutex
	var argLists [][]string
	runs := 0
	js := &JournalSource{
		Unit:  "ssh",
		Log:   quiet(),
		Retry: 10 * time.Millisecond,
		Now:   func() time.Time { return time.Unix(1795500000, 0) },
		Command: func(ctx context.Context, args ...string) *exec.Cmd {
			mu.Lock()
			defer mu.Unlock()
			argLists = append(argLists, args)
			runs++
			if runs == 1 {
				// First process: prints two lines then exits (journalctl crash).
				return exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("printf '%%s\\n%%s\\n' '%s' '%s'", l1, l2))
			}
			return exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("printf 'garbage\\n%%s\\n' '%s'; exec sleep 30", l3))
		},
	}
	init0, _ := js.Initial(context.Background())
	if init0.Kind != "journal" || init0.SinceUnix != 1795500000 {
		t.Fatalf("%+v", init0)
	}
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan Item, 10)
	done := make(chan error, 1)
	go func() { done <- js.Run(ctx, init0, out) }()
	var got []Item
	for len(got) < 2 {
		select {
		case it := <-out:
			got = append(got, it)
		case <-time.After(5 * time.Second):
			t.Fatal("timeout")
		}
	}
	cancel()
	<-done
	if got[0].Ev.Kind != "login" || got[0].Pos.Cursor != "c1" || got[1].Ev.Kind != "login_failed" || got[1].Pos.Cursor != "c3" {
		t.Fatalf("%+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(argLists) != 2 {
		t.Fatalf("runs: %d", len(argLists))
	}
	has := func(a []string, s string) bool {
		for _, x := range a {
			if x == s {
				return true
			}
		}
		return false
	}
	if !has(argLists[0], "--since=@1795500000") || !has(argLists[0], "-f") || !has(argLists[0], "-o") {
		t.Errorf("first args %v", argLists[0])
	}
	// The restart resumes after the last cursor read, even a non-event line.
	if !has(argLists[1], "--after-cursor=c2") {
		t.Errorf("second args %v", argLists[1])
	}
}

// ---- end to end against an HTTP CA ----

func TestEventPosterHTTP(t *testing.T) {
	var got struct{ Events []map[string]any }
	status := 200
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"access_token":"t","token_type":"Bearer","expires_in":300}`))
	})
	mux.HandleFunc("/v1/node/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" || r.Method != "POST" {
			http.Error(w, "no", 401)
			return
		}
		if status != 200 {
			http.Error(w, "x", status)
			return
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"accepted":1,"duplicates":0,"dropped":0,"rejected":[]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	hc := NewHTTPClient(2 * time.Second)
	ca := &CAClient{HTTP: hc, Tokens: &TokenSource{Client: hc, TokenURL: srv.URL + "/token", ClientID: "n", Secret: SecretFromValue("s")}}
	p := &EventPoster{CA: ca, URL: srv.URL + "/v1/node/events", Log: quiet()}
	ev, _ := ParseSSHDMessage("Accepted publickey for ubuntu-dev from 10.0.0.5 port 22 ssh2: " + certInfo("kien@dev1"))
	ev.At = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
	ev.Finalize()
	if err := p.Post(context.Background(), []Event{ev}); err != nil {
		t.Fatal(err)
	}
	e := got.Events[0]
	if e["at"] != "2026-11-26T09:00:00Z" || e["kind"] != "login" || e["account"] != "ubuntu-dev" || e["remote_addr"] != "10.0.0.5" ||
		e["key_id"] != "kien@dev1" || e["serial"] != "1234567890123456789" || e["ca_fingerprint"] != caFP {
		t.Fatalf("%v", e)
	}
	for _, s := range []int{400, 403, 500} {
		status = s
		err := p.Post(context.Background(), []Event{ev})
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != s {
			t.Errorf("status %d: %v", s, err)
		}
	}
}
