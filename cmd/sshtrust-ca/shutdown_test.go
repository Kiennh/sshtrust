package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func startServe(t *testing.T, h http.Handler, ctx context.Context, timeout time.Duration) (addr string, done <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer(ln.Addr().String(), h)
	ch := make(chan error, 1)
	go func() { ch <- serve(ctx, srv, func() error { return srv.Serve(ln) }, timeout, quietLog()) }()
	return ln.Addr().String(), ch
}

// R6-02: SIGTERM while a slow request is running (a node secret rotation
// half way): serve must not return before the handler finished, and the
// client must get its full response.
func TestServeWaitsForInFlightRequest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = w.Write([]byte("rotated"))
		close(finished)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, done := startServe(t, h, ctx, 5*time.Second)

	type result struct {
		body string
		err  error
	}
	resc := make(chan result, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/slow")
		if err != nil {
			resc <- result{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		resc <- result{string(b), err}
	}()
	<-started
	cancel() // SIGTERM

	select {
	case err := <-done:
		t.Fatalf("serve returned (%v) while a request was still running", err)
	case <-time.After(300 * time.Millisecond):
	}
	// The listener is closed: no new request is accepted during the drain.
	if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		c.Close()
		t.Error("listener still accepts connections during shutdown")
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve = %v after a clean drain", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after the request finished")
	}
	select {
	case <-finished:
	default:
		t.Fatal("serve returned before the handler finished")
	}
	if r := <-resc; r.err != nil || r.body != "rotated" {
		t.Fatalf("client got %q, %v", r.body, r.err)
	}
}

// A request that never ends cannot hold the process forever: past the
// timeout connections are closed and serve reports it.
func TestServeShutdownTimeout(t *testing.T) {
	started := make(chan struct{})
	stuck := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-stuck:
		case <-r.Context().Done():
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer close(stuck)
	addr, done := startServe(t, h, ctx, 200*time.Millisecond)
	go func() { _, _ = http.Get("http://" + addr + "/stuck") }()
	<-started
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "tắt máy") {
			t.Fatalf("serve = %v, want a shutdown timeout error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve ignored its timeout")
	}
}

// Idle server: shutdown is immediate and clean; and a listener failure is
// returned (not swallowed).
func TestServeIdleShutdownAndListenError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	_, done := startServe(t, http.NotFoundHandler(), ctx, time.Second)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("idle shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("idle shutdown hung")
	}

	srv := newHTTPServer("127.0.0.1:0", http.NotFoundHandler())
	err := serve(context.Background(), srv, func() error { return net.ErrClosed }, time.Second, quietLog())
	if err != net.ErrClosed {
		t.Fatalf("listen error = %v", err)
	}
}

func TestShutdownTimeoutBelowComposeGrace(t *testing.T) {
	// docs/vi/dev/keys.md section 8: stop_grace_period of the ca service >= 20 s.
	if shutdownTimeout >= 20*time.Second || shutdownTimeout < 10*time.Second {
		t.Fatalf("shutdownTimeout = %v", shutdownTimeout)
	}
}
