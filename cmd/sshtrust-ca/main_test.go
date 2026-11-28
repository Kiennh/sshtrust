package main

import (
	"net/http"
	"testing"
	"time"
)

// Security review L6: the listener has read and idle deadlines. WriteTimeout
// stays unset on purpose (streamed /dl/* downloads).
func TestHTTPServerTimeouts(t *testing.T) {
	s := newHTTPServer(":0", http.NotFoundHandler())
	if s.ReadHeaderTimeout <= 0 || s.ReadHeaderTimeout > 30*time.Second {
		t.Errorf("ReadHeaderTimeout = %s", s.ReadHeaderTimeout)
	}
	if s.ReadTimeout <= 0 || s.ReadTimeout > time.Minute {
		t.Errorf("ReadTimeout = %s", s.ReadTimeout)
	}
	if s.IdleTimeout <= 0 || s.IdleTimeout > 5*time.Minute {
		t.Errorf("IdleTimeout = %s", s.IdleTimeout)
	}
	if s.WriteTimeout != 0 {
		t.Errorf("WriteTimeout = %s: would cut slow binary downloads", s.WriteTimeout)
	}
}
