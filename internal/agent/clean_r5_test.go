package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

// R5-03: text from the CA, Keycloak or the network reaches the terminal only
// through Clean. Format characters (bidi, zero-width) must not survive, and
// legitimate text (Vietnamese, emoji) must be kept as it is.

func TestCleanReplacesFormatCharacters(t *testing.T) {
	cases := map[string]string{
		"a\u202eb":           "a b",       // RIGHT-TO-LEFT OVERRIDE
		"x\u2066y\u2069z":    "x y z",     // isolates
		"p\u200by":           "p y",       // ZERO WIDTH SPACE
		"q\u200ew\u200fr":    "q w r",     // LRM, RLM
		"s\ufeffz":           "s z",       // BOM / word joiner
		"s\u00adt":           "s t",       // soft hyphen
		"a\x1b[31mb\x07c":    "a [31mb c", // ESC and BEL
		"tab\there\nnewline": "tab here newline",
	}
	for in, want := range cases {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanKeepsVietnameseAndEmoji(t *testing.T) {
	keep := []string{
		"Máy chủ sản xuất",
		"Tiếng Việt có dấu: ẮẰẲẴẶ ệ ộ ữ Đ đ",
		"é",        // combining acute accent (Mn)
		"🚀 prod 👍🏽", // emoji, skin tone modifier (So, Sk)
		"Ünïcödé café",
		"db-prod.example.com:22",
	}
	for _, s := range keep {
		if got := Clean(s); got != s {
			t.Errorf("Clean(%q) = %q, want it unchanged", s, got)
		}
	}
}

func TestCleanLinesKeepsLineBreaks(t *testing.T) {
	in := "lỗi\x1b]0;evil\x07\nline 2 \u202ehidden\n  gợi ý: thử lại"
	got := CleanLines(in)
	if n := strings.Count(got, "\n"); n != 2 {
		t.Fatalf("CleanLines(%q) = %q: %d line breaks, want 2", in, got, n)
	}
	if strings.ContainsAny(got, "\x1b\x07\u202e") {
		t.Fatalf("control or bidi character left in %q", got)
	}
	if !strings.Contains(got, "gợi ý: thử lại") {
		t.Fatalf("Vietnamese text changed: %q", got)
	}
}

// Explain cleans every error, including one that is not an HTTP answer. Such an
// error can carry server text (an oauth2 error with the body of Keycloak).
func TestExplainCleansPlainErrors(t *testing.T) {
	err := errors.New("keycloak: invalid_grant\x1b[2J\u202e: token \u200bexpired\n  dòng hai")
	got := Explain(err)
	if strings.ContainsAny(got, "\x1b\u202e\u200b") {
		t.Fatalf("Explain kept a control or format character: %q", got)
	}
	if !strings.Contains(got, "\n  dòng hai") {
		t.Fatalf("line break or text lost: %q", got)
	}
}

// A reason phrase is written by the server or a proxy. It reaches HTTPError
// cleaned, and so does Explain's text for it.
func TestHTTPErrorStatusTextIsCleaned(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		io.WriteString(c, "HTTP/1.1 500 Lỗi\x1b[2J\u202e\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	}()
	c := &CAClient{BaseURL: "http://" + ln.Addr().String()}
	_, err = c.Devices(context.Background(), "tok")
	var he *HTTPError
	if !errors.As(err, &he) {
		t.Fatalf("err = %v, want an HTTPError", err)
	}
	if strings.ContainsAny(he.StatusText, "\x1b\u202e") {
		t.Fatalf("StatusText kept control characters: %q", he.StatusText)
	}
	if got := Explain(err); strings.ContainsAny(got, "\x1b\u202e") {
		t.Fatalf("Explain kept control characters: %q", got)
	}
}
