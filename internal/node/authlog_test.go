package node

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	caFP   = "SHA256:Zk2f0v5mQxk3e0X8m3QvJ1B8dR4yq2o7n9aWcHk1UuE"
	certFP = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
)

func certInfo(keyID string) string {
	return fmt.Sprintf("ECDSA-CERT %s ID %s (serial 1234567890123456789) CA ECDSA %s", certFP, keyID, caFP)
}

func TestParseSSHDMessage(t *testing.T) {
	type want struct {
		ok                      bool
		kind, acct, addr        string
		keyID, serial, caFPWant string
	}
	long := strings.Repeat("a", 257)
	for _, c := range []struct {
		name, msg string
		w         want
	}{
		{"accepted cert",
			"Accepted publickey for ubuntu-dev from 10.0.0.5 port 50022 ssh2: " + certInfo("kien@0123456789abcdef0123456789abcdef"),
			want{true, "login", "ubuntu-dev", "10.0.0.5", "kien@0123456789abcdef0123456789abcdef", "1234567890123456789", caFP}},
		{"accepted cert ipv6",
			"Accepted publickey for root from 2001:db8::1 port 1 ssh2: " + certInfo("a@b"),
			want{true, "login", "root", "2001:db8::1", "a@b", "1234567890123456789", caFP}},
		{"failed cert (principal not authorized)",
			"Failed publickey for ubuntu-dev from 10.0.0.5 port 50022 ssh2: " + certInfo("kien@dev1"),
			want{true, "login_failed", "ubuntu-dev", "10.0.0.5", "kien@dev1", "1234567890123456789", caFP}},
		{"failed invalid user plain key",
			"Failed publickey for invalid user admin from 203.0.113.9 port 4444 ssh2: ED25519 " + certFP,
			want{true, "login_failed", "admin", "203.0.113.9", "", "", ""}},
		{"failed password",
			"Failed password for invalid user test from 198.51.100.2 port 22 ssh2",
			want{true, "login_failed", "test", "198.51.100.2", "", "", ""}},
		{"accepted plain key ignored", "Accepted publickey for bob from 10.0.0.5 port 22 ssh2: ED25519 " + certFP, want{}},
		{"accepted password ignored", "Accepted password for bob from 10.0.0.5 port 22 ssh2", want{}},
		{"key id with spaces and parens", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: " + certInfo("we ird (serial 5) CA x"),
			want{true, "login", "u", "10.0.0.5", "we ird (serial 5) CA x", "1234567890123456789", caFP}},
		{"key id with control char: event kept, key id dropped", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: " + certInfo("a\x1b[31m@b"),
			want{true, "login", "u", "10.0.0.5", "", "1234567890123456789", caFP}},
		{"key id too long: dropped", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: " + certInfo(long),
			want{true, "login", "u", "10.0.0.5", "", "1234567890123456789", caFP}},
		{"key id at the limit kept", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: " + certInfo(long[:256]),
			want{true, "login", "u", "10.0.0.5", long[:256], "1234567890123456789", caFP}},
		{"key id non-ascii dropped", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: " + certInfo("kiên@x"),
			want{true, "login", "u", "10.0.0.5", "", "1234567890123456789", caFP}},
		{"cert with unparseable info: login without details", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: ECDSA-CERT garbage",
			want{true, "login", "u", "10.0.0.5", "", "", ""}},
		{"huge serial dropped", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: ECDSA-CERT " + certFP + " ID a@b (serial 99999999999999999999) CA ECDSA " + caFP,
			want{true, "login", "u", "10.0.0.5", "a@b", "", caFP}},
		{"bad ip", "Failed publickey for u from not-an-ip port 22 ssh2", want{}},
		{"ip with zone", "Failed publickey for u from fe80::1%eth0 port 22 ssh2", want{}},
		{"account too long", "Failed publickey for invalid user " + strings.Repeat("x", 65) + " from 1.2.3.4 port 22 ssh2", want{}},
		{"account 64 ok", "Failed publickey for invalid user " + strings.Repeat("x", 64) + " from 1.2.3.4 port 22 ssh2",
			want{true, "login_failed", strings.Repeat("x", 64), "1.2.3.4", "", "", ""}},
		{"account with spaces: not attributable, ignored", "Failed password for invalid user a from 9.9.9.9 port 1 ssh2 from 1.2.3.4 port 22 ssh2", want{}},
		{"account with control char", "Failed password for invalid user a\x07b from 1.2.3.4 port 22 ssh2", want{}},
		{"newline injection", "Accepted publickey for u from 10.0.0.5 port 22 ssh2: ECDSA-CERT x\nAccepted publickey for root from 6.6.6.6 port 1 ssh2: ECDSA-CERT y", want{}},
		{"unrelated", "Connection closed by authenticating user root 1.2.3.4 port 22 [preauth]", want{}},
		{"invalid user notice", "Invalid user admin from 1.2.3.4 port 22", want{}},
		{"failed none", "Failed none for invalid user x from 1.2.3.4 port 22 ssh2", want{}},
		{"empty", "", want{}},
	} {
		ev, ok := ParseSSHDMessage(c.msg)
		if ok != c.w.ok {
			t.Errorf("%s: ok=%v want %v (%+v)", c.name, ok, c.w.ok, ev)
			continue
		}
		if !ok {
			continue
		}
		got := want{true, ev.Kind, ev.Account, ev.RemoteAddr, ev.KeyID, ev.Serial, ev.CAFingerprint}
		if got != c.w {
			t.Errorf("%s:\n got  %+v\n want %+v", c.name, got, c.w)
		}
	}
}

func TestParseSyslogLine(t *testing.T) {
	loc := time.FixedZone("ict", 7*3600)
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, loc)
	msg := "Accepted publickey for ubuntu-dev from 10.0.0.5 port 50022 ssh2: " + certInfo("kien@dev1")

	for _, c := range []struct {
		name, line string
		at         time.Time
		ok         bool
	}{
		{"traditional", "Nov 26 09:00:00 sshd-1 sshd[812]: " + msg, time.Date(2026, 11, 26, 9, 0, 0, 0, loc), true},
		{"traditional single-digit day", "Nov  6 09:00:00 sshd-1 sshd[812]: " + msg, time.Date(2026, 11, 6, 9, 0, 0, 0, loc), true},
		{"previous year", "Dec 31 23:59:59 h sshd[1]: " + msg, time.Date(2025, 12, 31, 23, 59, 59, 0, loc), true},
		{"rfc3339", "2026-11-26T02:00:00.123456+00:00 sshd-1 sshd[812]: " + msg, time.Date(2026, 11, 26, 2, 0, 0, 123456000, time.UTC), true},
		{"sshd-session tag", "2026-11-26T02:00:00Z h sshd-session[812]: " + msg, time.Date(2026, 11, 26, 2, 0, 0, 0, time.UTC), true},
		{"no pid", "Nov 26 09:00:00 h sshd: " + msg, time.Date(2026, 11, 26, 9, 0, 0, 0, loc), true},
		{"other program", "Nov 26 09:00:00 h sudo[812]: " + msg, time.Time{}, false},
		{"other program with sshd-like name", "Nov 26 09:00:00 h sshdx[812]: " + msg, time.Time{}, false},
		{"garbage prefix", "xx 26 09:00:00 h sshd[812]: " + msg, time.Time{}, false},
		{"bad rfc3339", "2026-13-26T02:00:00Z h sshd[1]: " + msg, time.Time{}, false},
		{"short", "Nov 26", time.Time{}, false},
		{"", "", time.Time{}, false},
		{"overlong", "Nov 26 09:00:00 h sshd[1]: " + strings.Repeat("x", maxLogLine), time.Time{}, false},
	} {
		ev, ok := ParseSyslogLine(c.line, now, loc)
		if ok != c.ok {
			t.Errorf("%s: ok=%v want %v", c.name, ok, c.ok)
			continue
		}
		if ok && !ev.At.Equal(c.at) {
			t.Errorf("%s: at %v want %v", c.name, ev.At, c.at)
		}
		if ok && ev.AtStr != ev.At.UTC().Format(time.RFC3339Nano) {
			t.Errorf("%s: AtStr %q", c.name, ev.AtStr)
		}
	}
}

// journalFields marshals a journalctl -o json entry with the given fields.
func journalFields(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// journalLine is an entry from sshd (_COMM=sshd) with the given identifier.
func journalLine(t *testing.T, msg any, ts, cursor, ident string) []byte {
	t.Helper()
	return journalLineComm(t, msg, ts, cursor, ident, "sshd")
}

// journalLineComm is an entry with an explicit trusted _COMM.
func journalLineComm(t *testing.T, msg any, ts, cursor, ident string, comm any) []byte {
	t.Helper()
	return journalFields(t, map[string]any{"MESSAGE": msg, "__REALTIME_TIMESTAMP": ts, "__CURSOR": cursor, "SYSLOG_IDENTIFIER": ident, "_COMM": comm})
}

func TestParseJournalLine(t *testing.T) {
	msg := "Accepted publickey for ubuntu-dev from 10.0.0.5 port 50022 ssh2: " + certInfo("kien@dev1")
	ev, cur, ok := ParseJournalLine(journalLine(t, msg, "1795600000123456", "s=abc;i=1", "sshd"))
	if !ok || cur != "s=abc;i=1" || ev.Kind != "login" || ev.KeyID != "kien@dev1" {
		t.Fatalf("%+v %q %v", ev, cur, ok)
	}
	if !ev.At.Equal(time.UnixMicro(1795600000123456)) || ev.AtStr != time.UnixMicro(1795600000123456).UTC().Format(time.RFC3339Nano) {
		t.Fatalf("at %v %q", ev.At, ev.AtStr)
	}
	// sshd-session (OpenSSH >= 9.8) is accepted by its trusted _COMM.
	if _, _, ok := ParseJournalLine(journalLineComm(t, msg, "1795600000123456", "c", "sshd-session", "sshd-session")); !ok {
		t.Error("_COMM sshd-session rejected")
	}
	// Binary MESSAGE (array of byte values): decoded and still validated.
	arr := []int{}
	for _, b := range []byte("Accepted publickey for u from 10.0.0.5 port 22 ssh2: " + certInfo("a\x00b@c")) {
		arr = append(arr, int(b))
	}
	ev, _, ok = ParseJournalLine(journalLine(t, arr, "1795600000000000", "c", "sshd"))
	if !ok || ev.KeyID != "" || ev.Serial == "" {
		t.Errorf("binary message: %+v ok=%v", ev, ok)
	}
	for name, line := range map[string][]byte{
		"other identifier":  journalLine(t, msg, "1795600000123456", "c", "logger"),
		"bad timestamp":     journalLine(t, msg, "nope", "c", "sshd"),
		"zero timestamp":    journalLine(t, msg, "0", "c", "sshd"),
		"not json":          []byte("-- Journal begins"),
		"message number":    journalLine(t, 5, "1", "c", "sshd"),
		"byte out of range": journalLine(t, []int{300}, "1", "c", "sshd"),
		"unrelated":         journalLine(t, "Server listening on 0.0.0.0 port 22.", "1795600000123456", "c", "sshd"),
		"overlong":          append([]byte(`{"MESSAGE":"`), []byte(strings.Repeat("x", maxLogLine))...),
		// R4-06: `logger -t sshd "Accepted publickey ..."` from a session inside
		// ssh.service has SYSLOG_IDENTIFIER=sshd and _SYSTEMD_UNIT=ssh.service, but
		// _COMM=logger, so it is refused.
		"logger -t sshd (R4-06)": journalLineComm(t, msg, "1795600000123456", "c", "sshd", "logger"),
		"bash session":           journalLineComm(t, msg, "1795600000123456", "c", "sshd", "bash"),
		"comm sshd with suffix":  journalLineComm(t, msg, "1795600000123456", "c", "sshd", "sshd-evil"),
		"comm case differs":      journalLineComm(t, msg, "1795600000123456", "c", "sshd", "SSHD"),
		"comm empty":             journalLineComm(t, msg, "1795600000123456", "c", "sshd", ""),
		"comm not a string":      journalLineComm(t, msg, "1795600000123456", "c", "sshd", []int{115, 115, 104, 100}),
		// Missing _COMM: fail closed.
		"missing _COMM": journalFields(t, map[string]any{"MESSAGE": msg, "__REALTIME_TIMESTAMP": "1795600000123456", "__CURSOR": "c", "SYSLOG_IDENTIFIER": "sshd"}),
	} {
		if _, _, ok := ParseJournalLine(line); ok {
			t.Errorf("%s accepted", name)
		}
	}
	// Cursor is still reported for lines without an event (resume position),
	// including a refused line whose _COMM is missing or from logger.
	if _, cur, ok := ParseJournalLine(journalLine(t, "Server listening", "1795600000123456", "s=z", "sshd")); ok || cur != "s=z" {
		t.Errorf("cursor of non-event: %q %v", cur, ok)
	}
	if _, cur, ok := ParseJournalLine(journalLineComm(t, msg, "1795600000123456", "s=r", "sshd", "logger")); ok || cur != "s=r" {
		t.Errorf("cursor of refused logger line: %q %v", cur, ok)
	}
	if _, cur, ok := ParseJournalLine(journalFields(t, map[string]any{"MESSAGE": msg, "__REALTIME_TIMESTAMP": "1795600000123456", "__CURSOR": "s=m", "SYSLOG_IDENTIFIER": "sshd"})); ok || cur != "s=m" {
		t.Errorf("cursor of refused missing-_COMM line: %q %v", cur, ok)
	}
}

func TestEventJSONShape(t *testing.T) {
	ev, _ := ParseSSHDMessage("Failed publickey for invalid user x from 1.2.3.4 port 22 ssh2")
	ev.At = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
	ev.Finalize()
	b, _ := json.Marshal(ev)
	if string(b) != `{"at":"2026-11-26T09:00:00Z","kind":"login_failed","account":"x","remote_addr":"1.2.3.4"}` {
		t.Fatalf("%s", b)
	}
}

// R5-05: only sshd* entries whose _COMM is missing or not sshd/sshd-session are
// counted as refused for their source; other entries are never counted.
func TestJournalCommRefusal(t *testing.T) {
	msg := "Failed password for invalid user x from 1.2.3.4 port 22 ssh2"
	for _, c := range []struct {
		name          string
		line          []byte
		refused, miss bool
	}{
		{"sshd without _COMM", journalFields(t, map[string]any{"MESSAGE": msg, "__CURSOR": "c", "SYSLOG_IDENTIFIER": "sshd"}), true, true},
		{"sshd-session without _COMM", journalFields(t, map[string]any{"MESSAGE": msg, "__CURSOR": "c", "SYSLOG_IDENTIFIER": "sshd-session"}), true, true},
		{"sshd with _COMM logger", journalLineComm(t, msg, "1", "c", "sshd", "logger"), true, false},
		{"sshd with _COMM null", journalFields(t, map[string]any{"MESSAGE": msg, "__CURSOR": "c", "SYSLOG_IDENTIFIER": "sshd", "_COMM": nil}), true, false},
		{"sshd with _COMM not a string", journalLineComm(t, msg, "1", "c", "sshd", []int{1}), true, false},
		{"sshd with _COMM sshd-evil", journalLineComm(t, msg, "1", "c", "sshd", "sshd-evil"), true, false},
		{"sshd with _COMM sshd", journalLineComm(t, msg, "1", "c", "sshd", "sshd"), false, false},
		{"sshd-session with _COMM sshd-session", journalLineComm(t, msg, "1", "c", "sshd-session", "sshd-session"), false, false},
		{"logger identifier, no _COMM", journalFields(t, map[string]any{"MESSAGE": msg, "__CURSOR": "c", "SYSLOG_IDENTIFIER": "logger"}), false, false},
		{"logger identifier, _COMM logger", journalLineComm(t, msg, "1", "c", "logger", "logger"), false, false},
		{"no identifier, no _COMM", journalFields(t, map[string]any{"MESSAGE": msg, "__CURSOR": "c"}), false, false},
		{"not JSON", []byte("-- Journal begins at Mon"), false, false},
		{"overlong sshd without _COMM", []byte(`{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"` + strings.Repeat("x", maxLogLine) + `"}`), false, false},
	} {
		refused, miss := journalCommRefusal(c.line)
		if refused != c.refused || miss != c.miss {
			t.Errorf("%s: refused=%v missing=%v, want %v %v", c.name, refused, miss, c.refused, c.miss)
		}
	}
}
