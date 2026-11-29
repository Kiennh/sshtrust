package node

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits matching api/openapi.yaml (NodeEvent).
const (
	maxAccountLen = 64
	maxKeyIDLen   = 256
	maxCAFPLen    = 128
	maxLogLine    = 64 << 10 // longer lines are skipped
)

// Event is one sshd authentication event, in the shape of the API's NodeEvent.
type Event struct {
	At            time.Time `json:"-"`
	AtStr         string    `json:"at"`
	Kind          string    `json:"kind"` // login | login_failed
	Server        string    `json:"server,omitempty"`
	Account       string    `json:"account"`
	RemoteAddr    string    `json:"remote_addr"`
	KeyID         string    `json:"key_id,omitempty"`
	Serial        string    `json:"serial,omitempty"`
	CAFingerprint string    `json:"ca_fingerprint,omitempty"`
}

// Finalize fixes the wire timestamp (UTC, RFC 3339 with nanoseconds, always
// the same text for the same instant so the CA's idempotency key is stable).
func (e *Event) Finalize() { e.AtStr = e.At.UTC().Format(time.RFC3339Nano) }

// The message sshd logs (auth.c, auth_log) is
//
//	<Accepted|Failed> <method> for [invalid user ]<user> from <ip> port <n> ssh2[: <key info>]
//
// and for certificates the key info is
//
//	<type>-CERT SHA256:<fp> ID <key_id> (serial <n>) CA <type> SHA256:<fp>
//
// The user name has no whitespace here (a name with whitespace is not matched
// and the line is ignored: it cannot be attributed reliably).
var (
	authMsgRE = regexp.MustCompile(`^(Accepted|Failed) (publickey|password|keyboard-interactive/pam|keyboard-interactive) for (?:invalid user )?(\S+) from (\S+) port (\d+) ssh2(?:: (.*))?$`)
	// key_id is everything between " ID " and the LAST " (serial N) CA " so a
	// key_id that itself contains that text cannot confuse the split.
	certInfoRE = regexp.MustCompile(`^(\S+-CERT) (\S+) ID (.*) \(serial (\d{1,20})\) CA (\S+) (SHA256:[A-Za-z0-9+/=]+)$`)
	// OpenSSH's own sshd logs "sshd[123]:" or, since 9.8, "sshd-session[123]:".
	syslogTagRE = regexp.MustCompile(`^(sshd(?:-session)?)(?:\[\d+\])?: (.*)$`)
)

// ParseSSHDMessage parses the message part of an sshd log line (no syslog
// prefix). It returns ok=false for everything that is not an event worth
// reporting: unrelated lines, plain-key logins (only certificate logins are
// reported as login), failures with unusable fields. At is left zero.
//
// Untrusted fields are validated: the user name and the key ID are controlled
// by whoever connects (or typed into a cert), so a key ID with control
// characters or longer than 256 bytes is dropped (the event is still reported,
// without key_id), and an event with an invalid account or address is
// dropped altogether.
func ParseSSHDMessage(msg string) (ev Event, ok bool) {
	m := authMsgRE.FindStringSubmatch(msg)
	if m == nil {
		return Event{}, false
	}
	result, method, acct, addr, keyInfo := m[1], m[2], m[3], m[4], m[6]
	if !validAccountField(acct) {
		return Event{}, false
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Zone() != "" {
		return Event{}, false
	}
	ev = Event{Account: acct, RemoteAddr: ip.String()}

	isCert := false
	if keyInfo != "" {
		if f := strings.Fields(keyInfo); len(f) > 0 && strings.HasSuffix(f[0], "-CERT") {
			isCert = true
		}
		if cm := certInfoRE.FindStringSubmatch(keyInfo); cm != nil {
			if validKeyID(cm[3]) {
				ev.KeyID = cm[3]
			}
			if _, err := strconv.ParseUint(cm[4], 10, 64); err == nil {
				ev.Serial = cm[4]
			}
			if len(cm[6]) <= maxCAFPLen {
				ev.CAFingerprint = cm[6]
			}
		}
	}
	switch result {
	case "Accepted":
		// Only certificate logins matter: a plain key or password is not
		// something SSHTrust issued.
		if method != "publickey" || !isCert {
			return Event{}, false
		}
		ev.Kind = "login"
	default:
		ev.Kind = "login_failed"
	}
	return ev, true
}

func validAccountField(s string) bool {
	if s == "" || len(s) > maxAccountLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// validKeyID accepts printable ASCII only (a KeyID is <username>@<device-id>);
// control characters, non-ASCII bytes and anything over 256 bytes are refused.
func validKeyID(s string) bool {
	if s == "" || len(s) > maxKeyIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ParseSyslogLine parses one line of a classic auth log (/var/log/auth.log),
// either with a traditional "Nov 26 09:00:00 host sshd[123]: ..." prefix or an
// RFC 3339 one ("2026-11-26T09:00:00.123456+07:00 host sshd[123]: ...").
// Traditional timestamps have no year: now (in loc) decides it, the latest
// year that does not put the time more than a day into the future.
func ParseSyslogLine(line string, now time.Time, loc *time.Location) (Event, bool) {
	if len(line) > maxLogLine {
		return Event{}, false
	}
	line = strings.TrimRight(line, "\r\n")
	var at time.Time
	var rest string
	if i := strings.IndexByte(line, ' '); i > 0 && len(line) > 10 && line[4] == '-' {
		t, err := time.Parse(time.RFC3339Nano, line[:i])
		if err != nil {
			return Event{}, false
		}
		at, rest = t, line[i+1:]
	} else {
		if len(line) < 16 {
			return Event{}, false
		}
		t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], loc)
		if err != nil || line[15] != ' ' {
			return Event{}, false
		}
		n := now.In(loc)
		t = time.Date(n.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
		if t.After(n.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		at, rest = t, line[16:]
	}
	// rest = "<host> <tag>[pid]: <msg>"
	i := strings.IndexByte(rest, ' ')
	if i <= 0 {
		return Event{}, false
	}
	tm := syslogTagRE.FindStringSubmatch(rest[i+1:])
	if tm == nil {
		return Event{}, false
	}
	ev, ok := ParseSSHDMessage(tm[2])
	if !ok {
		return Event{}, false
	}
	ev.At = at
	ev.Finalize()
	return ev, true
}

// journalEntry is the part of `journalctl -o json` we use.
type journalEntry struct {
	Message    json.RawMessage `json:"MESSAGE"`
	Timestamp  string          `json:"__REALTIME_TIMESTAMP"` // microseconds since the epoch
	Cursor     string          `json:"__CURSOR"`
	Identifier string          `json:"SYSLOG_IDENTIFIER"`
	// Comm is _COMM, the sender's process name (kernel comm). It is a trusted
	// field: journald reads it from the sender's credentials, not from the
	// message. It is raw so that a missing or non-string value is refused
	// without losing the entry's cursor.
	Comm json.RawMessage `json:"_COMM"`
}

// sshdComms are the trusted _COMM values of sshd's own processes: "sshd" (the
// listener and, before OpenSSH 9.8, the session children) and "sshd-session"
// (OpenSSH 9.8 and later). Anything else, including `logger -t sshd` whose
// SYSLOG_IDENTIFIER is also "sshd", is not an sshd login.
var sshdComms = map[string]bool{"sshd": true, "sshd-session": true}

// journalCommRefusal reports whether a journal entry was refused for its source
// alone: its SYSLOG_IDENTIFIER is sshd* but _COMM is missing (missing=true) or
// is not one of sshdComms. Entries of other programs, and lines that are not
// JSON objects or are too long, are never reported (they are not sshd logs with
// an untrusted source). Used only to count and report refusals; it does not
// change what ParseJournalLine accepts.
func journalCommRefusal(line []byte) (refused, missing bool) {
	if len(line) > maxLogLine {
		return false, false
	}
	var je journalEntry
	if err := json.Unmarshal(line, &je); err != nil || !strings.HasPrefix(je.Identifier, "sshd") {
		return false, false
	}
	if len(je.Comm) == 0 {
		return true, true
	}
	var comm string
	if err := json.Unmarshal(je.Comm, &comm); err == nil && sshdComms[comm] {
		return false, false
	}
	return true, false
}

// ParseJournalLine parses one JSON line from `journalctl -u <unit> -o json`
// and returns the event (if any) and the entry's cursor. MESSAGE is a string,
// or an array of byte values when it is not clean UTF-8 (then it contains
// control characters or invalid bytes; it is decoded and validated like any
// other). The timestamp is the journal's own (__REALTIME_TIMESTAMP).
//
// The source is checked with _COMM, which journald sets from the sending
// process. -u matches every entry of the unit's cgroup, including a
// `logger -t sshd` run from an SSH session (that process is in ssh.service
// when logind does not move the session to its own scope), so the identifier
// alone is not enough. An entry without a trusted _COMM of sshd or
// sshd-session is refused (fail closed). Limit: _COMM is the process name,
// which a local process can set itself with prctl(PR_SET_NAME), so this stops
// lines written by ordinary tools (logger, scripts), not a deliberate forgery.
func ParseJournalLine(line []byte) (ev Event, cursor string, ok bool) {
	if len(line) > maxLogLine {
		return Event{}, "", false
	}
	var je journalEntry
	if err := json.Unmarshal(line, &je); err != nil {
		return Event{}, "", false
	}
	cursor = je.Cursor
	if je.Identifier != "" && !strings.HasPrefix(je.Identifier, "sshd") {
		return Event{}, cursor, false
	}
	var comm string
	if err := json.Unmarshal(je.Comm, &comm); err != nil || !sshdComms[comm] {
		return Event{}, cursor, false
	}
	var msg string
	if err := json.Unmarshal(je.Message, &msg); err != nil {
		var bytes []int
		if err := json.Unmarshal(je.Message, &bytes); err != nil || len(bytes) > maxLogLine {
			return Event{}, cursor, false
		}
		b := make([]byte, 0, len(bytes))
		for _, v := range bytes {
			if v < 0 || v > 255 {
				return Event{}, cursor, false
			}
			b = append(b, byte(v))
		}
		msg = string(b)
	}
	us, err := strconv.ParseInt(je.Timestamp, 10, 64)
	if err != nil || us <= 0 {
		return Event{}, cursor, false
	}
	ev, ok = ParseSSHDMessage(msg)
	if !ok {
		return Event{}, cursor, false
	}
	ev.At = time.UnixMicro(us).UTC()
	ev.Finalize()
	return ev, cursor, true
}
