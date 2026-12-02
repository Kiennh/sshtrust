package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// noHostPatternNotice is printed whenever the CA's answer has no host_pattern.
// The client then trusts the Host CA for no host at all (docs/vi/dev/keys.md mục 9).
const noHostPatternNotice = "CA không công bố host_pattern, không tin Host CA cho host nào (host chưa có chứng chỉ host dùng TOFU như thường)"

// hostCARecheckAfter is how long a recorded "CA has no Host CA" answer is
// trusted without asking the CA again, while a certificate is still valid
// (R5-01). Past it, a certified host with no known_hosts asks the CA again. Each
// expiry costs at most one sign.
const hostCARecheckAfter = 12 * time.Hour

// hostPatternState returns the host_pattern the CA published ("" when it
// published none) and whether the CA's answer is known at all, resolved in this
// run or cached. It never touches the network. The client never substitutes a
// pattern of its own: "*" would trust the Host CA for every host.
//
// When neither this run nor the cache has the answer (discovery.json gone, CA
// unreachable), the pattern of the Host CA record stands in for it (R4-01). It
// is only read here: writes still need the live answer, and every sign that
// reaches syncKnownHosts got it first.
func (a *app) hostPatternState() (string, bool) {
	d := a.disc
	if !a.discDone {
		d = a.discoverer.Cached()
	}
	if d != nil {
		return d.HostPattern, true
	}
	if st := a.hostCAState(); st != nil {
		return st.HostPattern, true
	}
	return "", false
}

// caHostPattern is the host_pattern in force, or "" when the CA has none or its
// answer is unknown.
func (a *app) caHostPattern() string {
	p, _ := a.hostPatternState()
	return p
}

// hostCAState is the Host CA record of this ca_url, or nil (none, unreadable, or
// written for another CA).
func (a *app) hostCAState() *agent.HostCAState {
	st := agent.LoadHostCAState(a.dir)
	if st == nil || st.CAURL != a.discoverer.CAURL {
		return nil
	}
	return st
}

// hostCAMayExist reports whether the CA may hold a Host CA for this client. A
// recorded "no Host CA" answer stops counting once the host_pattern has changed
// since it was given, or once it is older than hostCARecheckAfter (R5-01). It
// also counts as unknown when its time lies in the future (a clock set back).
// Only a fresh "no Host CA" for the same pattern lets a missing known_hosts stand
// without asking the CA again, so a vanished known_hosts is never mistaken for a
// CA without a Host CA (R4-01).
func (a *app) hostCAMayExist() bool {
	st := a.hostCAState()
	if st == nil || st.HasHostCA {
		return true
	}
	if st.HostPattern != a.caHostPattern() {
		return true
	}
	age := a.now().Sub(st.CheckedAt)
	return age < 0 || age >= hostCARecheckAfter
}

// syncKnownHosts brings <state>/known_hosts in line with the answer of a sign:
// the Host CA is stored for the CA's host_pattern, or removed when the answer has
// none. It returns the file path when one remains. cert is the certificate the
// CA has just signed; its signing key goes into the record (see
// signedByRecordedCA). Warnings go to w.
//
// It is called only with the answer of a sign, which is the CA's own word. An
// empty hostCA there means the CA publishes no Host CA now, so the key stored
// before is removed, not kept: a key the CA stopped publishing must not stay
// trusted for ever (R6-03). The read-only paths (knownHostsPath) never remove a
// key, since they have no answer from the CA. A file that is not sshtrust's own
// is set aside (agent.SyncKnownHosts). When the removal fails, the record is
// left as it was, so that the next run asks again.
//
// When this CA has no Host CA and the record is not its own (another ca_url), a
// key stored here is not kept: it belongs to another CA (R5-02). knownHostsPath
// has already removed it in that case, so this is the same removal.
//
// The Host CA record is written after a successful sync, and also after a sync
// that could not write the file for a CA answering with a Host CA: the next run
// asks for it again instead of trusting TOFU.
func (a *app) syncKnownHosts(w io.Writer, hostCA string, cert *ssh.Certificate) (string, error) {
	pat, known := a.hostPatternState()
	if !known {
		return "", nil
	}
	if hostCA != "" {
		// Storing a Host CA trusts it for the host_pattern: not when another CA
		// of this machine may certify the same hosts (profiles.go).
		if err := a.overlapError(); err != nil {
			return "", err
		}
	}
	prev := a.hostCAState()
	var p string
	var err error
	if hostCA == "" {
		p, err = agent.SyncKnownHosts(a.dir, "", "")
		if err != nil {
			return "", err
		}
		if prev != nil && prev.HasHostCA {
			fmt.Fprintln(w, "cảnh báo: CA không còn công bố Host CA (lần ký này không trả host_ca): khóa Host CA cũ đã được gỡ khỏi known_hosts của sshtrust; host được chứng nhận sẽ dùng TOFU như host chưa có chứng chỉ cho tới khi CA công bố lại Host CA")
		}
	} else {
		p, err = agent.SyncKnownHosts(a.dir, pat, hostCA)
	}
	if rerr := a.recordHostCA(hostCA != "" || p != "", pat, userCAKey(cert)); rerr != nil && err == nil {
		err = fmt.Errorf("không ghi được trạng thái Host CA: %w", rerr)
	}
	return p, err
}

// recordHostCA stores what the CA said about its Host CA (see hostCAMayExist).
func (a *app) recordHostCA(has bool, pat, userCA string) error {
	return agent.SaveHostCAState(a.dir, &agent.HostCAState{
		CAURL: a.discoverer.CAURL, HasHostCA: has, HostPattern: pat, CheckedAt: a.now(), UserCA: userCA,
	})
}

// userCAKey is the signing key of cert in authorized_keys form ("" for none).
func userCAKey(cert *ssh.Certificate) string {
	if cert == nil || cert.SignatureKey == nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert.SignatureKey)))
}

// signedByRecordedCA reports whether cert is signed by the user CA that the
// record of this ca_url names. A certificate from another CA is not reused even
// when it still covers the principal, since the server would not accept it
// (R5-02). Without a record, or with one from an older version, nothing is
// reused: the first sign writes the record.
func (a *app) signedByRecordedCA(cert *ssh.Certificate) bool {
	st := a.hostCAState()
	if st == nil || st.UserCA == "" || cert == nil || cert.SignatureKey == nil {
		return false
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(st.UserCA))
	return err == nil && bytes.Equal(want.Marshal(), cert.SignatureKey.Marshal())
}

// knownHostsPath is the known_hosts file ssh should read, or "" when there is
// none. A file that no longer matches the CA's host_pattern (an old "*" from a
// previous version, say) is corrected or removed first.
//
// Without a record for this ca_url the file is not used (R5-02): the key in it
// came from another CA, or nobody can say which CA it is from. sshtrust's own
// line is then removed (a foreign file is set aside), so that not even a plain
// ssh reading the file can trust that key. The callers learn the Host CA again.
//
// The error is set when the state's known_hosts exists but cannot be used: a
// symlink or directory (SyncKnownHosts refuses it), or a foreign file that was
// set aside so that no Host CA is stored any more. Callers must then not let ssh
// fall back to TOFU for the hosts the CA certifies (checkKnownHosts, R3-01).
//
// A missing file is not an error here: whether it may be missing is decided by
// the callers (see hostCAMayExist).
func (a *app) knownHostsPath() (string, error) {
	if a.hostCAState() == nil {
		if _, err := agent.SyncKnownHosts(a.dir, "", ""); err != nil {
			return "", err
		}
		return "", nil
	}
	pat, _ := a.hostPatternState() // known: the record of this ca_url answers it
	if err := a.overlapError(); err != nil {
		return "", err
	}
	path := filepath.Join(a.dir, "known_hosts")
	_, statErr := os.Lstat(path)
	p, err := agent.SyncKnownHosts(a.dir, pat, "")
	if err != nil {
		return "", err
	}
	if p == "" && pat != "" && statErr == nil {
		return "", fmt.Errorf("%s không phải file do sshtrust ghi nên đã được chuyển sang file .bak; Host CA đã lưu không còn: chạy `sshtrust cert -s <server>` để lấy lại Host CA", path)
	}
	return p, nil
}

// checkKnownHosts decides what happens when knownHostsPath failed (err). When
// the CA's host_pattern certifies one of hosts, the connection is refused with
// the cause: ssh would otherwise accept an unknown host key on first use and
// store it in ~/.ssh/known_hosts. Hosts the pattern does not cover only get a
// warning on w. It returns nil when err is nil.
func (a *app) checkKnownHosts(w io.Writer, hosts []string, err error) error {
	if err == nil {
		return nil
	}
	pat := a.caHostPattern()
	for _, h := range hosts {
		if agent.HostCertified(h, pat) {
			return fmt.Errorf("không dùng được Host CA đã lưu, từ chối kết nối tới %s (không chuyển sang TOFU): %w", agent.Clean(h), err)
		}
	}
	fmt.Fprintf(w, "cảnh báo: %s\n", agent.Clean(err.Error()))
	return nil
}

// noteNoHostPattern tells the user on w, with the given prefix, that the CA
// publishes no host_pattern. It prints nothing when the pattern exists or the
// answer is unknown.
func (a *app) noteNoHostPattern(w io.Writer, prefix string) {
	if pat, known := a.hostPatternState(); known && pat == "" {
		fmt.Fprintf(w, "%s %s\n", prefix, noHostPatternNotice)
	}
}

// noHostCAWarning is printed when a host the pattern certifies has no Host CA
// stored and the CA has none either: ssh then accepts its key on first use.
func noHostCAWarning(host string) string {
	return fmt.Sprintf("cảnh báo: CA không có Host CA (theo lần hỏi gần nhất): %s không được kiểm bằng Host CA, lần đầu sẽ TOFU như host chưa có chứng chỉ", agent.Clean(host))
}

// overlapError is the check of a host_pattern that overlaps another CA's (M1,
// F1). Whenever it fails, the Host CA lines of every CA involved leave their
// known_hosts: this CA's and each overlapping peer's. Nothing then keeps trusting
// a Host CA for a host another CA certifies, and the caller stops.
func (a *app) overlapError() error {
	cs := a.clashes()
	if len(cs) == 0 {
		return nil
	}
	var msgs []string
	var errs []error
	if _, err := agent.SyncKnownHosts(a.dir, "", ""); err != nil {
		errs = append(errs, fmt.Errorf("CA %s: %w", agent.Clean(a.label()), err))
	}
	for _, c := range cs {
		msgs = append(msgs, a.clashMessage(c))
		dir := profileDir(a.home, c.peer.Name)
		if !pathExists(filepath.Join(dir, "known_hosts")) {
			continue
		}
		if _, err := agent.SyncKnownHosts(dir, "", ""); err != nil {
			errs = append(errs, fmt.Errorf("CA %s: %w", agent.Clean(c.peer.Name), err))
		}
	}
	msg := strings.Join(msgs, "\n")
	if len(errs) > 0 {
		return fmt.Errorf("%s\n(không gỡ được khóa Host CA khỏi known_hosts: %w)", msg, errors.Join(errs...))
	}
	return fmt.Errorf("%s\n(khóa Host CA của các CA trên đã gỡ khỏi known_hosts)", msg)
}
