package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// noHostPatternNotice is printed whenever the CA's answer has no host_pattern.
// The client then trusts the Host CA for no host at all (docs/keys.md mục 9).
const noHostPatternNotice = "CA không công bố host_pattern, không tin Host CA cho host nào (host chưa có chứng chỉ host dùng TOFU như thường)"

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

// hostCAMayExist reports whether the CA may hold a Host CA for this client: it
// did at its last answer, or nothing is recorded. Only a recorded "no Host CA"
// lets a missing known_hosts stand without asking the CA again (R4-01). So a
// vanished known_hosts is never mistaken for a CA without a Host CA.
func (a *app) hostCAMayExist() bool {
	st := a.hostCAState()
	return st == nil || st.HasHostCA
}

// syncKnownHosts stores the Host CA in <state>/known_hosts for the CA's
// host_pattern, or removes the file when the CA publishes none (see
// agent.SyncKnownHosts). With an unknown answer nothing changes. It returns the
// file path when one remains.
//
// The Host CA record is written after the sync, whatever its outcome: a CA that
// answered with a Host CA is recorded as having one even when the file could
// not be written, so the next run asks for it again instead of trusting TOFU.
func (a *app) syncKnownHosts(hostCA string) (string, error) {
	pat, known := a.hostPatternState()
	if !known {
		return "", nil
	}
	p, err := agent.SyncKnownHosts(a.dir, pat, hostCA)
	if rerr := a.recordHostCA(hostCA != "" || p != "", pat); rerr != nil && err == nil {
		err = fmt.Errorf("không ghi được trạng thái Host CA: %w", rerr)
	}
	return p, err
}

// recordHostCA stores what the CA said about its Host CA (see hostCAMayExist).
func (a *app) recordHostCA(has bool, pat string) error {
	return agent.SaveHostCAState(a.dir, &agent.HostCAState{
		CAURL: a.discoverer.CAURL, HasHostCA: has, HostPattern: pat, CheckedAt: a.now(),
	})
}

// knownHostsPath is the known_hosts file ssh should read, or "" when there is
// none. A file that no longer matches the CA's host_pattern (an old "*" from a
// previous version, say) is corrected or removed first.
//
// The error is set when the state's known_hosts exists but cannot be used: a
// symlink or directory (SyncKnownHosts refuses it), or a foreign file that was
// set aside so that no Host CA is stored any more. Callers must then not let ssh
// fall back to TOFU for the hosts the CA certifies (checkKnownHosts, R3-01).
//
// A missing file is not an error here: whether it may be missing is decided by
// the callers (see hostCAMayExist).
func (a *app) knownHostsPath() (string, error) {
	pat, known := a.hostPatternState()
	if !known {
		p := filepath.Join(a.dir, "known_hosts")
		if _, err := os.Stat(p); err != nil {
			return "", nil
		}
		return p, nil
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
	fmt.Fprintf(w, "cảnh báo: %v\n", err)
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
