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
func (a *app) hostPatternState() (string, bool) {
	d := a.disc
	if !a.discDone {
		d = a.discoverer.Cached()
	}
	if d == nil {
		return "", false
	}
	return d.HostPattern, true
}

// caHostPattern is the host_pattern in force, or "" when the CA has none or its
// answer is unknown.
func (a *app) caHostPattern() string {
	p, _ := a.hostPatternState()
	return p
}

// syncKnownHosts stores the Host CA in <state>/known_hosts for the CA's
// host_pattern, or removes the file when the CA publishes none (see
// agent.SyncKnownHosts). With an unknown answer nothing changes. It returns the
// file path when one remains.
func (a *app) syncKnownHosts(hostCA string) (string, error) {
	pat, known := a.hostPatternState()
	if !known {
		return "", nil
	}
	return agent.SyncKnownHosts(a.dir, pat, hostCA)
}

// knownHostsPath is the known_hosts file ssh should read, or "" when there is
// none. A file that no longer matches the CA's host_pattern (an old "*" from a
// previous version, say) is corrected or removed first.
func (a *app) knownHostsPath() string {
	if pat, known := a.hostPatternState(); known {
		p, err := agent.SyncKnownHosts(a.dir, pat, "")
		if err != nil {
			fmt.Fprintf(a.errw, "cảnh báo: không đồng bộ được known_hosts: %v\n", err)
			return ""
		}
		return p
	}
	p := filepath.Join(a.dir, "known_hosts")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// noteNoHostPattern tells the user on w, with the given prefix, that the CA
// publishes no host_pattern. It prints nothing when the pattern exists or the
// answer is unknown.
func (a *app) noteNoHostPattern(w io.Writer, prefix string) {
	if pat, known := a.hostPatternState(); known && pat == "" {
		fmt.Fprintf(w, "%s %s\n", prefix, noHostPatternNotice)
	}
}
