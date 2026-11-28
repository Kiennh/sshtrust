package agent

import (
	"fmt"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

// SSHConfigParams are the inputs of RenderSSHConfig.
type SSHConfigParams struct {
	Servers    []api.MyServer
	Dir        string // state dir: certificates live under Dir/certs
	KeyPath    string
	KnownHosts string // sshtrust known_hosts; empty = host CA not stored yet
	// CAHostPattern: host_pattern the CA published; matching hosts get
	// StrictHostKeyChecking yes (only when KnownHosts is set). See SSHParams.
	CAHostPattern string
	// RevokedHostKeys is the Host CA KRL file (RevokedHostKeys); empty = none.
	RevokedHostKeys string
	Now             time.Time
}

// SkippedServer is a server left out of the generated config and why.
type SkippedServer struct {
	Name   string // sanitized for display
	Reason string
}

// AliasSuffix is appended to a server name to form its ssh_config Host alias
// (`sshd-1` -> `sshd-1.sshtrust`). Server names are chosen by the CA and may
// be real domain names (`github.com`); using them as Host patterns would let
// the CA steer `ssh github.com` / git to its own host. ".sshtrust" is not a
// real TLD, so the alias can never equal a genuine hostname.
const AliasSuffix = ".sshtrust"

// SSHAlias is the Host alias of a server name.
func SSHAlias(name string) string { return name + AliasSuffix }

// StripAlias removes AliasSuffix when present (accepts alias or plain name).
func StripAlias(s string) string { return strings.TrimSuffix(s, AliasSuffix) }

// RenderSSHConfig produces the content of ~/.sshtrust/ssh_config: one
// `Host <name>` block per server so that plain `ssh <name>` (and the shell's
// own ssh autocomplete) works.
//
// The data comes from the CA, which is trusted for what the user may access
// but not for the bytes that end up in a config file that ssh executes
// (ProxyCommand, Match exec, ...). A server whose name, hostname, port or any
// account fails strict validation is skipped entirely, and every value that is
// written has been matched against a conservative regexp, so no value can
// contain a newline, a space or a quote.
func RenderSSHConfig(p SSHConfigParams) (string, []SkippedServer, error) {
	var b strings.Builder
	var skipped []SkippedServer
	key, err := sshValue(p.KeyPath)
	if err != nil {
		return "", nil, err
	}
	kh := ""
	if p.KnownHosts != "" {
		v, err := sshValue(p.KnownHosts)
		if err != nil {
			return "", nil, err
		}
		// Our file first: its @cert-authority line verifies host certificates.
		kh = v + " ~/.ssh/known_hosts"
	}
	rk := ""
	if p.RevokedHostKeys != "" {
		if rk, err = sshValue(p.RevokedHostKeys); err != nil {
			return "", nil, err
		}
	}
	b.WriteString("# Tạo bởi `sshtrust sync-config` — đừng sửa tay, lệnh sẽ ghi đè file này.\n")
	b.WriteString("# Chứng chỉ hết hạn thì chạy `sshtrust cert -s <server>` (hoặc dùng `sshtrust ssh <server>`).\n")
	if rk != "" {
		// ssh alone (not through sshtrust) reads the KRL file as it was last
		// written; only a sshtrust run (ssh, cert, sync-config, __refresh) updates it.
		b.WriteString("# KRL của Host CA (RevokedHostKeys) chỉ mới bằng lần chạy sshtrust gần nhất; ssh thuần không tự làm mới nó.\n")
	}
	for _, s := range p.Servers {
		if err := ValidServer(s); err != nil {
			skipped = append(skipped, SkippedServer{Name: Clean(s.Name), Reason: err.Error()})
			continue
		}
		accounts := UsableAccounts(s, p.Now)
		if len(accounts) == 0 {
			skipped = append(skipped, SkippedServer{Name: s.Name, Reason: "không còn account nào dùng được"})
			continue
		}
		certs := make([]string, len(accounts))
		bad := false
		for i, a := range accounts {
			if certs[i], err = sshValue(ServerCertPath(p.Dir, s.Name, a.Account)); err != nil {
				bad = true
				break
			}
		}
		if bad {
			return "", nil, err
		}
		fmt.Fprintf(&b, "\nHost %s\n    HostName %s\n    Port %d\n", SSHAlias(s.Name), s.Hostname, s.Port)
		if len(accounts) == 1 {
			fmt.Fprintf(&b, "    User %s\n    CertificateFile %s\n", accounts[0].Account, certs[0])
		}
		fmt.Fprintf(&b, "    IdentityFile %s\n    IdentitiesOnly yes\n", key)
		if kh != "" {
			fmt.Fprintf(&b, "    UserKnownHostsFile %s\n", kh)
			if HostCertified(s.Hostname, p.CAHostPattern) {
				b.WriteString("    StrictHostKeyChecking yes\n")
			}
		}
		if rk != "" {
			fmt.Fprintf(&b, "    RevokedHostKeys %s\n", rk)
		}
		if len(accounts) > 1 {
			// One certificate per account; Match picks the right one from the
			// user given as `account@server` or -l, without offering the others.
			for i, a := range accounts {
				fmt.Fprintf(&b, "\nMatch originalhost %s user %s\n    CertificateFile %s\n", SSHAlias(s.Name), a.Account, certs[i])
			}
		}
	}
	return b.String(), skipped, nil
}

// IncludeLine is the line to add to ~/.ssh/config for the generated file.
func IncludeLine(path string) (string, error) {
	v, err := sshValue(path)
	if err != nil {
		return "", err
	}
	return "Include " + v, nil
}
