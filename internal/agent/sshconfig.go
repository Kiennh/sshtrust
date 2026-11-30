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
	return RenderSSHConfigFleet([]SSHConfigGroup{{Params: p}})
}

// SSHConfigGroup is the part of ssh_config that belongs to one CA. Label, when
// set, is written as a comment above the group's Host blocks (the CA's profile
// name); every group keeps its own identity files, known_hosts and KRL.
type SSHConfigGroup struct {
	Label  string
	Params SSHConfigParams
}

// RenderSSHConfigFleet renders one ssh_config for several CAs: the header once,
// then each group's blocks in order. With a single group without Label the
// output is exactly RenderSSHConfig's. Servers are rendered as RenderSSHConfig
// documents; the caller removes the servers that must not get a Host block
// (for instance a name shared by two CAs).
func RenderSSHConfigFleet(groups []SSHConfigGroup) (string, []SkippedServer, error) {
	var b strings.Builder
	var skipped []SkippedServer
	anyKRL := false
	for _, g := range groups {
		if g.Params.RevokedHostKeys != "" {
			anyKRL = true
		}
	}
	b.WriteString("# Tạo bởi `sshtrust sync-config` — đừng sửa tay, lệnh sẽ ghi đè file này.\n")
	b.WriteString("# Chứng chỉ hết hạn thì chạy `sshtrust cert -s <server>` (hoặc dùng `sshtrust ssh <server>`).\n")
	if anyKRL {
		// ssh alone (not through sshtrust) reads the KRL file as it was last
		// written; only a sshtrust run (ssh, cert, sync-config, __refresh) updates it.
		b.WriteString("# KRL của Host CA (RevokedHostKeys) chỉ mới bằng lần chạy sshtrust gần nhất; ssh thuần không tự làm mới nó.\n")
	}
	for _, g := range groups {
		if g.Label != "" {
			fmt.Fprintf(&b, "\n# CA %s\n", Clean(g.Label))
		}
		if err := renderGroup(&b, g.Params, &skipped); err != nil {
			return "", nil, err
		}
	}
	return b.String(), skipped, nil
}

// renderGroup writes the Host blocks of one CA (the body of RenderSSHConfig).
func renderGroup(b *strings.Builder, p SSHConfigParams, skipped *[]SkippedServer) error {
	key, err := sshValue(p.KeyPath)
	if err != nil {
		return err
	}
	kh := ""
	if p.KnownHosts != "" {
		if kh, err = sshValue(p.KnownHosts); err != nil {
			return err
		}
	}
	rk := ""
	if p.RevokedHostKeys != "" {
		if rk, err = sshValue(p.RevokedHostKeys); err != nil {
			return err
		}
	}
	for _, s := range p.Servers {
		if err := ValidServer(s); err != nil {
			*skipped = append(*skipped, SkippedServer{Name: Clean(s.Name), Reason: err.Error()})
			continue
		}
		accounts := UsableAccounts(s, p.Now)
		if len(accounts) == 0 {
			*skipped = append(*skipped, SkippedServer{Name: s.Name, Reason: "không còn account nào dùng được"})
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
			return err
		}
		fmt.Fprintf(b, "\nHost %s\n    HostName %s\n    Port %d\n", SSHAlias(s.Name), ConnectHost(s), s.Port)
		if s.Address != "" {
			// Host certificates and known_hosts use the hostname, not the address.
			fmt.Fprintf(b, "    HostKeyAlias %s\n", s.Hostname)
		}
		if len(accounts) == 1 {
			fmt.Fprintf(b, "    User %s\n    CertificateFile %s\n", accounts[0].Account, certs[0])
		}
		fmt.Fprintf(b, "    IdentityFile %s\n    IdentitiesOnly yes\n", key)
		if kh != "" {
			// Same split as SSHArgs: a certified host is verified by sshtrust's file
			// alone; any other host keeps ~/.ssh/known_hosts first (TOFU).
			if HostCertified(s.Hostname, p.CAHostPattern) {
				fmt.Fprintf(b, "    UserKnownHostsFile %s\n    GlobalKnownHostsFile none\n    StrictHostKeyChecking yes\n", kh)
			} else {
				fmt.Fprintf(b, "    UserKnownHostsFile ~/.ssh/known_hosts %s\n", kh)
			}
		}
		if rk != "" {
			fmt.Fprintf(b, "    RevokedHostKeys %s\n", rk)
		}
		if len(accounts) > 1 {
			// One certificate per account; Match picks the right one from the
			// user given as `account@server` or -l, without offering the others.
			for i, a := range accounts {
				fmt.Fprintf(b, "\nMatch originalhost %s user %s\n    CertificateFile %s\n", SSHAlias(s.Name), a.Account, certs[i])
			}
		}
	}
	return nil
}

// IncludeLine is the line to add to ~/.ssh/config for the generated file.
func IncludeLine(path string) (string, error) {
	v, err := sshValue(path)
	if err != nil {
		return "", err
	}
	return "Include " + v, nil
}
