package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// MinCertLife is how much validity a certificate must have left to be reused
// for a new connection (a handshake must not race the expiry).
const MinCertLife = 3 * time.Minute

// ---- per-(server, account) certificate files ----

// ServerCertPath is where the certificate for `<server>:<account>` is kept.
// Server names cannot contain "__" or '/', so the name is unambiguous and
// cannot escape the directory (api.ServerNameRe / api.AccountRe are enforced
// by callers via ValidServer and StoreServerCerts).
func ServerCertPath(dir, server, account string) string {
	return filepath.Join(dir, "certs", server+"__"+account+"-cert.pub")
}

// StoreServerCerts writes cert for every `<server>:<account>` principal it
// carries (a cert issued for several principals is valid for each, so one copy
// per principal is fine). Principals that do not look like server principals
// are ignored.
func StoreServerCerts(dir string, cert *ssh.Certificate) error {
	data := ssh.MarshalAuthorizedKey(cert)
	for _, p := range cert.ValidPrincipals {
		srv, acc, ok := strings.Cut(p, api.PrincipalSeparator)
		if !ok || !api.ServerNameRe.MatchString(srv) || !api.AccountRe.MatchString(acc) {
			continue
		}
		if err := WriteFileAtomic(ServerCertPath(dir, srv, acc), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ReadCert parses a *-cert.pub file.
func ReadCert(path string) (*ssh.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, err
	}
	c, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("không phải chứng chỉ SSH")
	}
	return c, nil
}

// CertCovers reports whether cert can be used right now to log in with
// principal: it is a user cert for pub (the current key), it names principal,
// it is already valid and has at least minLeft of validity left.
func CertCovers(cert *ssh.Certificate, pub ssh.PublicKey, principal string, now time.Time, minLeft time.Duration) bool {
	if cert == nil || cert.CertType != ssh.UserCert {
		return false
	}
	if pub != nil && string(cert.Key.Marshal()) != string(pub.Marshal()) {
		return false
	}
	if now.Before(time.Unix(int64(cert.ValidAfter), 0)) {
		return false
	}
	if cert.ValidBefore != ssh.CertTimeInfinity && time.Unix(int64(cert.ValidBefore), 0).Sub(now) < minLeft {
		return false
	}
	for _, p := range cert.ValidPrincipals {
		if p == principal {
			return true
		}
	}
	return false
}

// ---- building the ssh command line ----

// SSHParams describes one connection. Everything is passed to ssh as separate
// argv entries (never through a shell), but ssh itself also parses option
// values, so every field is validated first.
type SSHParams struct {
	Server     api.MyServer
	Account    string
	KeyPath    string // private key (IdentityFile); unused with AgentSock
	CertPath   string // certificate for <server>:<account>
	AgentSock  string // set for Secure Enclave keys: socket of the in-process agent (IdentityAgent)
	KnownHosts string // sshtrust known_hosts (host CA); empty = not configured
	// CAHostPattern is the host_pattern the CA published (empty = none). Hosts it
	// matches are certified by the host CA, so with KnownHosts they get
	// StrictHostKeyChecking=yes; other hosts keep the normal known_hosts flow.
	CAHostPattern string
	// RevokedHostKeys is a KRL file of the Host CA (docs/vi/dev/keys.md mục 9), passed
	// as -o RevokedHostKeys=; empty = none is available.
	RevokedHostKeys string
	Extra           []string
}

// sshValueOptions are the ssh(1) options that take a separate value argument
// (from the getopt string in ssh.c).
const sshValueOptions = "bcegilmopwBDEFIJLOPQRSW"

// SplitSSHArgs splits the user's extra arguments (those after `--`) into ssh
// options and a remote command, so options can be placed before the
// destination and the command after it: `-v -L 1:h:2 uptime` becomes options
// [-v -L 1:h:2] and command [uptime]. A literal `--` also ends the options.
func SplitSSHArgs(extra []string) (opts, cmd []string) {
	i := 0
	for i < len(extra) {
		a := extra[i]
		if a == "--" {
			i++
			break
		}
		if len(a) < 2 || a[0] != '-' {
			break
		}
		opts = append(opts, a)
		i++
		// "-L" alone takes the next argument; "-L8080:x:y" and flag clusters
		// like "-vN" do not. A cluster ends at its first value option letter.
		for j := 1; j < len(a); j++ {
			if strings.IndexByte(sshValueOptions, a[j]) >= 0 {
				if j == len(a)-1 && i < len(extra) {
					opts = append(opts, extra[i])
					i++
				}
				break
			}
		}
	}
	if i >= len(extra) {
		return opts, nil
	}
	return opts, extra[i:]
}

// sshValue quotes a path for use inside `-o Key=value`: ssh_config tokenizing
// splits on spaces, and '%' starts a token expansion. '$' is refused: OpenSSH
// 8.4 and later expand ${VAR} in UserKnownHostsFile, RevokedHostKeys,
// IdentityFile, CertificateFile and IdentityAgent, so a path with '$' would not
// name the file sshtrust wrote.
func sshValue(p string) (string, error) {
	if runtime.GOOS == "windows" {
		p = filepath.ToSlash(p)
	}
	for _, r := range p {
		if r == '"' || r == '$' || unicode.IsControl(r) {
			return "", fmt.Errorf("đường dẫn chứa ký tự không an toàn (\", $ hoặc ký tự điều khiển): %q", p)
		}
	}
	p = strings.ReplaceAll(p, "%", "%%")
	if strings.ContainsAny(p, " \t") {
		p = `"` + p + `"`
	}
	return p, nil
}

// SSHArgs builds the argument vector (without the program name):
//
//	-p PORT -l ACCOUNT -o IdentitiesOnly=yes -o IdentityFile=K -o CertificateFile=C
//	certified host (HostCertified):     -o UserKnownHostsFile=K -o GlobalKnownHostsFile=none -o StrictHostKeyChecking=yes
//	other host (K given):               -o UserKnownHostsFile=~/.ssh/known_hosts K
//	[-o RevokedHostKeys=R]
//	[-o HostKeyAlias=HOSTNAME]
//	<ssh options> -- HOSTNAME|ADDRESS [remote command]
//
// The destination is the server's address when the CA gave one (then
// HostKeyAlias carries the hostname, for host certificate and known_hosts
// checks); otherwise it is the hostname.
//
// With AgentSock (Secure Enclave key) there is no private key file and no
// CertificateFile: the options are
//
//	-o IdentityAgent=SOCK -o ForwardAgent=no -o IdentitiesOnly=yes -o IdentityFile=C
//
// where C is the certificate file itself. ssh then matches the agent's key by
// the certificate blob (verified against OpenSSH 10.3 + sshd; the
// IdentityFile=<.pub> + CertificateFile form makes ssh ask for a private key
// file). The agent options come first: ssh keeps the first value of an option,
// so they win over ~/.ssh/config; the agent is never forwarded because it
// signs with a key that needs the user's presence.
func SSHArgs(p SSHParams) ([]string, error) {
	if err := ValidServer(p.Server); err != nil {
		return nil, err
	}
	if !api.AccountRe.MatchString(p.Account) {
		return nil, fmt.Errorf("account không hợp lệ: %q", Clean(p.Account))
	}
	cert, err := sshValue(p.CertPath)
	if err != nil {
		return nil, err
	}
	args := []string{
		"-p", fmt.Sprint(p.Server.Port),
		"-l", p.Account,
	}
	if p.AgentSock != "" {
		sock, err := sshValue(p.AgentSock) // also refuses '$': ssh expands ${VAR}
		if err != nil {
			return nil, err
		}
		args = append(args, "-o", "IdentityAgent="+sock, "-o", "ForwardAgent=no",
			"-o", "IdentitiesOnly=yes", "-o", "IdentityFile="+cert)
	} else {
		key, err := sshValue(p.KeyPath)
		if err != nil {
			return nil, err
		}
		args = append(args,
			"-o", "IdentitiesOnly=yes",
			"-o", "IdentityFile="+key,
			"-o", "CertificateFile="+cert,
		)
	}
	if p.KnownHosts != "" {
		kh, err := sshValue(p.KnownHosts)
		if err != nil {
			return nil, err
		}
		if HostCertified(p.Server.Hostname, p.CAHostPattern) {
			// A certified host is verified by sshtrust's file ALONE: the Host CA
			// line. The user's ~/.ssh/known_hosts and the system-wide file are not
			// consulted, so a plain host key there (learned before the host was
			// certified) cannot stand in for an expired or wrong certificate, and a
			// user's @cert-authority cannot add another CA for it. Strict checking
			// refuses an unknown key instead of learning it. Being first on the
			// command line, these options win over ~/.ssh/config and over Extra.
			args = append(args, "-o", "UserKnownHostsFile="+kh,
				"-o", "GlobalKnownHostsFile=none",
				"-o", "StrictHostKeyChecking=yes")
		} else {
			// Not certified: ~/.ssh/known_hosts goes FIRST. OpenSSH writes a host
			// key it learns on first use (TOFU) into the first file of
			// UserKnownHostsFile only. With ours first, such a host would get its key
			// written into sshtrust's file, and that file would then be set aside as
			// foreign. Our file stays second: it is only read, for its @cert-authority
			// line, which cannot match this host.
			args = append(args, "-o", "UserKnownHostsFile=~/.ssh/known_hosts "+kh)
		}
	}
	if p.RevokedHostKeys != "" {
		rk, err := sshValue(p.RevokedHostKeys)
		if err != nil {
			return nil, err
		}
		args = append(args, "-o", "RevokedHostKeys="+rk)
	}
	dest := p.Server.Hostname
	if p.Server.Address != "" {
		// Connect to the address, but identify the host by its hostname: the
		// host certificate and known_hosts carry the hostname as principal.
		args = append(args, "-o", "HostKeyAlias="+p.Server.Hostname)
		dest = p.Server.Address
	}
	opts, cmd := SplitSSHArgs(p.Extra)
	args = append(args, opts...)
	args = append(args, "--", dest)
	return append(args, cmd...), nil
}

// HostCertified reports whether host matches the CA's host_pattern, i.e. the
// host CA is expected to certify it. The pattern uses known_hosts syntax:
// comma-separated patterns with * and ?, a leading ! excludes. An empty
// pattern certifies nothing. The port does not matter here: the known_hosts
// line written for the pattern also covers "[host]:port" (see
// knownHostsPattern), so a certified host on any port is verified by the Host
// CA and StrictHostKeyChecking=yes is correct for it.
func HostCertified(host, pattern string) bool {
	if host == "" || pattern == "" {
		return false
	}
	host = strings.ToLower(host)
	certified := false
	for _, p := range strings.Split(pattern, ",") {
		neg := strings.HasPrefix(p, "!")
		p = strings.ToLower(strings.TrimPrefix(p, "!"))
		if p == "" || !globMatch(p, host) {
			continue
		}
		if neg {
			return false
		}
		certified = true
	}
	return certified
}

// globMatch matches s against pat, where * matches any run and ? one byte.
// It runs in linear-ish time (no recursion, one backtrack point).
func globMatch(pat, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pat) && pat[p] == '*':
			star, mark = p, i
			p++
		case p < len(pat) && (pat[p] == '?' || pat[p] == s[i]):
			p++
			i++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// FindSSH locates the OpenSSH client or explains how to install it.
func FindSSH() (string, error) {
	path, err := exec.LookPath("ssh")
	if err == nil {
		return path, nil
	}
	var hint string
	switch runtime.GOOS {
	case "windows":
		hint = "Windows: bật tính năng \"OpenSSH Client\" (Settings > System > Optional features), hoặc chạy `winget install Microsoft.OpenSSH.Beta`, rồi mở lại terminal."
	case "darwin":
		hint = "macOS thường có sẵn /usr/bin/ssh — kiểm tra biến PATH."
	default:
		hint = "Cài gói OpenSSH client, ví dụ: `sudo apt install openssh-client`."
	}
	return "", fmt.Errorf("không tìm thấy lệnh `ssh` trong PATH.\n  %s", hint)
}

// DisplayCommand formats a command for humans (`--print`). It is only for
// display: the real execution never goes through a shell.
func DisplayCommand(prog string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	for _, a := range append([]string{prog}, args...) {
		parts = append(parts, displayQuote(a))
	}
	return strings.Join(parts, " ")
}

func displayQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=@%+,~", r))
	}) < 0 {
		return s
	}
	if runtime.GOOS == "windows" {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
