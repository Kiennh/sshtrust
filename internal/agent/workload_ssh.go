package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// WorkloadSSHRun describes one `sshtrust workload ssh`. The key is in memory;
// the certificate and known_hosts are written into a directory that only this
// process reads, and that directory is removed when ssh has ended.
type WorkloadSSHRun struct {
	Access  string // entry name (WorkloadNameRe)
	Server  string // server the entry covers: the certificate's principal is <Server>:<Account>
	Account string // login account of the entry (the CA checks it against the entry)
	Host    string // host to connect to (DNS name)
	Port    int
	TTY     bool // request a pty (-t) instead of none (-T)
	// RevokedHostKeys is the Host CA KRL of the profile (empty: none is
	// available), passed as -o RevokedHostKeys= as the user's ssh path does.
	RevokedHostKeys string
	Command         []string
	SSHPath         string
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
}

// WorkloadSSHResult is what one run did: the certificate that was used and ssh's
// own exit status (0 on success).
type WorkloadSSHResult struct {
	SSHExit int
	Cert    *WorkloadCertificate
}

var (
	workloadHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	workloadNameRe = api.WorkloadNameRe
)

// WorkloadSSHSupported is false where the ssh run cannot be served: the agent
// that holds the key is an in-process unix socket, which only the unix builds
// run (sessh_windows.go refuses).
func WorkloadSSHSupported() bool { return runtime.GOOS != "windows" }

// RunWorkloadSSH signs a fresh key for run.Access and connects with ssh. Host
// trust comes only from the Host CA that the CA returned with the certificate
// (known_hosts with @cert-authority, StrictHostKeyChecking=yes); the agent is not
// forwarded and nothing can prompt (BatchMode=yes). now sets the proof timestamp.
func RunWorkloadSSH(ctx context.Context, ca *CAClient, token string, run WorkloadSSHRun, now time.Time) (WorkloadSSHResult, error) {
	var res WorkloadSSHResult
	if !WorkloadSSHSupported() {
		return res, workloadErr(WorkloadFailed, "wl.err.ssh_unsupported")
	}
	if err := validateWorkloadSSHRun(run); err != nil {
		return res, err
	}
	key, err := NewWorkloadKey()
	if err != nil {
		return res, err
	}
	wc, err := ca.WorkloadSign(ctx, token, key, run.Access, []string{run.Server}, now)
	if err != nil {
		return res, err
	}
	res.Cert = wc
	if wc.HostCA == "" {
		return res, workloadErr(WorkloadFailed, "wl.err.hostca_missing")
	}
	hostLine, err := workloadKnownHostsLine(run.Host, run.Port, wc.HostCA)
	if err != nil {
		return res, err
	}
	dir, err := os.MkdirTemp("", "sshtrust-wl-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return res, err
	}
	sshRes, err := RunSSHWithSEAgent(SEAgentRun{
		SSHPath: run.SSHPath,
		Cert:    wc.Cert,
		Signer:  key.signer,
		Stdin:   run.Stdin,
		Stdout:  run.Stdout,
		Stderr:  run.Stderr,
		BuildArgs: func(sock string) ([]string, error) {
			certFile := filepath.Join(dir, "cert.pub")
			khFile := filepath.Join(dir, "known_hosts")
			cfgFile := filepath.Join(dir, "config")
			if err := os.WriteFile(certFile, ssh.MarshalAuthorizedKey(wc.Cert), 0o600); err != nil {
				return nil, err
			}
			if err := os.WriteFile(khFile, []byte(hostLine), 0o600); err != nil {
				return nil, err
			}
			if err := os.WriteFile(cfgFile, nil, 0o600); err != nil {
				return nil, err
			}
			return workloadSSHArgs(workloadSSHArgsParams{
				ConfigFile: cfgFile, KnownHosts: khFile, CertFile: certFile, AgentSock: sock,
				Host: run.Host, Port: run.Port, Account: run.Account, TTY: run.TTY, Command: run.Command,
				RevokedHostKeys: run.RevokedHostKeys,
			})
		},
	})
	res.SSHExit = sshRes
	return res, err
}

func validateWorkloadSSHRun(run WorkloadSSHRun) error {
	if !workloadNameRe.MatchString(run.Access) {
		return workloadErr(WorkloadUsage, "wl.err.bad_access_name", Clean(run.Access))
	}
	if !api.ServerNameRe.MatchString(run.Server) {
		return workloadErr(WorkloadUsage, "wl.err.bad_server_name", Clean(run.Server))
	}
	if !workloadHostRe.MatchString(run.Host) || strings.HasPrefix(run.Host, "-") {
		return workloadErr(WorkloadUsage, "wl.err.bad_host", Clean(run.Host))
	}
	if !api.AccountRe.MatchString(run.Account) {
		return workloadErr(WorkloadUsage, "wl.err.bad_account", Clean(run.Account))
	}
	if run.Port < 1 || run.Port > 65535 {
		return workloadErr(WorkloadUsage, "wl.err.bad_port", strconv.Itoa(run.Port))
	}
	return nil
}

// workloadKnownHostsLine is "@cert-authority <pattern> <host CA>" for the one host
// the run connects to. The Host CA is validated and written normalized, so a
// value with a newline or extra fields cannot add lines of its own.
func workloadKnownHostsLine(host string, port int, hostCA string) (string, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostCA))
	if err != nil {
		return "", workloadErr(WorkloadFailed, "wl.err.hostca_invalid")
	}
	if _, isCert := pk.(*ssh.Certificate); isCert {
		return "", workloadErr(WorkloadFailed, "wl.err.hostca_invalid")
	}
	pattern := host
	if port != 22 {
		pattern = "[" + host + "]:" + strconv.Itoa(port)
	}
	return "@cert-authority " + pattern + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + "\n", nil
}

type workloadSSHArgsParams struct {
	ConfigFile, KnownHosts, CertFile, AgentSock string
	RevokedHostKeys                             string
	Host, Account                               string
	Port                                        int
	TTY                                         bool
	Command                                     []string
}

// workloadSSHArgs is the ssh command line of a workload run. Options come before
// the destination; ssh keeps the first value of an option, so these win over any
// system configuration. -F points at an empty file: the user's own ssh_config
// (ProxyCommand, LocalCommand, Include, ForwardAgent) does not apply to a job.
// The destination follows "--", so it can never be read as an option.
func workloadSSHArgs(p workloadSSHArgsParams) ([]string, error) {
	if !workloadHostRe.MatchString(p.Host) || strings.HasPrefix(p.Host, "-") {
		return nil, workloadErr(WorkloadUsage, "wl.err.bad_host", Clean(p.Host))
	}
	if !api.AccountRe.MatchString(p.Account) {
		return nil, workloadErr(WorkloadUsage, "wl.err.bad_account", Clean(p.Account))
	}
	vals := map[string]string{}
	for k, v := range map[string]string{
		"config": p.ConfigFile, "kh": p.KnownHosts, "cert": p.CertFile, "agent": p.AgentSock,
	} {
		q, err := sshValue(v)
		if err != nil {
			return nil, err
		}
		vals[k] = q
	}
	args := []string{
		"-F", p.ConfigFile,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + vals["kh"],
		"-o", "GlobalKnownHostsFile=none",
		"-o", "IdentityAgent=" + vals["agent"],
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile=" + vals["cert"],
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ProxyCommand=none",
		"-o", "ProxyJump=none",
		"-o", "LocalCommand=none",
		"-o", "PermitLocalCommand=no",
	}
	if p.RevokedHostKeys != "" {
		krl, err := sshValue(p.RevokedHostKeys)
		if err != nil {
			return nil, err
		}
		args = append(args, "-o", "RevokedHostKeys="+krl)
	}
	if p.TTY {
		args = append(args, "-t")
	} else {
		args = append(args, "-T")
	}
	args = append(args, "-p", strconv.Itoa(p.Port), "-l", p.Account, "--", p.Host)
	args = append(args, p.Command...)
	return args, nil
}
