package agent

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// errNoAgent means there is no ssh-agent endpoint to talk to; InstallCert
// treats it (like any dial failure) as "cert written to disk, not loaded".
var errNoAgent = errors.New("no ssh-agent available")

// WindowsDefaultAgentPipe is the named pipe served by the OpenSSH for Windows
// ssh-agent service.
const WindowsDefaultAgentPipe = `\\.\pipe\openssh-ssh-agent`

// agentTarget decides how to reach the agent from SSH_AUTH_SOCK. It is pure
// (no OS calls) so the Windows rules can be unit-tested on every platform.
//
//   - a value starting with `\\.\pipe\` is a Windows named pipe;
//   - an empty value means the OpenSSH for Windows default pipe when onWindows,
//     and "no agent" elsewhere;
//   - anything else is a unix socket path (also valid on Windows 10+).
func agentTarget(sock string, onWindows bool) (network, addr string, err error) {
	switch {
	case strings.HasPrefix(strings.ToLower(sock), `\\.\pipe\`):
		return "pipe", sock, nil
	case sock == "" && onWindows:
		return "pipe", WindowsDefaultAgentPipe, nil
	case sock == "":
		return "", "", errNoAgent
	default:
		return "unix", sock, nil
	}
}

// ErrUntrustedAgent means the ssh-agent endpoint is served by a process that
// does not belong to the current user or to the genuine ssh-agent service (or
// that could not be verified: the check fails closed). Nothing is
// sent to it: the named-pipe namespace is machine-global, so on a shared
// Windows host (RDS, jump box) another user could create the pipe first and
// harvest the private key we would hand over.
var ErrUntrustedAgent = errors.New("ssh-agent is not owned by the current user")

// UntrustedAgentError carries the reason (in Vietnamese, user-facing).
type UntrustedAgentError struct{ Detail string }

func (e *UntrustedAgentError) Error() string {
	return "không xác minh được chủ sở hữu ssh-agent (" + e.Detail + "): không nạp khóa vào agent để tránh lộ khóa riêng"
}

func (e *UntrustedAgentError) Is(target error) bool { return target == ErrUntrustedAgent }

func untrusted(format string, a ...any) error {
	return &UntrustedAgentError{Detail: fmt.Sprintf(format, a...)}
}

// windowsLocalSystemSID owns the OpenSSH for Windows `ssh-agent` service.
const windowsLocalSystemSID = "S-1-5-18"

// agentOwnerAllowed is the acceptance rule for the owner of the process that
// serves the agent pipe: the current user, or LocalSystem. Pure (SID strings)
// so it is tested on every platform. An empty SID never matches.
func agentOwnerAllowed(ownerSID, userSID string) bool {
	if ownerSID == "" {
		return false
	}
	return strings.EqualFold(ownerSID, userSID) || strings.EqualFold(ownerSID, windowsLocalSystemSID)
}

// windowsAgentServiceName is the OpenSSH for Windows agent service.
const windowsAgentServiceName = "ssh-agent"

// agentServiceMatches decides whether the pipe server process is the genuine
// ssh-agent service, as reported by the Service Control Manager: the service
// must be running, its process must be the very process serving the pipe, and
// it must run as LocalSystem (only an administrator can register or reconfigure
// a service, so a standard user cannot satisfy this). Pure so it is tested on
// every platform; any unknown value fails closed.
func agentServiceMatches(running bool, servicePID, pipePID uint32, startName string) bool {
	return running && servicePID != 0 && servicePID == pipePID && strings.EqualFold(startName, "LocalSystem")
}

// startedBefore reports whether the pipe server process was created before we
// started dialing. A process created afterwards cannot be the one that accepted
// our connection: its PID was recycled from the real server, which exited.
func startedBefore(created, dialStart time.Time) bool {
	return !created.After(dialStart)
}

// UntrustedAgentHint is the Vietnamese guidance printed after an
// *UntrustedAgentError: how to use the certificate without the shared agent.
func UntrustedAgentHint(keyPath string) string {
	return "Không xác minh được chủ sở hữu của ssh-agent nên khóa riêng KHÔNG được nạp vào agent; chứng chỉ vẫn đã được ghi ra file.\n" +
		"  - Dùng trực tiếp: ssh -i " + keyPath + " user@host (ssh tự lấy " + keyPath + "-cert.pub nằm cạnh khóa).\n" +
		"  - Hoặc chạy ssh-agent dưới tài khoản của bạn, đặt SSH_AUTH_SOCK trỏ tới socket (hoặc pipe) của agent đó, rồi chạy lại `sshtrust cert`."
}
