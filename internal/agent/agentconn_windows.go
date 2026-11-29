//go:build windows

package agent

import (
	"context"
	"errors"
	"net"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const agentDialTimeout = 3 * time.Second

// dialAgent connects to the OpenSSH for Windows agent: the named pipe in
// SSH_AUTH_SOCK, or the default pipe. A unix socket in SSH_AUTH_SOCK is refused
// as untrusted (R4-02). A named pipe is only returned after verifyPipeServer
// accepted its server process.
func dialAgent(sock string) (net.Conn, error) {
	network, addr, err := agentTarget(sock, true)
	if err != nil {
		return nil, err
	}
	if network != "pipe" {
		// A unix socket has no owner check here: its file can be created by any
		// user who can write the directory it lies in (a shared temp dir), so
		// nothing is sent to it. Only the named pipe, verified below, is used
		// (R4-02).
		return nil, untrusted("SSH_AUTH_SOCK %q là unix socket; trên Windows chỉ dùng named pipe đã kiểm chủ sở hữu", addr)
	}
	dialStart := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), agentDialTimeout)
	defer cancel()
	// Anonymous impersonation: whoever serves the pipe cannot act as us.
	conn, err := winio.DialPipeAccessImpLevel(ctx, addr, windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelAnonymous)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, winio.ErrTimeout
		}
		return nil, err
	}
	if err := verifyPipeServer(conn, dialStart); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// verifyPipeServer accepts the pipe only when its server process (created
// before dialStart, so not a recycled PID) is owned by the current user or
// LocalSystem (see agentOwnerAllowed), or is the genuine ssh-agent service as
// reported by the SCM. It fails closed: anything it cannot establish, including
// a refused OpenProcessToken, is an *UntrustedAgentError.
func verifyPipeServer(conn net.Conn, dialStart time.Time) error {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return untrusted("không lấy được handle của pipe")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(fd.Fd()), &pid); err != nil {
		return untrusted("không xác định được tiến trình phục vụ pipe: %v", err)
	}
	userSID, err := currentUserSID()
	if err != nil {
		return untrusted("không đọc được SID của bạn: %v", err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return untrusted("không mở được tiến trình %d: %v", pid, err)
	}
	defer windows.CloseHandle(h)

	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return untrusted("không đọc được thời điểm tạo tiến trình %d: %v", pid, err)
	}
	if !startedBefore(time.Unix(0, created.Nanoseconds()), dialStart) {
		return untrusted("tiến trình %d được tạo sau khi bắt đầu kết nối (PID bị tái sử dụng)", pid)
	}

	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		// A standard user cannot open the token of the SYSTEM-owned ssh-agent
		// service: accept it only if the SCM says this process is that service.
		// Do NOT infer trust from the image path or session: other users can run
		// the stock binary in session 0 too.
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) && isSSHAgentService(pid) {
			return nil
		}
		return untrusted("không đọc được chủ sở hữu tiến trình %d: %v", pid, err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return untrusted("không đọc được chủ tiến trình %d: %v", pid, err)
	}
	owner := tu.User.Sid.String()
	if agentOwnerAllowed(owner, userSID) {
		return nil
	}
	return untrusted("tiến trình %d thuộc SID %s", pid, owner)
}

func currentUserSID() (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

// isSSHAgentService asks the SCM whether pipePID is the process of the running
// "ssh-agent" service configured to run as LocalSystem (agentServiceMatches).
// Needs only SC_MANAGER_CONNECT + SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG,
// which standard users have on the default service DACL. Any error means false.
func isSSHAgentService(pipePID uint32) bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name, err := windows.UTF16PtrFromString(windowsAgentServiceName)
	if err != nil {
		return false
	}
	svc, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(svc)

	var st windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(svc, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &needed); err != nil {
		return false
	}

	// QUERY_SERVICE_CONFIG is variable length: grow the buffer as mgr.Service.Config does.
	size := uint32(1024)
	var startName string
	for {
		buf := make([]byte, size)
		cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
		err := windows.QueryServiceConfig(svc, cfg, size, &needed)
		if err == nil {
			startName = windows.UTF16PtrToString(cfg.ServiceStartName)
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || needed <= size {
			return false
		}
		size = needed
	}
	return agentServiceMatches(st.CurrentState == windows.SERVICE_RUNNING, st.ProcessId, pipePID, startName)
}
