package agent

import (
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestWorkloadSSHArgsAreHardened(t *testing.T) {
	args, err := workloadSSHArgs(workloadSSHArgsParams{
		ConfigFile: "/tmp/w/config", KnownHosts: "/tmp/w/known_hosts", CertFile: "/tmp/w/cert.pub",
		AgentSock: "/tmp/w/a", Host: "web-stg-1.internal", Port: 2222, Account: "deploy",
		Command: []string{"web", "v1.2.3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := " " + strings.Join(args, " ") + " "
	for _, want := range []string{
		" -F /tmp/w/config ", " BatchMode=yes ", " StrictHostKeyChecking=yes ", " ForwardAgent=no ",
		" IdentitiesOnly=yes ", " GlobalKnownHostsFile=none ", " -T ", " -p 2222 ", " -l deploy ",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args lack %q: %v", want, args)
		}
	}
	if strings.Contains(joined, "ForwardAgent=yes") || strings.Contains(joined, "StrictHostKeyChecking=no") {
		t.Fatalf("unsafe option present: %v", args)
	}
	// The destination comes after "--", and the remote command after the destination.
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
		}
	}
	if sep < 0 || sep+2 >= len(args) || args[sep+1] != "web-stg-1.internal" || args[sep+2] != "web" {
		t.Fatalf("destination/command not after --: %v", args)
	}
}

func TestWorkloadSSHArgsRefuseUnsafeValues(t *testing.T) {
	base := workloadSSHArgsParams{ConfigFile: "/c", KnownHosts: "/k", CertFile: "/cert", AgentSock: "/a",
		Host: "web-stg-1", Port: 22, Account: "deploy"}
	cases := map[string]func(p *workloadSSHArgsParams){
		"option-like host":  func(p *workloadSSHArgsParams) { p.Host = "-oProxyCommand=evil" },
		"host with space":   func(p *workloadSSHArgsParams) { p.Host = "a b" },
		"account uppercase": func(p *workloadSSHArgsParams) { p.Account = "Deploy" },
		"quote in path":     func(p *workloadSSHArgsParams) { p.AgentSock = `/tmp/"x` },
		"dollar in path":    func(p *workloadSSHArgsParams) { p.KnownHosts = "/tmp/$HOME/kh" },
	}
	for name, mutate := range cases {
		p := base
		mutate(&p)
		if _, err := workloadSSHArgs(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestWorkloadKnownHostsLine(t *testing.T) {
	hostCA := string(ssh.MarshalAuthorizedKey(wlSigner(t).PublicKey()))
	line, err := workloadKnownHostsLine("web-stg-1.internal", 22, hostCA)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "@cert-authority web-stg-1.internal ecdsa-sha2-nistp256 ") {
		t.Fatalf("line = %q", line)
	}
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		t.Fatalf("line must be exactly one line: %q", line)
	}

	line, err = workloadKnownHostsLine("web-stg-1", 2222, hostCA+"\n@revoked * "+strings.Fields(hostCA)[1]+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "@cert-authority [web-stg-1]:2222 ") || strings.Count(line, "\n") != 1 || strings.Contains(line, "@revoked") {
		t.Fatalf("injected line accepted: %q", line)
	}

	// A certificate is not a Host CA.
	cert := &ssh.Certificate{Key: wlSigner(t).PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"web-stg-1"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, wlSigner(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := workloadKnownHostsLine("web-stg-1", 22, string(ssh.MarshalAuthorizedKey(cert))); err == nil {
		t.Fatal("certificate accepted as Host CA")
	}
	if _, err := workloadKnownHostsLine("web-stg-1", 22, "not a key"); err == nil {
		t.Fatal("garbage accepted as Host CA")
	}
}

func TestRunWorkloadSSHUsesOnlyTheHostCAAndReportsExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the ssh run uses a unix agent socket and a shell test program")
	}
	dir := t.TempDir()
	argsOut := filepath.Join(dir, "args")
	prog := filepath.Join(dir, "fake-ssh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$SSHTRUST_TEST_ARGS\"\nexit \"${SSHTRUST_TEST_EXIT:-0}\"\n"
	if err := os.WriteFile(prog, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHTRUST_TEST_ARGS", argsOut)
	_, cli := newWLFakeCA(t, "good-token")

	run := WorkloadSSHRun{
		Access: "web-deploy-staging", Server: "web-stg-1", Account: "deploy", Host: "web-stg-1.internal",
		Port: 22, Command: []string{"web", "v1.2.3"}, SSHPath: prog, Stdin: strings.NewReader(""),
		Stdout: io.Discard, Stderr: io.Discard,
	}
	res, err := RunWorkloadSSH(context.Background(), cli, "good-token", run, time.Now())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.SSHExit != 0 || res.Cert == nil || !strings.HasPrefix(res.Cert.KeyID, "wl-web-deploy@") {
		t.Fatalf("result = %+v", res)
	}
	raw, err := os.ReadFile(argsOut)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	joined := strings.Join(args, " ")
	for _, want := range []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "IdentityAgent="} {
		if !strings.Contains(joined, want) {
			t.Errorf("ssh args lack %s: %v", want, args)
		}
	}
	if !strings.Contains(joined, "UserKnownHostsFile=") || strings.Contains(joined, "~/.ssh") {
		t.Fatalf("known_hosts not the run's own file: %v", args)
	}

	// A non-zero ssh status is reported, not turned into a Go error.
	t.Setenv("SSHTRUST_TEST_EXIT", "255")
	res, err = RunWorkloadSSH(context.Background(), cli, "good-token", run, time.Now())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.SSHExit != 255 {
		t.Fatalf("ssh exit = %d, want 255", res.SSHExit)
	}
}

func TestRunWorkloadSSHRefusesBadInputBeforeSigning(t *testing.T) {
	fake, cli := newWLFakeCA(t, "good-token")
	signed := false
	fake.onSign = func(w http.ResponseWriter, r *http.Request) { signed = true }
	_, err := RunWorkloadSSH(context.Background(), cli, "good-token", WorkloadSSHRun{
		Access: "web-deploy-staging", Server: "web-stg-1", Account: "deploy", Host: "-oEvil", Port: 22,
	}, time.Now())
	if err == nil || signed {
		t.Fatalf("bad host reached the CA: err=%v signed=%v", err, signed)
	}
}

func TestWorkloadSSHArgsPassTheHostKRL(t *testing.T) {
	base := workloadSSHArgsParams{ConfigFile: "/c", KnownHosts: "/k", CertFile: "/cert", AgentSock: "/a",
		Host: "web-stg-1", Port: 22, Account: "deploy"}
	args, err := workloadSSHArgs(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), "RevokedHostKeys") {
		t.Fatalf("no KRL given, but RevokedHostKeys set: %v", args)
	}
	base.RevokedHostKeys = "/home/ci/krl"
	args, err = workloadSSHArgs(base)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range args {
		if args[i] == "-o" && i+1 < len(args) && args[i+1] == "RevokedHostKeys=/home/ci/krl" {
			found = true
		}
	}
	if !found {
		t.Fatalf("KRL not passed: %v", args)
	}
}
