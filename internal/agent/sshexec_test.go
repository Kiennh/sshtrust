package agent

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

func goodServer() api.MyServer {
	return api.MyServer{Name: "sshd-1", Hostname: "host.example.com", Port: 2222, Env: "dev", Accounts: []api.MyAccount{acc("ubuntu")}}
}

func TestSSHArgsIsPlainArgv(t *testing.T) {
	args, err := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/h/.sshtrust/id_ecdsa",
		CertPath: "/h/.sshtrust/certs/sshd-1__ubuntu-cert.pub", KnownHosts: "/h/.sshtrust/known_hosts"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-p", "2222", "-l", "ubuntu",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityFile=/h/.sshtrust/id_ecdsa",
		"-o", "CertificateFile=/h/.sshtrust/certs/sshd-1__ubuntu-cert.pub",
		"-o", "UserKnownHostsFile=~/.ssh/known_hosts /h/.sshtrust/known_hosts",
		"--", "host.example.com"}
	if runtime.GOOS == "windows" {
		t.Skip("path separators differ")
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args =\n%q\nwant\n%q", args, want)
	}
}

func TestSSHArgsWithoutKnownHostsAndExtras(t *testing.T) {
	args, err := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/k", CertPath: "/c",
		Extra: []string{"-v", "-L", "8080:localhost:80", "uptime", "-p"}})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "UserKnownHostsFile") {
		t.Fatal("no known_hosts configured: no UserKnownHostsFile option")
	}
	// options before the destination, remote command after it
	i := indexOf(args, "--")
	if i < 0 || args[i+1] != "host.example.com" {
		t.Fatalf("destination must follow --: %q", args)
	}
	if !reflect.DeepEqual(args[i+2:], []string{"uptime", "-p"}) {
		t.Fatalf("remote command = %q", args[i+2:])
	}
	if !contains(args[:i], "-v") || !contains(args[:i], "8080:localhost:80") {
		t.Fatalf("ssh options must precede the destination: %q", args)
	}
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
func contains(s []string, v string) bool { return indexOf(s, v) >= 0 }

// Server data comes from the CA: nothing in it may turn into an extra ssh
// option or a shell fragment.
func TestSSHArgsRejectsHostileServerData(t *testing.T) {
	for _, mut := range []func(*api.MyServer){
		func(s *api.MyServer) { s.Hostname = "-oProxyCommand=touch /tmp/pwned" },
		func(s *api.MyServer) { s.Hostname = "host;rm -rf ~" },
		func(s *api.MyServer) { s.Hostname = "host$(id)" },
		func(s *api.MyServer) { s.Hostname = "a b" },
		func(s *api.MyServer) { s.Name = "x;id" },
	} {
		s := goodServer()
		mut(&s)
		if _, err := SSHArgs(SSHParams{Server: s, Account: "ubuntu", KeyPath: "/k", CertPath: "/c"}); err == nil {
			t.Errorf("hostile server %+v accepted", s)
		}
	}
	for _, acct := range []string{"-oProxyCommand=x", "a b", "root;id", "A", ""} {
		if _, err := SSHArgs(SSHParams{Server: goodServer(), Account: acct, KeyPath: "/k", CertPath: "/c"}); err == nil {
			t.Errorf("hostile account %q accepted", acct)
		}
	}
}

func TestSSHArgsQuotesPathsForSSHOptionParser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix paths")
	}
	args, err := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/home/Nguyen Van/.sshtrust/id_ecdsa", CertPath: "/c/100%/x"})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(args, `IdentityFile="/home/Nguyen Van/.sshtrust/id_ecdsa"`) {
		t.Fatalf("path with a space must be quoted for ssh -o: %q", args)
	}
	if !contains(args, "CertificateFile=/c/100%%/x") {
		t.Fatalf("%% must be escaped (ssh token expansion): %q", args)
	}
	if _, err := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/a\"b", CertPath: "/c"}); err == nil {
		t.Fatal("a quote in a path cannot be represented safely")
	}
	if _, err := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/a\nb", CertPath: "/c"}); err == nil {
		t.Fatal("a newline in a path must be rejected")
	}
}

func TestSplitSSHArgs(t *testing.T) {
	cases := []struct {
		in        []string
		opts, cmd []string
	}{
		{nil, nil, nil},
		{[]string{"uptime"}, nil, []string{"uptime"}},
		{[]string{"-v"}, []string{"-v"}, nil},
		{[]string{"-L", "1:h:2", "ls", "-la"}, []string{"-L", "1:h:2"}, []string{"ls", "-la"}},
		{[]string{"-L1:h:2", "-N"}, []string{"-L1:h:2", "-N"}, nil},
		{[]string{"-vN", "-o", "ForwardAgent=yes", "--", "-weird"}, []string{"-vN", "-o", "ForwardAgent=yes"}, []string{"-weird"}},
		{[]string{"-vL", "1:h:2", "cmd"}, []string{"-vL", "1:h:2"}, []string{"cmd"}}, // value option ends a cluster
		{[]string{"-J", "bastion", "-A"}, []string{"-J", "bastion", "-A"}, nil},
	}
	for _, c := range cases {
		o, m := SplitSSHArgs(c.in)
		if !reflect.DeepEqual(o, c.opts) || !reflect.DeepEqual(m, c.cmd) {
			t.Errorf("SplitSSHArgs(%q) = %q | %q, want %q | %q", c.in, o, m, c.opts, c.cmd)
		}
	}
}

func TestDisplayCommandQuoting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix quoting")
	}
	got := DisplayCommand("ssh", []string{"-o", "IdentityFile=\"/a b/k\"", "--", "h", "it's"})
	want := `ssh -o 'IdentityFile="/a b/k"' -- h 'it'\''s'`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func signedCert(t *testing.T, key ssh.PublicKey, principals []string, after, before time.Time) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "kien@dev", ValidPrincipals: principals,
		ValidAfter: uint64(after.Unix()), ValidBefore: uint64(before.Unix())}
	if err := c.SignCert(rand.Reader, p256(t)); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCertCovers(t *testing.T) {
	now := time.Now()
	user := p256(t).PublicKey()
	other := p256(t).PublicKey()
	good := signedCert(t, user, []string{"sshd-1:ubuntu", "legacy"}, now.Add(-time.Minute), now.Add(time.Hour))
	if !CertCovers(good, user, "sshd-1:ubuntu", now, MinCertLife) {
		t.Fatal("valid cert with the principal must be reused")
	}
	cases := map[string]struct {
		c   *ssh.Certificate
		pub ssh.PublicKey
		pr  string
	}{
		"other principal": {good, user, "sshd-1:root"},
		"prefix only":     {good, user, "sshd-1"},
		"other key":       {good, other, "sshd-1:ubuntu"},
		"expiring":        {signedCert(t, user, []string{"sshd-1:ubuntu"}, now.Add(-time.Hour), now.Add(time.Minute)), user, "sshd-1:ubuntu"},
		"expired":         {signedCert(t, user, []string{"sshd-1:ubuntu"}, now.Add(-2*time.Hour), now.Add(-time.Hour)), user, "sshd-1:ubuntu"},
		"not yet valid":   {signedCert(t, user, []string{"sshd-1:ubuntu"}, now.Add(time.Hour), now.Add(2*time.Hour)), user, "sshd-1:ubuntu"},
		"nil":             {nil, user, "sshd-1:ubuntu"},
	}
	for name, c := range cases {
		if CertCovers(c.c, c.pub, c.pr, now, MinCertLife) {
			t.Errorf("%s: must not be reused", name)
		}
	}
	host := signedCert(t, user, []string{"sshd-1:ubuntu"}, now.Add(-time.Minute), now.Add(time.Hour))
	host.CertType = ssh.HostCert
	if CertCovers(host, user, "sshd-1:ubuntu", now, MinCertLife) {
		t.Fatal("a host certificate is not a user certificate")
	}
}

func TestStoreServerCerts(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	c := signedCert(t, p256(t).PublicKey(), []string{"sshd-1:ubuntu", "sshd-1:root", "legacy-group", "../evil:x", "a:../b", "BAD:acct"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := StoreServerCerts(dir, c); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"ubuntu", "root"} {
		got, err := ReadCert(ServerCertPath(dir, "sshd-1", a))
		if err != nil || got.KeyId != c.KeyId {
			t.Fatalf("cert for %s: %v", a, err)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "certs"))
	if len(entries) != 2 {
		t.Fatalf("only valid server principals get a file, got %d entries", len(entries))
	}
	if _, err := os.Stat(filepath.Join(dir, "..", "evil__x-cert.pub")); err == nil {
		t.Fatal("path traversal via principal")
	}
}

func TestFindSSHErrorIsHelpful(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := FindSSH()
	if err == nil || !strings.Contains(err.Error(), "ssh") {
		t.Fatalf("expected a helpful error, got %v", err)
	}
	if runtime.GOOS == "windows" && !strings.Contains(err.Error(), "OpenSSH") {
		t.Fatalf("Windows hint should mention OpenSSH Client: %v", err)
	}
}

func TestSSHArgsAgentMode(t *testing.T) {
	args, err := SSHArgs(SSHParams{
		Server: goodServer(), Account: "ubuntu", KeyPath: "/s/unused", CertPath: "/s/certs/a-cert.pub",
		AgentSock: "/tmp/sshtrust-1/a", Extra: []string{"-v", "uptime"},
	})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	for _, want := range []string{"-o IdentityAgent=/tmp/sshtrust-1/a", "-o ForwardAgent=no", "-o IdentitiesOnly=yes",
		"-o IdentityFile=/s/certs/a-cert.pub", "-- host.example.com uptime"} {
		if !strings.Contains(line, want) {
			t.Errorf("args lack %q: %s", want, line)
		}
	}
	// ssh asks for a private key file when CertificateFile is combined with
	// IdentityFile=<.pub>; the working form has no CertificateFile and never
	// names the key file.
	for _, bad := range []string{"CertificateFile", "/s/unused"} {
		if strings.Contains(line, bad) {
			t.Errorf("agent args must not contain %q: %s", bad, line)
		}
	}
	// Agent options come before user-supplied ones: ssh keeps the first value.
	if strings.Index(line, "IdentityAgent") > strings.Index(line, "-v") {
		t.Errorf("agent options must precede user options: %s", line)
	}
	// Hostile socket paths are rejected like any other path; '$' because ssh
	// expands ${VAR} in IdentityAgent.
	for _, sock := range []string{"/tmp/a\"b", "/tmp/${HOME}/a", "/tmp/a\nb"} {
		if _, err := SSHArgs(SSHParams{Server: goodServer(), Account: "u", CertPath: "/c", AgentSock: sock}); err == nil {
			t.Errorf("socket path %q accepted", sock)
		}
	}
	// Without AgentSock nothing about agents is added (software keys unchanged).
	plain, _ := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/k", CertPath: "/c"})
	if strings.Contains(strings.Join(plain, " "), "IdentityAgent") || strings.Contains(strings.Join(plain, " "), "ForwardAgent") ||
		!strings.Contains(strings.Join(plain, " "), "CertificateFile=/c") {
		t.Errorf("software args changed: %v", plain)
	}
}

func TestHostCertified(t *testing.T) {
	cases := []struct {
		host, pattern string
		want          bool
	}{
		{"host.example.com", "*", true},
		{"host.example.com", "*.example.com", true},
		{"HOST.Example.COM", "*.example.com", true},
		{"host.example.com", "*.example.org", false},
		{"host.example.com", "host.example.com,10.0.0.1", true},
		{"10.0.0.1", "host.example.com,10.0.0.1", true},
		{"host.example.com", "*.example.com,!host.example.com", false},
		{"db.example.com", "*.example.com,!host.example.com", true},
		{"host.example.com", "[host.example.com]:2222", false},
		{"host.example.com", "", false},
		{"", "*", false},
		{"host.example.com", "h?st.example.com", true},
		{"host.example.com", "h?st.example.co", false},
		{"a.b.example.com", "*.example.com", true},
		{"example.com", "*.example.com", false},
	}
	for _, c := range cases {
		if got := HostCertified(c.host, c.pattern); got != c.want {
			t.Errorf("HostCertified(%q, %q) = %v, want %v", c.host, c.pattern, got, c.want)
		}
	}
}

// A host the CA certifies gets StrictHostKeyChecking=yes, placed before the
// extra options (ssh keeps the first value) and after our known_hosts file,
// which comes second in UserKnownHostsFile (after ~/.ssh/known_hosts).
func TestSSHArgsStrictForCertifiedHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("path separators differ")
	}
	p := SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/k", CertPath: "/c",
		KnownHosts: "/h/.sshtrust/known_hosts", CAHostPattern: "*.example.com",
		Extra: []string{"-o", "StrictHostKeyChecking=no"}}
	args, err := SSHArgs(p)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\x00")
	want := "-o\x00UserKnownHostsFile=/h/.sshtrust/known_hosts\x00-o\x00GlobalKnownHostsFile=none\x00-o\x00StrictHostKeyChecking=yes\x00-o\x00StrictHostKeyChecking=no"
	if !strings.Contains(joined, want) {
		t.Fatalf("args = %q", args)
	}
}

// A certified host is verified by sshtrust's known_hosts only. The user's
// ~/.ssh/known_hosts and the system file are switched off for it, so neither a
// plain key there nor a user's @cert-authority can stand in for the Host CA.
// Extra options cannot put them back: ssh keeps the first value.
func TestSSHArgsCertifiedHostUsesOnlyOurKnownHosts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("path separators differ")
	}
	extra := []string{"-o", "UserKnownHostsFile=/evil", "-o", "GlobalKnownHostsFile=/etc/ssh/ssh_known_hosts"}
	args, err := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/k", CertPath: "/c",
		KnownHosts: "/h x/.sshtrust/known_hosts", CAHostPattern: "*.example.com", Extra: extra})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\x00")
	// The sshtrust file comes first, with quoting, and the global file is off.
	want := "-o\x00UserKnownHostsFile=\"/h x/.sshtrust/known_hosts\"\x00-o\x00GlobalKnownHostsFile=none\x00-o\x00StrictHostKeyChecking=yes"
	if !strings.Contains(joined, want) {
		t.Fatalf("certified host args = %q", args)
	}
	if strings.Contains(joined, "~/.ssh/known_hosts") {
		t.Fatalf("certified host must not read ~/.ssh/known_hosts: %q", args)
	}
	// The first UserKnownHostsFile and GlobalKnownHostsFile are ours.
	for _, opt := range []string{"UserKnownHostsFile=", "GlobalKnownHostsFile="} {
		first := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-o" && strings.HasPrefix(args[i+1], opt) {
				first = args[i+1]
				break
			}
		}
		if first == "" || strings.Contains(first, "/evil") || strings.Contains(first, "/etc/ssh") {
			t.Errorf("first %s is %q: Extra must not win", opt, first)
		}
	}
}

// Without the host CA stored, or for a host the CA does not certify, nothing
// forces strict checking: those hosts keep the normal known_hosts flow.
func TestSSHArgsNoStrictWhenNotCertified(t *testing.T) {
	cases := map[string]SSHParams{
		"no known_hosts":     {CAHostPattern: "*"},
		"host not in CA set": {KnownHosts: "/h/kh", CAHostPattern: "*.other.org"},
		"no CA pattern":      {KnownHosts: "/h/kh"},
	}
	for name, p := range cases {
		p.Server, p.Account, p.KeyPath, p.CertPath = goodServer(), "ubuntu", "/k", "/c"
		args, err := SSHArgs(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(strings.Join(args, " "), "StrictHostKeyChecking") {
			t.Errorf("%s: unexpected strict option in %q", name, args)
		}
		if strings.Contains(strings.Join(args, " "), "GlobalKnownHostsFile") {
			t.Errorf("%s: a host outside the CA set must keep the system known_hosts: %q", name, args)
		}
	}
}

// For a host OUTSIDE the CA's host_pattern, ssh writes a key it learns on first
// use into the FIRST file of UserKnownHostsFile only. ~/.ssh/known_hosts must
// come first, so such a write never reaches sshtrust's file, which is read only
// for its @cert-authority line.
func TestSSHArgsUserKnownHostsFirstSoTOFUNeverWritesOurFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("path separators differ")
	}
	for _, kh := range []string{"/h/.sshtrust/known_hosts", "/h x/.sshtrust/known_hosts"} {
		for _, pat := range []string{"", "*.other.org"} {
			args, err := SSHArgs(SSHParams{Server: goodServer(), Account: "ubuntu", KeyPath: "/k", CertPath: "/c",
				KnownHosts: kh, CAHostPattern: pat})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for i, a := range args {
				if a == "-o" && i+1 < len(args) && strings.HasPrefix(args[i+1], "UserKnownHostsFile=") {
					got = append(got, args[i+1])
				}
			}
			if len(got) != 1 {
				t.Fatalf("kh=%q pattern=%q: UserKnownHostsFile options %v, want exactly one", kh, pat, got)
			}
			want := "UserKnownHostsFile=~/.ssh/known_hosts "
			if !strings.HasPrefix(got[0], want) {
				t.Fatalf("kh=%q pattern=%q: %q, want ~/.ssh/known_hosts first", kh, pat, got[0])
			}
			if v := strings.TrimPrefix(got[0], want); v != sshQuoteForTest(t, kh) {
				t.Errorf("kh=%q: sshtrust file is %q, want %q", kh, v, sshQuoteForTest(t, kh))
			}
		}
	}
}

// sshQuoteForTest is the value sshValue gives a path that is safe to use.
func sshQuoteForTest(t *testing.T, p string) string {
	t.Helper()
	v, err := sshValue(p)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
