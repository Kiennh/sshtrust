package agent

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// sshUserAuthRequest is SSH_MSG_USERAUTH_REQUEST (RFC 4252): the first byte
// after the session id in the data ssh asks an agent to sign.
const sshUserAuthRequest = 50

// seAgent is the ssh-agent that serves ONE certificate whose private key lives
// in the Secure Enclave. It lists exactly that certificate and signs only SSH
// userauth requests that present it (ssh is given the certificate file as its
// IdentityFile and matches the agent's key by the certificate blob); the user
// key is never used for anything else. Everything else (adding or removing
// keys, locking, extensions) is refused.
type seAgent struct {
	cert   *ssh.Certificate
	blob   []byte // cert.Marshal()
	signer ssh.Signer
}

var _ sshagent.ExtendedAgent = (*seAgent)(nil)

var errAgentRefused = errors.New("sshtrust-agent: thao tác không được hỗ trợ")

func newSEAgent(cert *ssh.Certificate, signer ssh.Signer) (*seAgent, error) {
	if cert == nil || signer == nil {
		return nil, errors.New("thiếu chứng chỉ hoặc khóa")
	}
	if cert.CertType != ssh.UserCert {
		return nil, errors.New("không phải chứng chỉ người dùng")
	}
	if !bytes.Equal(cert.Key.Marshal(), signer.PublicKey().Marshal()) {
		return nil, errors.New("chứng chỉ không thuộc khóa Secure Enclave này")
	}
	return &seAgent{cert: cert, blob: cert.Marshal(), signer: signer}, nil
}

func (a *seAgent) List() ([]*sshagent.Key, error) {
	return []*sshagent.Key{{Format: a.cert.Type(), Blob: a.blob, Comment: a.cert.KeyId}}, nil
}

func (a *seAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *seAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if key == nil || !bytes.Equal(key.Marshal(), a.blob) {
		return nil, errors.New("sshtrust-agent: khóa yêu cầu không phải chứng chỉ đang phục vụ")
	}
	if flags != 0 { // the RSA hash flags; this key is ECDSA
		return nil, fmt.Errorf("sshtrust-agent: cờ ký %d không áp dụng cho khóa ECDSA", flags)
	}
	if !isUserAuthFor(data, a.cert.Type(), a.blob) {
		return nil, errors.New("sshtrust-agent: chỉ ký yêu cầu xác thực SSH cho chứng chỉ này")
	}
	return a.signer.Sign(nil, data)
}

func (a *seAgent) Add(sshagent.AddedKey) error    { return errAgentRefused }
func (a *seAgent) Remove(ssh.PublicKey) error     { return errAgentRefused }
func (a *seAgent) RemoveAll() error               { return errAgentRefused }
func (a *seAgent) Lock([]byte) error              { return errAgentRefused }
func (a *seAgent) Unlock([]byte) error            { return errAgentRefused }
func (a *seAgent) Signers() ([]ssh.Signer, error) { return nil, errAgentRefused }
func (a *seAgent) Extension(string, []byte) ([]byte, error) {
	return nil, sshagent.ErrExtensionUnsupported
}

// sshString reads one SSH "string" from b.
func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// isUserAuthFor reports whether data is a userauth request (the plain
// "publickey" method or OpenSSH's host-bound variant) for exactly the key
// algorithm algo and public key blob. This keeps a stray local client from
// getting the user key to sign anything else.
//
//	string session id, byte 50, string user, string "ssh-connection",
//	string method, bool true, string algo, string blob [, string hostkey]
func isUserAuthFor(data []byte, algo string, blob []byte) bool {
	_, rest, ok := sshString(data) // session id
	if !ok || len(rest) < 1 || rest[0] != sshUserAuthRequest {
		return false
	}
	rest = rest[1:]
	var user, service, method, alg, key []byte
	for _, dst := range []*[]byte{&user, &service, &method} {
		if *dst, rest, ok = sshString(rest); !ok {
			return false
		}
	}
	if string(service) != "ssh-connection" ||
		(string(method) != "publickey" && string(method) != "publickey-hostbound-v00@openssh.com") {
		return false
	}
	if len(rest) < 1 || rest[0] != 1 { // "has signature" must be true
		return false
	}
	rest = rest[1:]
	if alg, rest, ok = sshString(rest); !ok {
		return false
	}
	if key, rest, ok = sshString(rest); !ok {
		return false
	}
	if string(method) == "publickey" && len(rest) != 0 {
		return false
	}
	return string(alg) == algo && bytes.Equal(key, blob)
}

// SEAgentServer serves a seAgent on a unix socket inside a fresh 0700
// directory. Only connections from the same user are served.
type SEAgentServer struct {
	sock string
	dir  string
	ln   net.Listener
	ag   *seAgent

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
	closed bool
	once   sync.Once
}

// maxAgentConns bounds simultaneous clients (ssh opens one per connection and
// ControlMaster sessions share it).
const maxAgentConns = 32

// StartSEAgent creates the temporary directory and socket and starts serving
// cert (whose key is signer) in the background. Close removes both.
func StartSEAgent(cert *ssh.Certificate, signer ssh.Signer) (*SEAgentServer, error) {
	ag, err := newSEAgent(cert, signer)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "sshtrust-")
	if err != nil {
		return nil, err
	}
	sock := filepath.Join(dir, "a")
	// sun_path holds ~104 bytes on macOS, so a long $TMPDIR would break bind;
	// and ssh expands ${VAR} in IdentityAgent, so '$' must not appear in the
	// path (the random part of the name is alphanumeric, $TMPDIR is not ours).
	if len(sock) > 100 || strings.Contains(sock, "$") {
		_ = os.Remove(dir)
		if dir, err = os.MkdirTemp("/tmp", "sshtrust-"); err != nil {
			return nil, err
		}
		sock = filepath.Join(dir, "a")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	s := &SEAgentServer{sock: sock, dir: dir, ln: ln, ag: ag, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Socket is the path to give to ssh as IdentityAgent / SSH_AUTH_SOCK.
func (s *SEAgentServer) Socket() string { return s.sock }

func (s *SEAgentServer) serve() {
	defer s.wg.Done()
	sem := make(chan struct{}, maxAgentConns)
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !peerIsSelf(c) {
			_ = c.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			<-sem
			continue
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() { <-sem }()
			_ = sshagent.ServeAgent(s.ag, c)
			_ = c.Close()
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

// Close stops serving, drops every client and deletes the socket and its
// directory. Safe to call more than once.
func (s *SEAgentServer) Close() error {
	s.once.Do(func() {
		_ = s.ln.Close()
		s.mu.Lock()
		s.closed = true
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		_ = os.RemoveAll(s.dir)
	})
	return nil
}
