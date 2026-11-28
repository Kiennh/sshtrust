package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Host CA KRL for the client (docs/keys.md mục 9). The CA revokes host
// certificates (deleted or renamed server, rotated node-client secret) by
// publishing a KRL at GET /v1/krl/host. ssh reads it through RevokedHostKeys;
// without it a revoked host certificate is still accepted until it expires.
//
// The client keeps the last KRL it accepted in the state dir (host_krl, with
// host_krl.json beside it) so that a CA outage does not drop revocations, and
// so that ssh is not run against a CA on every connection.

const (
	hostKRLFile     = "host_krl"
	hostKRLMetaFile = "host_krl.json"
	hostKRLPath     = "/v1/krl/host"
	// HostKRLTTL is how long a cached Host CA KRL is used without asking the CA.
	HostKRLTTL = 5 * time.Minute
	// hostKRLStaleWarn: a cached KRL older than this gets a strong warning when
	// it is used because the CA cannot be asked.
	hostKRLStaleWarn = 24 * time.Hour
	// hostKRLMaxBody bounds the download (same limit as the node's KRL fetch).
	hostKRLMaxBody = 16 << 20
	// krlFormatVersion is the only OpenSSH KRL format version (PROTOCOL.krl).
	krlFormatVersion = 1
)

// krlMagic is the OpenSSH KRL file magic (PROTOCOL.krl).
var krlMagic = []byte("SSHKRL\n\x00")

// ErrHostKRLUnsupported means the CA has no Host CA (404 on /v1/krl/host).
var ErrHostKRLUnsupported = errors.New("CA không có Host CA (/v1/krl/host trả 404)")

// ErrKRLRollback means the CA served a KRL older than the one already kept.
var ErrKRLRollback = errors.New("KRL cũ hơn bản đã lưu (krl_version lùi)")

// hostKRLMeta records which CA the cached KRL belongs to and the version used
// as the anti-rollback anchor.
type hostKRLMeta struct {
	CAURL      string    `json:"ca_url"`
	KRLVersion uint64    `json:"krl_version"`
	SHA256     string    `json:"sha256"`
	FetchedAt  time.Time `json:"fetched_at"`
}

// ParseKRL checks that b is a structurally valid binary OpenSSH KRL (magic,
// format version, header and sections whose lengths add up to the file size)
// and returns its krl_version. An empty KRL (no sections) is valid. It does not
// run ssh-keygen.
func ParseKRL(b []byte) (uint64, error) {
	if !bytes.HasPrefix(b, krlMagic) {
		return 0, errors.New("KRL: sai magic")
	}
	r := krlReader{b: b[len(krlMagic):]}
	ver, ok := r.u32()
	if !ok || ver != krlFormatVersion {
		return 0, fmt.Errorf("KRL: phiên bản định dạng %d không được hỗ trợ", ver)
	}
	var version uint64
	// krl_version, generated_date, flags
	for i := 0; i < 3; i++ {
		v, ok := r.u64()
		if !ok {
			return 0, errors.New("KRL: header bị cắt")
		}
		if i == 0 {
			version = v
		}
	}
	// reserved, comment
	for i := 0; i < 2; i++ {
		if _, ok := r.str(); !ok {
			return 0, errors.New("KRL: header bị cắt")
		}
	}
	for len(r.b) > 0 {
		if _, ok := r.u8(); !ok {
			return 0, errors.New("KRL: section bị cắt")
		}
		if _, ok := r.str(); !ok {
			return 0, errors.New("KRL: section bị cắt")
		}
	}
	return version, nil
}

type krlReader struct{ b []byte }

func (r *krlReader) u8() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *krlReader) u32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

func (r *krlReader) u64() (uint64, bool) {
	if len(r.b) < 8 {
		return 0, false
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v, true
}

// str reads an OpenSSH string: uint32 length, then the bytes.
func (r *krlReader) str() ([]byte, bool) {
	n, ok := r.u32()
	if !ok || uint64(n) > uint64(len(r.b)) {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}

// FetchHostKRL downloads GET <caURL>/v1/krl/host. It uses the discovery rules:
// https (http only on loopback) and redirects only within the same host. It
// fails on non-200 (404 is ErrHostKRLUnsupported), on empty or oversized bodies
// and on a file that is not a KRL. hc may be nil.
func FetchHostKRL(ctx context.Context, caURL string, hc *http.Client) ([]byte, uint64, error) {
	base, err := checkDiscoveryURL(caURL)
	if err != nil {
		return nil, 0, err
	}
	u := *base
	u.Path = strings.TrimRight(u.Path, "/") + hostKRLPath
	u.RawQuery, u.Fragment = "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "sshtrust")
	resp, err := discoveryHTTPClient(hc).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, 0, ErrHostKRLUnsupported
	case resp.StatusCode != http.StatusOK:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, 0, &DiscoveryStatusError{Code: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, hostKRLMaxBody+1))
	if err != nil {
		return nil, 0, &bodyReadError{err}
	}
	if len(b) > hostKRLMaxBody {
		return nil, 0, fmt.Errorf("KRL của Host CA lớn hơn %d byte", hostKRLMaxBody)
	}
	if len(b) == 0 {
		return nil, 0, errors.New("KRL của Host CA rỗng")
	}
	version, err := ParseKRL(b)
	if err != nil {
		return nil, 0, err
	}
	return b, version, nil
}

// HostKRLStore keeps the Host CA KRL of one ca_url in the state dir.
type HostKRLStore struct {
	Dir   string
	CAURL string
	HTTP  *http.Client     // nil: default client
	Now   func() time.Time // nil: time.Now
	Warn  func(msg string) // notices (fallback to the cache, unavailable KRL); nil: silent
}

func (s *HostKRLStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *HostKRLStore) warn(format string, a ...any) {
	if s.Warn != nil {
		s.Warn(fmt.Sprintf(format, a...))
	}
}

// Path is the KRL file to pass to ssh as RevokedHostKeys.
func (s *HostKRLStore) Path() string { return filepath.Join(s.Dir, hostKRLFile) }

// load returns the cached KRL metadata when the cache belongs to CAURL and the
// KRL file on disk still matches it; otherwise nil (no cache).
func (s *HostKRLStore) load() *hostKRLMeta {
	raw, err := os.ReadFile(filepath.Join(s.Dir, hostKRLMetaFile))
	if err != nil {
		return nil
	}
	var m hostKRLMeta
	if err := json.Unmarshal(raw, &m); err != nil || m.CAURL != s.CAURL {
		return nil
	}
	b, err := os.ReadFile(s.Path())
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != m.SHA256 {
		return nil
	}
	if v, err := ParseKRL(b); err != nil || v != m.KRLVersion {
		return nil
	}
	return &m
}

func (s *HostKRLStore) save(b []byte, m hostKRLMeta) error {
	if err := EnsurePrivateDir(s.Dir); err != nil {
		return err
	}
	// KRL first: a meta file that names a version the KRL file does not have
	// is discarded by load, so an interrupted save loses only the anchor.
	if err := WriteFileAtomic(s.Path(), b, 0o600); err != nil {
		return err
	}
	mb, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(s.Dir, hostKRLMetaFile), append(mb, '\n'), 0o600)
}

// Refresh returns the file to pass as RevokedHostKeys, or "" when no KRL is
// available at all (the caller then runs ssh without it, after the warning
// given here). The network is used only when the cache is older than
// HostKRLTTL.
//
// When the CA cannot be asked, or serves a KRL older than the cached one, the
// cached KRL is used with a warning; a cache older than hostKRLStaleWarn gets a
// stronger one. Without any cache the caller is told that revoked host
// certificates are not checked.
func (s *HostKRLStore) Refresh(ctx context.Context) string {
	now := s.now()
	m := s.load()
	if m != nil {
		if age := now.Sub(m.FetchedAt); age >= -time.Minute && age < HostKRLTTL {
			return s.Path()
		}
	}
	b, version, err := FetchHostKRL(ctx, s.CAURL, s.HTTP)
	if err == nil && m != nil && version < m.KRLVersion {
		err = fmt.Errorf("%w: krl_version %d < %d đã lưu", ErrKRLRollback, version, m.KRLVersion)
	}
	if err == nil {
		sum := sha256.Sum256(b)
		next := hostKRLMeta{CAURL: s.CAURL, KRLVersion: version, SHA256: hex.EncodeToString(sum[:]), FetchedAt: now}
		if serr := s.save(b, next); serr != nil {
			s.warn("cảnh báo: không lưu được KRL của Host CA: %v", serr)
			// An older file that is still there is a valid (monotonic) KRL; with
			// none, there is nothing to pass to ssh.
			if _, statErr := os.Stat(s.Path()); statErr != nil {
				return ""
			}
		}
		return s.Path()
	}
	if m == nil {
		s.warn("cảnh báo: không tải được KRL của Host CA từ %s (%v) và chưa có bản đã lưu: ssh sẽ KHÔNG kiểm host cert đã thu hồi", s.CAURL, err)
		return ""
	}
	age := now.Sub(m.FetchedAt).Round(time.Minute)
	s.warn("cảnh báo: không làm mới được KRL của Host CA (%v); dùng bản đã lưu cách đây %s", err, age)
	if now.Sub(m.FetchedAt) > hostKRLStaleWarn {
		s.warn("cảnh báo: bản KRL của Host CA đã cũ hơn %d giờ; host cert vừa bị thu hồi có thể vẫn được chấp nhận", int(hostKRLStaleWarn/time.Hour))
	}
	return s.Path()
}
