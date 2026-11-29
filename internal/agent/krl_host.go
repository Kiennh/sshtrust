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
	// HostKRLStaleAfter: a cached KRL older than this gets a strong warning when
	// it is used because the CA cannot be asked, and sync-config warns about it.
	HostKRLStaleAfter = 24 * time.Hour
	// hostKRLMaxFutureSkew bounds how far ahead of this machine's clock the
	// stored anchor may be. krl_version is the CA's clock; see adopt.
	hostKRLMaxFutureSkew = 5 * time.Minute
	// hostKRLMaxBody bounds the download (same limit as the node's KRL fetch).
	hostKRLMaxBody = 16 << 20
	// krlFormatVersion is the only OpenSSH KRL format version (PROTOCOL.krl).
	krlFormatVersion = 1
)

// krlMagic is the OpenSSH KRL file magic (PROTOCOL.krl).
var krlMagic = []byte("SSHKRL\n\x00")

// ErrHostKRLUnsupported means the CA has no Host CA (404 on /v1/krl/host).
var ErrHostKRLUnsupported = errors.New("CA không có Host CA (/v1/krl/host trả 404)")

// ErrKRLRollback means the CA served a KRL older than the anchor already kept.
var ErrKRLRollback = errors.New("KRL cũ hơn bản đã lưu (krl_version lùi)")

// hostKRLMeta describes the cached KRL file: the CA it came from, the
// anti-rollback anchor, the hash of the file (load requires it to match) and
// when it was fetched. KRLVersion is the anchor, which is not always the file's
// own krl_version: a version more than hostKRLMaxFutureSkew ahead of this
// clock is stored clamped (see adopt).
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

// warn passes a warning on. The text can carry the CA's or the network's words
// (an error of the download), so it is cleaned as a whole (R6-01).
func (s *HostKRLStore) warn(format string, a ...any) {
	if s.Warn != nil {
		s.Warn(CleanLines(fmt.Sprintf(format, a...)))
	}
}

// Path is the KRL file to pass to ssh as RevokedHostKeys.
func (s *HostKRLStore) Path() string { return filepath.Join(s.Dir, hostKRLFile) }

// metaPath is the file that describes Path (see hostKRLMeta).
func (s *HostKRLStore) metaPath() string { return filepath.Join(s.Dir, hostKRLMetaFile) }

// hostKRLCache is what the state dir holds for this CA.
type hostKRLCache struct {
	// b is the cached KRL; nil when none is usable (the file is missing, is not
	// a KRL, or host_krl.json names another CA).
	b []byte
	// meta is set only when host_krl.json names this CA and its hash matches b.
	// Without it b is still used when the CA cannot be asked (R2-03), but it has
	// no anchor and no known age.
	meta *hostKRLMeta
}

// anchor is the krl_version below which a newly served KRL is a rollback
// (0: none).
func (c hostKRLCache) anchor() uint64 {
	if c.meta == nil {
		return 0
	}
	return c.meta.KRLVersion
}

// load reads the cache. The KRL file is written before its meta file (save), so
// an interrupted save leaves a hash mismatch: the file is then used without an
// anchor, and the stale meta is ignored instead of guarding a newer file.
// Refusing the only KRL on disk would drop every known revocation, hence a
// missing or corrupt meta file does not make the file unusable.
func (s *HostKRLStore) load() hostKRLCache {
	b, err := os.ReadFile(s.Path())
	if err != nil {
		return hostKRLCache{}
	}
	if _, err := ParseKRL(b); err != nil {
		return hostKRLCache{}
	}
	raw, err := os.ReadFile(s.metaPath())
	if err != nil {
		return hostKRLCache{b: b}
	}
	var m hostKRLMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return hostKRLCache{b: b}
	}
	if m.CAURL != s.CAURL {
		return hostKRLCache{} // another CA's KRL: not ours to pass to ssh
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != m.SHA256 {
		return hostKRLCache{b: b}
	}
	return hostKRLCache{b: b, meta: &m}
}

// CacheAge is how long ago the cached KRL was fetched. ok is false when no
// cache describes a fetch time (none, or host_krl.json missing or corrupt).
func (s *HostKRLStore) CacheAge() (age time.Duration, ok bool) {
	c := s.load()
	if c.meta == nil {
		return 0, false
	}
	return s.now().Sub(c.meta.FetchedAt), true
}

func (s *HostKRLStore) save(b []byte, m hostKRLMeta) error {
	if err := EnsurePrivateDir(s.Dir); err != nil {
		return err
	}
	// KRL first, meta second: see load for what an interrupted save means.
	if err := WriteFileAtomic(s.Path(), b, 0o600); err != nil {
		return err
	}
	mb, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return WriteFileAtomic(s.metaPath(), append(mb, '\n'), 0o600)
}

// Refresh returns the file to pass as RevokedHostKeys, or "" when no KRL is
// available at all (the caller then runs ssh without it, after the warning
// given here). The network is used only when the cache is older than
// HostKRLTTL.
//
// When the CA cannot be asked, or serves a KRL older than the anchor, the
// cached KRL is used with a warning; a cache older than HostKRLStaleAfter gets a
// stronger one. Without any cache the caller is told that revoked host
// certificates are not checked.
func (s *HostKRLStore) Refresh(ctx context.Context) string {
	now := s.now()
	c := s.load()
	if c.meta != nil {
		if age := now.Sub(c.meta.FetchedAt); age >= -time.Minute && age < HostKRLTTL {
			return s.Path()
		}
	}
	b, version, err := FetchHostKRL(ctx, s.CAURL, s.HTTP)
	if err == nil && version < c.anchor() {
		err = fmt.Errorf("%w: krl_version %d < %d đã lưu", ErrKRLRollback, version, c.anchor())
	}
	if err == nil {
		return s.adopt(b, version, now)
	}
	if c.b == nil {
		s.warn("cảnh báo: không tải được KRL của Host CA từ %s (%v) và chưa có bản đã lưu: ssh sẽ KHÔNG kiểm host cert đã thu hồi", s.CAURL, err)
		return ""
	}
	if c.meta == nil {
		s.warn("cảnh báo: không tải được KRL của Host CA từ %s (%v); dùng bản đã lưu, nhưng %s thiếu hoặc hỏng nên không rõ tuổi của nó", s.CAURL, err, s.metaPath())
		return s.Path()
	}
	age := now.Sub(c.meta.FetchedAt).Round(time.Minute)
	msg := fmt.Sprintf("cảnh báo: không làm mới được KRL của Host CA (%v); dùng bản đã lưu cách đây %s", err, age)
	if errors.Is(err, ErrKRLRollback) {
		msg += fmt.Sprintf(". Nếu CA vừa được dựng lại hoặc khôi phục từ bản sao lưu, xóa %s để chấp nhận bản hiện tại (mất mốc chống lùi)", s.metaPath())
	}
	s.warn("%s", msg)
	if now.Sub(c.meta.FetchedAt) > HostKRLStaleAfter {
		s.warn("cảnh báo: bản KRL của Host CA đã cũ hơn %d giờ; host cert vừa bị thu hồi có thể vẫn được chấp nhận", int(HostKRLStaleAfter/time.Hour))
	}
	return s.Path()
}

// hostKRLLockFile serializes writers of the cache in the state dir. Two sshtrust
// processes (say an autocomplete __refresh running in the background and an
// `sshtrust ssh`) can refresh at once; without the lock an older KRL read before
// the other's save would overwrite the newer one, and the two meta writes could
// interleave (R3-03).
const hostKRLLockFile = "host_krl.lock"

// adopt stores a KRL the CA just served and returns the file to pass to ssh.
// A krl_version more than hostKRLMaxFutureSkew ahead of this clock is still
// applied (it is the CA's current list), but the anchor only moves to
// now+skew. Otherwise a CA clock that jumped forward would pin the anchor years
// ahead and make every later KRL look like a rollback. The node does the same
// (internal/node/krlstate.go).
//
// The anchor is checked again under an exclusive lock, against the cache as it
// is then: a KRL older than the anchor another process already stored is not
// written (R3-03). The lock is best effort: when it cannot be taken the write
// goes ahead with a warning, and the anti-rollback check of Refresh still applies.
func (s *HostKRLStore) adopt(b []byte, version uint64, now time.Time) string {
	anchor := version
	if limit := now.Add(hostKRLMaxFutureSkew).Unix(); limit > 0 && version > uint64(limit) {
		anchor = uint64(limit)
		s.warn("cảnh báo: krl_version %d của Host CA nằm quá 5 phút sau giờ máy (đồng hồ CA hoặc máy lệch?); mốc chống lùi chỉ đặt tới %d", version, anchor)
	}
	unlock := func() {}
	// Without a state dir there is nothing to lock: the save below reports it.
	if EnsurePrivateDir(s.Dir) == nil {
		u, err := s.lock()
		if err != nil {
			s.warn("cảnh báo: không khóa được %s (%v); ghi KRL không có khóa", s.lockPath(), err)
		} else {
			unlock = u
		}
	}
	defer unlock()

	cur := s.load()
	if version < cur.anchor() {
		s.warn("cảnh báo: KRL của Host CA krl_version %d cũ hơn bản đã lưu (%d) do tiến trình khác vừa ghi; giữ bản đã lưu", version, cur.anchor())
		if cur.b == nil {
			return ""
		}
		return s.Path()
	}

	sum := sha256.Sum256(b)
	next := hostKRLMeta{CAURL: s.CAURL, KRLVersion: anchor, SHA256: hex.EncodeToString(sum[:]), FetchedAt: now}
	if err := s.save(b, next); err != nil {
		s.warn("cảnh báo: không lưu được KRL của Host CA: %v", err)
		// An older file that is still there is a valid (monotonic) KRL; with
		// none, there is nothing to pass to ssh.
		if _, statErr := os.Stat(s.Path()); statErr != nil {
			return ""
		}
	}
	return s.Path()
}

func (s *HostKRLStore) lockPath() string { return filepath.Join(s.Dir, hostKRLLockFile) }

// lock takes the exclusive cache lock and returns its release function.
func (s *HostKRLStore) lock() (func(), error) {
	f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockExclusive(f); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		unlockFile(f)
		f.Close()
	}, nil
}
