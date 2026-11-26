package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ValidateUserCA checks that b is a non-empty TrustedUserCAKeys file: one or
// more authorized_keys-style lines (several lines are allowed for CA rotation),
// each a plain public key — never a certificate. Anything unparseable is
// rejected so a broken response can never replace a working CA key file.
func ValidateUserCA(b []byte) error {
	_, err := parseUserCAKeys(b)
	return err
}

func parseUserCAKeys(b []byte) ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	for rest := bytes.TrimSpace(b); len(rest) > 0; {
		// Skip blank lines and comments, as sshd does.
		if rest[0] == '\n' || rest[0] == '\r' {
			rest = bytes.TrimLeft(rest, "\r\n")
			continue
		}
		if rest[0] == '#' {
			i := bytes.IndexByte(rest, '\n')
			if i < 0 {
				break
			}
			rest = rest[i+1:]
			continue
		}
		pub, _, _, next, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			return nil, fmt.Errorf("user CA: %w", err)
		}
		if _, isCert := pub.(*ssh.Certificate); isCert {
			return nil, errors.New("user CA: got a certificate, expected a public key")
		}
		keys = append(keys, pub)
		rest = next
	}
	if len(keys) == 0 {
		return nil, errors.New("user CA: no public key in response")
	}
	return keys, nil
}

// ParseFingerprint normalizes an OpenSSH SHA256 fingerprint ("SHA256:<base64>",
// as printed by ssh-keygen -l). It rejects anything else (MD5, bare base64).
func ParseFingerprint(s string) (string, error) {
	s = strings.TrimSpace(s)
	const prefix = "SHA256:"
	if !strings.HasPrefix(s, prefix) {
		return "", errors.New("fingerprint must look like SHA256:<base64> (see ssh-keygen -l -f user_ca.pub)")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s[len(prefix):], "="))
	if err != nil || len(raw) != sha256.Size {
		return "", errors.New("fingerprint: not a valid SHA256 base64 digest")
	}
	return prefix + base64.RawStdEncoding.EncodeToString(raw), nil
}

// ParseFingerprints parses a pin list: one or more SHA256 fingerprints
// separated by commas and/or whitespace (several pins allow a CA key rotation:
// old and new fingerprint together). An empty list is an error.
func ParseFingerprints(s string) ([]string, error) {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(parts) == 0 {
		return nil, errors.New("fingerprint: empty list")
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		fp, err := ParseFingerprint(p)
		if err != nil {
			return nil, err
		}
		out = append(out, fp)
	}
	return out, nil
}

// maxPinnedUserCAKeys bounds the number of key lines in a pinned user CA file
// (same limit as deploy/install-node.sh).
const maxPinnedUserCAKeys = 20

// UserCAPinFilter returns a function that enforces a pin on a downloaded user
// CA file and returns the content to install. pins is a list as accepted by
// ParseFingerprints. The file is parsed LINE BY LINE and strictly: blank lines
// and "#" comments are allowed, every other line must be a plain public key
// (garbage, options and certificates are rejected, at most 20 key lines), and
// EVERY key must match one of the pinned fingerprints; otherwise the whole
// file is rejected (so a foreign key appended next to the pinned one never
// reaches TrustedUserCAKeys). The returned content holds each distinct key
// once as a canonical "<type> <base64>" line: comments, key comments and
// options are dropped.
func UserCAPinFilter(pins string) (func([]byte) ([]byte, error), error) {
	want, err := ParseFingerprints(pins)
	if err != nil {
		return nil, err
	}
	set := make(map[string]struct{}, len(want))
	for _, fp := range want {
		set[fp] = struct{}{}
	}
	return func(b []byte) ([]byte, error) {
		var out bytes.Buffer
		seen := make(map[string]struct{})
		n := 0
		for _, line := range bytes.Split(b, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			if n++; n > maxPinnedUserCAKeys {
				return nil, fmt.Errorf("user CA: more than %d key lines", maxPinnedUserCAKeys)
			}
			k, _, opts, _, err := ssh.ParseAuthorizedKey(line)
			if err != nil {
				return nil, fmt.Errorf("user CA: line %d is not a public key: %w", n, err)
			}
			if len(opts) > 0 {
				return nil, fmt.Errorf("user CA: key line %d has options", n)
			}
			if _, isCert := k.(*ssh.Certificate); isCert {
				return nil, errors.New("user CA: got a certificate, expected a public key")
			}
			fp := ssh.FingerprintSHA256(k)
			if _, ok := set[fp]; !ok {
				return nil, fmt.Errorf("user CA: key %s does not match any pinned fingerprint; whole file rejected", fp)
			}
			if _, dup := seen[fp]; dup {
				continue
			}
			seen[fp] = struct{}{}
			out.Write(ssh.MarshalAuthorizedKey(k))
		}
		if out.Len() == 0 {
			return nil, errors.New("user CA: no public key in response")
		}
		return out.Bytes(), nil
	}, nil
}

// UserCAPinValidator is UserCAPinFilter as a plain validator.
func UserCAPinValidator(pins string) (func([]byte) error, error) {
	f, err := UserCAPinFilter(pins)
	if err != nil {
		return nil, err
	}
	return func(b []byte) error {
		_, err := f(b)
		return err
	}, nil
}

// krlMagic is the OpenSSH KRL file magic (PROTOCOL.krl).
var krlMagic = []byte("SSHKRL\n\x00")

const krlFormatVersion = 1

// KRLHeader holds the header fields of a KRL that the node interprets.
type KRLHeader struct {
	Version       uint64 // krl_version (ssh-keygen -k -z)
	GeneratedDate uint64 // generated_date, unix seconds
}

// ValidateKRL checks that b is structurally a binary OpenSSH KRL; see ParseKRL.
func ValidateKRL(b []byte) error {
	_, err := ParseKRL(b)
	return err
}

// ParseKRL checks that b is structurally a binary OpenSSH KRL: magic,
// format version, header fields and a well-formed sequence of sections whose
// lengths add up exactly to the file size. It does not interpret the sections
// (an empty KRL, with no sections, is valid). Empty or truncated data fails.
func ParseKRL(b []byte) (KRLHeader, error) {
	var h KRLHeader
	if !bytes.HasPrefix(b, krlMagic) {
		return h, errors.New("KRL: bad magic")
	}
	r := reader{b: b[len(krlMagic):]}
	ver, ok := r.u32()
	if !ok || ver != krlFormatVersion {
		return h, fmt.Errorf("KRL: unsupported format version %d", ver)
	}
	// krl_version, generated_date, flags
	var hdr [3]uint64
	for i := range hdr {
		if hdr[i], ok = r.u64(); !ok {
			return h, errors.New("KRL: truncated header")
		}
	}
	h.Version, h.GeneratedDate = hdr[0], hdr[1]
	// reserved, comment
	for i := 0; i < 2; i++ {
		if _, ok := r.str(); !ok {
			return h, errors.New("KRL: truncated header")
		}
	}
	for len(r.b) > 0 {
		if _, ok := r.u8(); !ok {
			return h, errors.New("KRL: truncated section")
		}
		if _, ok := r.str(); !ok {
			return h, errors.New("KRL: truncated section")
		}
	}
	return h, nil
}

type reader struct{ b []byte }

func (r *reader) u8() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *reader) u32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

func (r *reader) u64() (uint64, bool) {
	if len(r.b) < 8 {
		return 0, false
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v, true
}

func (r *reader) str() ([]byte, bool) {
	n, ok := r.u32()
	if !ok || uint64(n) > uint64(len(r.b)) {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}
