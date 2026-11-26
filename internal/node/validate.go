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

// UserCAPinValidator returns a validator that, on top of ValidateUserCA,
// requires the downloaded file to CONTAIN a key whose SHA256 fingerprint is fp
// (other keys are allowed, so a CA rotation can ship old and new keys
// together). This protects against a compromised or impersonated endpoint
// handing the node a different CA.
func UserCAPinValidator(fp string) (func([]byte) error, error) {
	want, err := ParseFingerprint(fp)
	if err != nil {
		return nil, err
	}
	return func(b []byte) error {
		keys, err := parseUserCAKeys(b)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if ssh.FingerprintSHA256(k) == want {
				return nil
			}
		}
		return fmt.Errorf("user CA: no key matches pinned fingerprint %s", want)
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
