package server

import (
	"unicode"
	"unicode/utf8"

	"github.com/evgcorp/sshtrust/internal/api"
)

// Limits on POST /v1/devices (security review M3; documented in
// api/openapi.yaml).
const (
	maxDeviceNameLen = 64  // EnrollRequest.name, bytes
	maxOSVersionLen  = 64  // EnrollRequest.os_version, bytes
	maxSerialLen     = 128 // EnrollRequest.serial, bytes
	// maxPendingDevicesPerOwner: pending enrollments one user may have
	// waiting for approval; more answer 409 until an admin approves one or
	// the user revokes one.
	maxPendingDevicesPerOwner = 5
)

// validLabel accepts a single-line display string of at most max bytes:
// valid UTF-8, no control characters (newline and tab included), no line or
// paragraph separators and no format characters (Unicode Cf: bidi overrides
// and isolates, zero-width characters), which could disguise what an admin
// sees when approving a device.
func validLabel(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// validateEnrollText bounds the free-text fields of an EnrollRequest.
func validateEnrollText(req *api.EnrollRequest) error {
	for _, f := range []struct {
		name, v string
		max     int
	}{
		{"name", req.Name, maxDeviceNameLen},
		{"os_version", req.OSVersion, maxOSVersionLen},
		{"serial", req.Serial, maxSerialLen},
	} {
		if !validLabel(f.v, f.max) {
			return bad("%s không hợp lệ: tối đa %d byte UTF-8 trên một dòng, không chứa ký tự điều khiển hay ký tự định dạng ẩn (bidi, zero-width)", f.name, f.max)
		}
	}
	return nil
}
