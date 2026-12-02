package registry

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AttestationMethod records why a device counts as attested.
type AttestationMethod string

const (
	// AttestNone: no attestation; the device is a software key for policy.
	AttestNone AttestationMethod = "none"
	// AttestPlatform: the CA's attestation verifier accepted platform
	// evidence at enrollment (the only method that sets Device.Attested).
	// Rows from before migration 0010 with attested=true are AttestPlatform.
	AttestPlatform AttestationMethod = "platform"
	// AttestAdmin: an administrator vouched for the hardware key out of band
	// (docs/vi/dev/keys.md 3.1). Trust in the administrator replaces hardware
	// evidence; policy honours it only while policy.admin_attestation is on.
	// Device.Attested stays false.
	AttestAdmin AttestationMethod = "admin"
)

// ValidAttestationMethod reports whether m is one of the known values
// (matches the CHECK constraint on devices.attestation_method).
func ValidAttestationMethod(m AttestationMethod) bool {
	switch m {
	case AttestNone, AttestPlatform, AttestAdmin:
		return true
	}
	return false
}

// Bounds of the admin attestation note, in runes after trimming (same as
// api.AttestationNoteMin/Max): MinAttestationNote..MaxAttestationNote runes
// in total, of which at least MinAttestationNote visible letters or digits
// (noteMeaningfulRune). The length bounds are also a CHECK of migration
// 0010; the letter rule is enforced here only (Postgres regex classes depend
// on the database locale), i.e. by every Store implementation.
const (
	MinAttestationNote = 10
	MaxAttestationNote = 500
)

// invisibleLetters are code points of category L that render as blank
// (Hangul fillers); they never count as meaningful.
var invisibleLetters = map[rune]bool{0x115F: true, 0x1160: true, 0x3164: true, 0xFFA0: true}

// noteMeaningfulRune: a letter or digit (Unicode L or N) that is not an
// invisible filler. Combining marks (Mn), symbols such as U+2800 (braille
// blank), spaces and punctuation do not count.
func noteMeaningfulRune(r rune) bool {
	return (unicode.IsLetter(r) || unicode.IsNumber(r)) && !invisibleLetters[r]
}

// NoteMeaningfulRunes counts noteMeaningfulRune in note.
func NoteMeaningfulRunes(note string) int {
	n := 0
	for _, r := range note {
		if noteMeaningfulRune(r) {
			n++
		}
	}
	return n
}

// ValidAttestationNote reports whether note (already trimmed) is a valid
// stored admin attestation note: valid UTF-8, trimmed, total length within
// bounds and at least MinAttestationNote meaningful runes. Character-class
// rules for display (no control/format characters) are checked by the API.
func ValidAttestationNote(note string) bool {
	n := utf8.RuneCountInString(note)
	return utf8.ValidString(note) && note == strings.TrimSpace(note) &&
		n >= MinAttestationNote && n <= MaxAttestationNote && NoteMeaningfulRunes(note) >= MinAttestationNote
}

// hardwareKeyProtections are the declared protections an administrator may
// attest: every valid KeyProtection except software.
var hardwareKeyProtections = []string{string(KeyTPM), string(KeySecureEnclave), string(KeyAndroidKS), string(KeyFIDO2)}

// AdminAttestable reports whether k may carry an admin attestation: a valid
// key protection other than software.
func AdminAttestable(k KeyProtection) bool {
	return ValidKeyProtection(k) && k != KeySoftware
}

var (
	// ErrSelfAttest: an administrator tried to attest their own device
	// (separation of duties).
	ErrSelfAttest = errors.New("registry: administrators cannot attest their own devices")
	// ErrSoftwareKey: the device declares a software key; it cannot be attested.
	ErrSoftwareKey = errors.New("registry: device declares a software key")
	// ErrPlatformAttested: the device already has platform attestation,
	// which an admin attestation must never overwrite.
	ErrPlatformAttested = errors.New("registry: device already has platform attestation")
	// ErrNotAdminAttested: AdminUnattestDevice on a device without an admin
	// attestation.
	ErrNotAdminAttested = errors.New("registry: device has no admin attestation")
)

// prepareNewDevice checks the attestation fields of a device about to be
// created and fills AttestationMethod from Attested when empty. A device is
// never created admin-attested: only AdminAttestDevice sets that.
func prepareNewDevice(d *Device) error {
	if !ValidKeyProtection(d.KeyProtection) || !ValidPlatform(d.Platform) {
		return ErrInvalidDevice
	}
	if d.AttestationMethod == "" {
		d.AttestationMethod = AttestNone
		if d.Attested {
			d.AttestationMethod = AttestPlatform
		}
	}
	switch {
	case d.AttestationMethod == AttestAdmin, !ValidAttestationMethod(d.AttestationMethod),
		d.Attested != (d.AttestationMethod == AttestPlatform),
		d.AttestedBy != "", !d.AttestedAt.IsZero(), d.AttestationNote != "":
		return ErrInvalidDevice
	}
	return nil
}

// validAttestArgs mirrors the CHECK constraints on admin attestations.
func validAttestArgs(adminSub, note string) bool {
	return adminSub != "" && ValidAttestationNote(note)
}

// attestRefusal explains why an admin attestation of d by adminSub was
// refused (d as read after the conditional write failed). nil = d now
// passes every condition (it changed concurrently).
func attestRefusal(d *Device, adminSub string) error {
	switch {
	case d.OwnerSub == adminSub:
		return ErrSelfAttest
	case d.Status != StatusActive:
		return ErrWrongStatus
	case !AdminAttestable(d.KeyProtection):
		return ErrSoftwareKey
	case d.AttestationMethod == AttestPlatform:
		return ErrPlatformAttested
	}
	return nil
}
