//go:build windows

package i18n

import (
	"syscall"
	"unsafe"
)

// localeNameMax is LOCALE_NAME_MAX_LENGTH (85 UTF-16 units, including NUL).
const localeNameMax = 85

var procGetUserDefaultLocaleName = syscall.NewLazyDLL("kernel32.dll").NewProc("GetUserDefaultLocaleName")

// SystemLocale returns the Windows user locale name (e.g. "vi-VN"), or "" when
// the call is unavailable or fails. The call is a local kernel32 query.
func SystemLocale() string {
	if err := procGetUserDefaultLocaleName.Find(); err != nil {
		return ""
	}
	buf := make([]uint16, localeNameMax)
	n, _, _ := procGetUserDefaultLocaleName.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}
