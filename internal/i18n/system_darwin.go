//go:build darwin

package i18n

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// systemLocaleTimeout bounds the query of the system preferences. Startup must
// not wait on a stuck defaults(1); a timeout simply means "unknown" (English).
const systemLocaleTimeout = 800 * time.Millisecond

var appleLanguageRe = regexp.MustCompile(`"([A-Za-z]{2,3}(?:[-_][A-Za-z0-9]+)*)"`)

// SystemLocale returns the user's preferred macOS language (AppleLanguages,
// then AppleLocale), or "" when it cannot be read. It runs /usr/bin/defaults
// without cgo so that the darwin binaries keep cross-compiling.
func SystemLocale() string {
	ctx, cancel := context.WithTimeout(context.Background(), systemLocaleTimeout)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLanguages").Output(); err == nil {
		if lang := firstAppleLanguage(string(out)); lang != "" {
			return lang
		}
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleLocale").Output(); err == nil {
		return firstAppleLanguage(`"` + strings.TrimSpace(string(out)) + `"`)
	}
	return ""
}

// firstAppleLanguage picks the first language tag from the output of defaults:
// either a plist array such as ("vi-VN", "en-US") or a single bare value.
func firstAppleLanguage(out string) string {
	if m := appleLanguageRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}
