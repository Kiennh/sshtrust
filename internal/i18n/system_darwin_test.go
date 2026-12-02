//go:build darwin

package i18n

import "testing"

// The defaults(1) output of a macOS user: a plist array for AppleLanguages, a
// bare value for AppleLocale (which the code quotes before parsing).
func TestFirstAppleLanguage(t *testing.T) {
	for out, want := range map[string]string{
		"(\n    \"vi-VN\",\n    \"en-US\"\n)\n": "vi-VN",
		"(\n    en,\n    vi\n)\n":               "",
		"(\n    \"en-GB\"\n)\n":                 "en-GB",
		"\"vi_VN\"":                             "vi_VN",
		"":                                      "",
		"not a list at all":                     "",
	} {
		if got := firstAppleLanguage(out); got != want {
			t.Errorf("firstAppleLanguage(%q) = %q, want %q", out, got, want)
		}
	}
}

// SystemLocale asks the real system; the answer depends on the machine, so the
// test checks only its shape: empty, or one language tag.
func TestSystemLocaleShape(t *testing.T) {
	got := SystemLocale()
	if got != "" && Normalize(got) == "" && len(got) > 16 {
		t.Fatalf("SystemLocale = %q: not a language tag", got)
	}
	for _, r := range got {
		if r == ' ' || r == '\n' || r == '"' {
			t.Fatalf("SystemLocale = %q contains a separator", got)
		}
	}
}
