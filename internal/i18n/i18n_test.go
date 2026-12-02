package i18n

import (
	"errors"
	"maps"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// withLanguage sets the process language for one test and restores it after.
func withLanguage(t *testing.T, lang Language) {
	t.Helper()
	previous := CurrentLanguage()
	SetLanguage(string(lang))
	t.Cleanup(func() { SetLanguage(string(previous)) })
}

// withCatalogEntry sets (or removes, when value is "") a key in one catalog for
// the duration of a test. Catalogs are package state, so the test restores them.
func withCatalogEntry(t *testing.T, lang Language, key, value string) {
	t.Helper()
	load()
	mu.Lock()
	saved := maps.Clone(catalogs[lang])
	cp := maps.Clone(catalogs[lang])
	if value == "" {
		delete(cp, key)
	} else {
		cp[key] = value
	}
	catalogs[lang] = cp
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		catalogs[lang] = saved
		mu.Unlock()
	})
}

func TestNormalize(t *testing.T) {
	for input, want := range map[string]Language{
		"vi": VI, "vi-VN": VI, "VI_vn": VI,
		"en": EN, "en-US": EN, "EN_gb": EN,
		"fr-FR": "", "": "",
	} {
		if got := Normalize(input); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestResolvePrecedence(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	noSystem := func() string { t.Fatal("system locale must not be queried"); return "" }
	system := func(v string) func() string { return func() string { return v } }

	if got := Resolve("en", env(map[string]string{"SSHTRUST_LANG": "vi"}), noSystem); got != EN {
		t.Fatalf("explicit language = %q, want en", got)
	}
	if got := Resolve("", env(map[string]string{"SSHTRUST_LANG": "vi", "LANG": "en_US.UTF-8"}), noSystem); got != VI {
		t.Fatalf("SSHTRUST_LANG = %q, want vi", got)
	}
	if got := Resolve("", env(map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "vi_VN.UTF-8"}), noSystem); got != EN {
		t.Fatalf("LC_ALL = %q, want en", got)
	}
	if got := Resolve("", env(map[string]string{"LC_MESSAGES": "vi_VN.UTF-8"}), noSystem); got != VI {
		t.Fatalf("LC_MESSAGES = %q, want vi", got)
	}
	if got := Resolve("", env(map[string]string{"LANG": "vi_VN.UTF-8"}), noSystem); got != VI {
		t.Fatalf("LANG = %q, want vi", got)
	}
	if got := Resolve("", env(map[string]string{}), system("fr")); got != EN {
		t.Fatalf("unsupported system locale = %q, want en", got)
	}
	if got := Resolve("", env(map[string]string{}), nil); got != EN {
		t.Fatalf("nil system function = %q, want en", got)
	}
	if got := Resolve("", env(map[string]string{}), system("")); got != EN {
		t.Fatalf("empty system locale = %q, want en", got)
	}
}

// TestResolveUsesSystemLocaleWithoutEnvironment covers the case that broke the
// first implementation: with no LANG at all (an app launched from Finder), the
// operating-system locale decides, and LANG is not passed in as a stand-in.
func TestResolveUsesSystemLocaleWithoutEnvironment(t *testing.T) {
	empty := func(string) string { return "" }
	if got := Resolve("", empty, func() string { return "vi-VN" }); got != VI {
		t.Fatalf("system vi-VN without environment = %q, want vi", got)
	}
	if got := Resolve("", empty, func() string { return "en-US" }); got != EN {
		t.Fatalf("system en-US without environment = %q, want en", got)
	}
}

func TestSetLanguageResolvedSetsCurrent(t *testing.T) {
	withLanguage(t, EN)
	if got := SetLanguageResolved("", func(string) string { return "" }, func() string { return "vi" }); got != VI {
		t.Fatalf("SetLanguageResolved = %q, want vi", got)
	}
	if CurrentLanguage() != VI {
		t.Fatalf("current language = %q, want vi", CurrentLanguage())
	}
}

func TestCatalogsHaveSameKeys(t *testing.T) {
	vi, en := CatalogKeys(VI), CatalogKeys(EN)
	if len(vi) != len(en) {
		t.Fatalf("catalog sizes differ: vi=%d en=%d", len(vi), len(en))
	}
	for key := range vi {
		if _, ok := en[key]; !ok {
			t.Errorf("English catalog missing %q", key)
		}
	}
	for key := range en {
		if _, ok := vi[key]; !ok {
			t.Errorf("Vietnamese catalog missing %q", key)
		}
	}
}

// verbPattern matches one fmt verb, with an optional argument index such as
// %[1]s. It excludes the literal %%.
var verbPattern = regexp.MustCompile(`%(?:\[\d+\])?[-+# 0-9.*]*[a-zA-Z]`)

// verbsOf returns the verbs of a format string sorted, with argument indexes
// removed: "%[2]s %d" and "%d %s" both give ["%d", "%s"]. Equal lists mean the
// translation consumes the same kinds and number of arguments.
func verbsOf(format string) []string {
	var out []string
	for _, v := range verbPattern.FindAllString(format, -1) {
		out = append(out, regexp.MustCompile(`\[\d+\]`).ReplaceAllString(v, ""))
	}
	sort.Strings(out)
	return out
}

func TestCatalogPlaceholdersMatch(t *testing.T) {
	load()
	for key, vi := range catalogs[VI] {
		en, ok := catalogs[EN][key]
		if !ok {
			continue // reported by TestCatalogsHaveSameKeys
		}
		if got, want := verbsOf(en), verbsOf(vi); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%q: placeholders differ: vi %v, en %v", key, want, got)
		}
	}
}

// TestCatalogIndexesWithinArgumentCount makes sure every explicit index such as
// %[2]s names an argument that exists, so a translation cannot print %!(BADINDEX).
func TestCatalogIndexesWithinArgumentCount(t *testing.T) {
	load()
	indexed := regexp.MustCompile(`%\[(\d+)\]`)
	for _, lang := range []Language{VI, EN} {
		for key, value := range catalogs[lang] {
			maxIndex := 0
			for _, m := range indexed.FindAllStringSubmatch(value, -1) {
				n, _ := strconv.Atoi(m[1])
				maxIndex = max(maxIndex, n)
			}
			if verbs := len(verbPattern.FindAllString(value, -1)); maxIndex > verbs {
				t.Errorf("%s/%q: index %d but only %d verbs", lang, key, maxIndex, verbs)
			}
		}
	}
}

func TestCatalogValuesAreClean(t *testing.T) {
	load()
	for _, lang := range []Language{VI, EN} {
		for key, value := range catalogs[lang] {
			if strings.TrimSpace(value) == "" {
				t.Errorf("%s/%q is empty", lang, key)
			}
			for _, r := range value {
				// Line breaks and tabs are the only control characters a message uses.
				if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
					t.Errorf("%s/%q contains control character %U", lang, key, r)
				}
			}
		}
	}
}

func TestTranslationFallsBackToVietnamese(t *testing.T) {
	withLanguage(t, EN)
	withCatalogEntry(t, EN, "test.only_vi", "")
	withCatalogEntry(t, VI, "test.only_vi", "chỉ có tiếng Việt")
	if got := T("test.only_vi"); got != "chỉ có tiếng Việt" {
		t.Fatalf("missing English entry = %q, want the Vietnamese text", got)
	}
	withLanguage(t, VI)
	if got := T("test.only_vi"); got != "chỉ có tiếng Việt" {
		t.Fatalf("Vietnamese entry = %q", got)
	}
}

func TestUnknownKeyReturnsKey(t *testing.T) {
	for _, lang := range []Language{VI, EN} {
		withLanguage(t, lang)
		if got := T("no.such.key"); got != "no.such.key" {
			t.Fatalf("%s: unknown key = %q, want the key itself", lang, got)
		}
	}
}

func TestEnglishTranslationIsUsed(t *testing.T) {
	withLanguage(t, EN)
	if got := T("error.login_required"); got != "sign-in required" {
		t.Fatalf("English translation = %q", got)
	}
	withLanguage(t, VI)
	if got := T("error.login_required"); got != "cần đăng nhập" {
		t.Fatalf("Vietnamese translation = %q", got)
	}
}

func TestMissingAndExtraArgumentsDoNotPanic(t *testing.T) {
	withCatalogEntry(t, EN, "test.two_args", "%s and %d")
	withCatalogEntry(t, VI, "test.two_args", "%s và %d")
	for _, lang := range []Language{VI, EN} {
		withLanguage(t, lang)
		for name, call := range map[string]func() string{
			"missing": func() string { return T("test.two_args", "x") },
			"none":    func() string { return T("test.two_args") },
			"extra":   func() string { return T("test.two_args", "x", 1, "y") },
			"wrong":   func() string { return T("test.two_args", 1, "x") },
		} {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("%s/%s panicked: %v", lang, name, r)
					}
				}()
				_ = call()
			}()
		}
	}
}

// TestArgumentsAreNeverFormats checks that a value inserted into a message is
// printed as it is: a % in a parameter (for example one from the CA) must not be
// read as a verb, which is why parameters go through arguments only.
func TestArgumentsAreNeverFormats(t *testing.T) {
	withCatalogEntry(t, EN, "test.echo", "value: %s")
	withLanguage(t, EN)
	if got := T("test.echo", "%d %s %n"); got != "value: %d %s %n" {
		t.Fatalf("argument was interpreted as a format: %q", got)
	}
}

func TestErrorfWrapsAndKeepsIdentity(t *testing.T) {
	inner := errors.New("inner")
	withCatalogEntry(t, EN, "test.wrap", "outer %s: %w")
	withLanguage(t, EN)
	err := Errorf("test.wrap", "step", inner)
	if !errors.Is(err, inner) {
		t.Fatalf("Errorf lost the wrapped error: %v", err)
	}
	if err.Error() != "outer step: inner" {
		t.Fatalf("Errorf text = %q", err.Error())
	}
}

func TestErrorfWithoutArgumentsIsPlainText(t *testing.T) {
	withCatalogEntry(t, EN, "test.plain", "100% sure")
	withLanguage(t, EN)
	if got := Errorf("test.plain").Error(); got != "100% sure" {
		t.Fatalf("plain Errorf = %q", got)
	}
}
