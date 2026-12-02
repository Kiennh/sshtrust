// Package i18n provides the small, embedded translation catalog used by the
// sshtrust client. Catalogs are compiled into the binary; they are never read
// from the user's filesystem or from the network.
package i18n

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// Language is a supported user-interface language.
type Language string

const (
	VI Language = "vi"
	EN Language = "en"
)

//go:embed locales/vi.json
var viCatalog []byte

//go:embed locales/en.json
var enCatalog []byte

var (
	loadOnce sync.Once
	catalogs map[Language]map[string]string
	current  = EN
	mu       sync.RWMutex
)

func load() {
	loadOnce.Do(func() {
		catalogs = map[Language]map[string]string{
			VI: decode(viCatalog),
			EN: decode(enCatalog),
		}
	})
}

func decode(data []byte) map[string]string {
	var c map[string]string
	if err := json.Unmarshal(data, &c); err != nil {
		panic(fmt.Sprintf("i18n: invalid embedded catalog: %v", err))
	}
	return c
}

// Normalize converts locale spellings such as vi_VN and en-US to a supported
// language. Unsupported or empty values return the empty language.
func Normalize(value string) Language {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, "-", "_")
	if i := strings.IndexByte(value, '_'); i >= 0 {
		value = value[:i]
	}
	switch value {
	case string(VI):
		return VI
	case string(EN):
		return EN
	default:
		return ""
	}
}

// Resolve applies the documented precedence: explicit --lang, SSHTRUST_LANG,
// locale environment variables, then the operating-system locale, and finally
// English. The lookup function is injectable so tests do not mutate process
// environment concurrently. system is called only when no environment variable
// names a supported language, so the OS is never queried otherwise; it may be
// nil.
func Resolve(explicit string, lookup func(string) string, system func() string) Language {
	if lang := Normalize(explicit); lang != "" {
		return lang
	}
	if lookup == nil {
		lookup = os.Getenv
	}
	for _, name := range []string{"SSHTRUST_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if lang := Normalize(lookup(name)); lang != "" {
			return lang
		}
	}
	if system != nil {
		if lang := Normalize(system()); lang != "" {
			return lang
		}
	}
	return EN
}

// SetLanguage changes the process-local language and returns the normalized
// language. Invalid values leave the current language unchanged.
func SetLanguage(value string) Language {
	lang := Normalize(value)
	if lang == "" {
		return CurrentLanguage()
	}
	load()
	mu.Lock()
	current = lang
	mu.Unlock()
	return lang
}

// SetLanguageResolved resolves and sets the language using Resolve.
func SetLanguageResolved(explicit string, lookup func(string) string, system func() string) Language {
	lang := Resolve(explicit, lookup, system)
	SetLanguage(string(lang))
	return lang
}

// CurrentLanguage returns the current process-local language.
func CurrentLanguage() Language {
	mu.RLock()
	lang := current
	mu.RUnlock()
	return lang
}

// Errorf is T for error messages: it returns an error whose text is the
// translated key with args inserted, and it supports %w for wrapping.
func Errorf(key string, args ...any) error {
	if len(args) == 0 {
		return errors.New(T(key))
	}
	return fmt.Errorf(catalogText(key), args...)
}

// T translates key with optional fmt-style arguments. Missing English entries
// fall back to Vietnamese; an unknown key is returned as a final diagnostic so
// a broken catalog never produces an empty user-facing error.
func T(key string, args ...any) string {
	value := catalogText(key)
	if len(args) > 0 {
		return fmt.Sprintf(value, args...)
	}
	return value
}

// catalogText returns the catalog text for key in the current language, falling
// back to Vietnamese and finally to the key itself. The result is a format
// string: callers must pass it through T or Errorf, never print it directly.
func catalogText(key string) string {
	load()
	lang := CurrentLanguage()
	value := catalogs[lang][key]
	if value == "" {
		value = catalogs[VI][key]
	}
	if value == "" {
		value = key
	}
	return value
}

// CatalogValue returns the raw catalog text of key in lang, without fallback.
// It exists for synchronization tests.
func CatalogValue(lang Language, key string) (string, bool) {
	load()
	v, ok := catalogs[lang][key]
	return v, ok
}

// CatalogKeys returns a copy of the keys in a catalog for synchronization
// tests. It intentionally exposes no mutable catalog state.
func CatalogKeys(lang Language) map[string]struct{} {
	load()
	out := make(map[string]struct{})
	for key := range catalogs[lang] {
		out[key] = struct{}{}
	}
	return out
}
