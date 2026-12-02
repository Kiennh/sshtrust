// Package i18n provides the small, embedded translation catalog used by the
// sshtrust client. Catalogs are compiled into the binary; they are never read
// from the user's filesystem or from the network.
package i18n

import (
	_ "embed"
	"encoding/json"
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
// locale environment variables, then the supplied system locale, and finally
// English. The lookup function is injectable so tests do not mutate process
// environment concurrently.
func Resolve(explicit string, lookup func(string) string, systemLocale string) Language {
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
	if lang := Normalize(systemLocale); lang != "" {
		return lang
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
func SetLanguageResolved(explicit string, lookup func(string) string, systemLocale string) Language {
	lang := Resolve(explicit, lookup, systemLocale)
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

// T translates key with optional fmt-style arguments. Missing English entries
// fall back to Vietnamese; an unknown key is returned as a final diagnostic so
// a broken catalog never produces an empty user-facing error.
func T(key string, args ...any) string {
	load()
	lang := CurrentLanguage()
	value := catalogs[lang][key]
	if value == "" {
		value = catalogs[VI][key]
	}
	if value == "" {
		value = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(value, args...)
	}
	return value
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
