package i18n

import (
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// L6: a catalog value is printed as the user sees it. A backslash followed by n
// written in the JSON as \\n is two characters on screen, not a line break, so
// the catalogs use \n (a real line break once decoded).
//
// backslashNExceptions lists the catalog entries that deliberately carry a
// backslash followed by n (for example a shell snippet shown to the user), keyed
// "lang|key" with the reason. It should stay empty.
var backslashNExceptions = map[string]string{}

// TestCatalogValuesHaveNoLiteralBackslashN fails when a decoded catalog value
// contains a backslash followed by n.
func TestCatalogValuesHaveNoLiteralBackslashN(t *testing.T) {
	used := map[string]bool{}
	for _, lang := range []Language{VI, EN} {
		for key, value := range catalogSnapshot(lang) {
			if !strings.Contains(value, `\n`) {
				continue
			}
			id := string(lang) + "|" + key
			if _, ok := backslashNExceptions[id]; ok {
				used[id] = true
				continue
			}
			t.Errorf("%s: value has a literal backslash-n, use a real line break (\\n in JSON): %q", id, value)
		}
	}
	for id := range backslashNExceptions {
		if !used[id] {
			t.Errorf("stale exception %q: the entry no longer has a literal backslash-n, remove it", id)
		}
	}
}

// TestCatalogKeysAreUsed fails when a catalog key is not named by any string
// literal of the client's code (outside tests). Such a key is dead text: it can
// be removed, or it is a new key that the code does not use yet.
func TestCatalogKeysAreUsed(t *testing.T) {
	_, files, _ := scanClientSources(t)
	literals := map[string]bool{}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if v, err := strconv.Unquote(lit.Value); err == nil {
				literals[v] = true
			}
			return true
		})
	}
	var dead []string
	for _, lang := range []Language{VI, EN} {
		for key := range CatalogKeys(lang) {
			if !literals[key] {
				dead = append(dead, string(lang)+"|"+key)
			}
		}
	}
	sort.Strings(dead)
	for _, d := range dead {
		t.Errorf("catalog key not referenced by the client code: %s (remove it from both catalogs, or use it)", d)
	}
}

// catalogSnapshot returns the decoded catalog of lang (keys to values).
func catalogSnapshot(lang Language) map[string]string {
	out := map[string]string{}
	for key := range CatalogKeys(lang) {
		if v, ok := CatalogValue(lang, key); ok {
			out[key] = v
		}
	}
	return out
}
