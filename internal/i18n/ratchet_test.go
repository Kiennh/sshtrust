package i18n

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// vietnameseLetters are the letters of the Vietnamese alphabet that carry a tone
// or a second mark (the lower-case forms; the test lowers every rune first).
const vietnameseLetters = "àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđ"

func hasVietnamese(s string) bool {
	for _, r := range strings.ToLower(s) {
		if strings.ContainsRune(vietnameseLetters, r) {
			return true
		}
	}
	return false
}

// ratchetExceptions lists the Vietnamese string literals that deliberately stay
// in Go code, keyed by "path|value". The list should only shrink; an entry whose
// literal no longer exists fails the test, so it cannot go stale.
var ratchetExceptions = map[string]string{
	// Answers to the yes/no questions of the CLI. Vietnamese users answer "có"
	// (and "c"/"co"); "y" and "yes" are accepted too. These are input, not text
	// the user reads, so they are not translated.
	"cmd/sshtrust/cmd_servers.go|có": "answer words of the yes/no prompt",
}

// TestVietnameseLiteralsAreInCatalog is the ratchet of docs/vi/dev/plans/i18n.md
// section 8: a user-visible message of the client is a catalog key, so no string
// literal of the CLI and agent packages (outside tests) may carry Vietnamese text
// unless it is listed above with a reason.
func TestVietnameseLiteralsAreInCatalog(t *testing.T) {
	used := map[string]bool{}
	var found []string
	for _, dir := range []string{"../../cmd/sshtrust", "../../internal/agent"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			rel := strings.TrimPrefix(filepath.ToSlash(path), "../../")
			ast.Inspect(file, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil || !hasVietnamese(value) {
					return true
				}
				key := rel + "|" + value
				if _, ok := ratchetExceptions[key]; ok {
					used[key] = true
					return true
				}
				found = append(found, rel+":"+strconv.Itoa(fset.Position(lit.Pos()).Line)+" "+strconv.Quote(value))
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	for _, f := range found {
		t.Errorf("Vietnamese string literal outside the catalog: %s (use i18n.T with a key)", f)
	}
	for key := range ratchetExceptions {
		if !used[key] {
			t.Errorf("stale ratchet exception %q: the literal no longer exists, remove it", key)
		}
	}
}

func TestHasVietnamese(t *testing.T) {
	for s, want := range map[string]bool{
		"cảnh báo: %s":          true,
		"có":                    true,
		"Đã hủy.":               true,
		"plain ASCII text":      false,
		"café":                  true, // accepted: the letter set is shared with French and Spanish
		"Enter · Esc · ↑/↓":     false,
		"SSH_AUTH_SOCK %q":      false,
		"— … → (dash/ellipsis)": false,
	} {
		if got := hasVietnamese(s); got != want {
			t.Errorf("hasVietnamese(%q) = %v, want %v", s, got, want)
		}
	}
}
