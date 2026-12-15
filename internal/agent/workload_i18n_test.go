package agent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/i18n"
)

var wlPlaceholder = regexp.MustCompile(`\{[0-9]+\}`)

// TestWorkloadCatalogsMatch: vi and en have the same keys and the same
// placeholders, and no English text is empty.
func TestWorkloadCatalogsMatch(t *testing.T) {
	vi := WorkloadCatalogKeys(i18n.VI)
	en := WorkloadCatalogKeys(i18n.EN)
	if len(vi) == 0 {
		t.Fatal("empty vi catalog")
	}
	for k, v := range vi {
		e, ok := en[k]
		if !ok {
			t.Errorf("%s missing in en", k)
			continue
		}
		if strings.TrimSpace(e) == "" {
			t.Errorf("%s is empty in en", k)
		}
		if !equalStrings(wlPlaceholder.FindAllString(v, -1), wlPlaceholder.FindAllString(e, -1)) {
			t.Errorf("%s: placeholders differ: vi %q en %q", k, v, e)
		}
	}
	for k := range en {
		if _, ok := vi[k]; !ok {
			t.Errorf("%s missing in vi", k)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

// wlSourceFiles are the client files that name catalog keys.
var wlSourceFiles = []string{
	"workload.go", "workload_token.go", "workload_api.go", "workload_ssh.go", "workload_i18n.go",
}

// TestWorkloadKeysAreUsedAndDefined: every key named in the workload code exists
// in the catalog, and every catalog key is named somewhere (the wl.status.*
// keys are built from a status word, so they are matched by prefix).
func TestWorkloadKeysAreUsedAndDefined(t *testing.T) {
	files := append([]string(nil), wlSourceFiles...)
	files = append(files, filepath.Join("..", "..", "cmd", "sshtrust", "cmd_workload.go"),
		filepath.Join("..", "..", "cmd", "sshtrust", "spec.go"))

	keyLike := regexp.MustCompile(`^(wl\.[a-z_.]+[a-z_]|cmd\.workload[a-z_.]*[a-z_])$`)
	used := map[string]bool{}
	for _, f := range files {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, err := strconv.Unquote(lit.Value)
			if err == nil && keyLike.MatchString(v) {
				used[v] = true
			}
			return true
		})
	}

	cat := WorkloadCatalogKeys(i18n.VI)
	for k := range used {
		if _, ok := cat[k]; !ok {
			t.Errorf("key %s is used by the code but not in the catalog", k)
		}
	}
	for k := range cat {
		if used[k] || strings.HasPrefix(k, "wl.status.") {
			continue
		}
		t.Errorf("catalog key %s is not used by the workload code", k)
	}
}

// TestWorkloadTextSubstitutesOnce: an argument is inserted once and never read as
// a placeholder or a format, and the language follows the process setting.
func TestWorkloadTextSubstitutesOnce(t *testing.T) {
	useLanguage(t, i18n.EN)
	got := WorkloadText("wl.err.entry_pending", "{1}%d%s")
	if !strings.Contains(got, "{1}%d%s") {
		t.Fatalf("argument was rewritten: %q", got)
	}
	if got := WorkloadText("no.such.key"); got != "no.such.key" {
		t.Fatalf("unknown key = %q", got)
	}
	en := WorkloadText("wl.status.pending")
	useLanguage(t, i18n.VI)
	if vi := WorkloadText("wl.status.pending"); vi == en {
		t.Fatalf("language not followed: %q", vi)
	}
}
