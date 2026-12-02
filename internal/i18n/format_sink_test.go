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

// formatSinks maps the printf-style functions of fmt and log to the index of
// their format argument.
var formatSinks = map[string]int{
	"fmt.Printf": 0, "fmt.Sprintf": 0, "fmt.Errorf": 0,
	"fmt.Fprintf": 1, "fmt.Appendf": 1,
	"log.Printf": 0, "log.Fatalf": 0, "log.Panicf": 0,
}

// trustedFormat reports whether e may be the format argument of a printf-style
// call. Two forms are trusted: a string literal, and i18n.T(key) with only the
// key, whose catalog text is a format that the caller fills in with arguments.
// Anything else (i18n.T with values, fmt.Sprintf, concatenation, a variable)
// can carry untrusted data into the format, which turns a URL such as
// redirect_uri=http%3A%2F%2F... into garbage like http%!A(MISSING)%!F(MISSING).
func trustedFormat(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok || len(x.Args) != 1 {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && pkg.Name == "i18n" && sel.Sel.Name == "T"
	}
	return false
}

// printfLikeType reports whether a function type has the shape of a printf
// wrapper: a format string followed by ...any.
func printfLikeType(ft *ast.FuncType) bool {
	if ft.Params == nil {
		return false
	}
	var types []ast.Expr
	for _, f := range ft.Params.List {
		n := len(f.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			types = append(types, f.Type)
		}
	}
	if len(types) != 2 {
		return false
	}
	first, ok := types[0].(*ast.Ident)
	if !ok || first.Name != "string" {
		return false
	}
	variadic, ok := types[1].(*ast.Ellipsis)
	if !ok {
		return false
	}
	elt, ok := variadic.Elt.(*ast.Ident)
	return ok && elt.Name == "any"
}

// formatViolations checks the files of one scan together, because they share
// the printf wrappers. A printf wrapper is a function (declaration or literal)
// of the printfLikeType shape, or a named struct field or parameter of that
// type (the CLI's Login.Out). A wrapper forwards its own format parameter to a
// sink; that forwarding is allowed because every call of the wrapper is checked
// instead, by name. A printf-style function type anywhere else cannot be checked
// and is a violation. It returns "pos: description" strings.
func formatViolations(fset *token.FileSet, files []*ast.File) []string {
	wrappers := map[string]bool{}
	allowedTypes := map[*ast.FuncType]bool{}
	forwarded := map[*ast.CallExpr]bool{}
	forwarder := func(ft *ast.FuncType, body *ast.BlockStmt) {
		if body == nil || ft.Params == nil || len(ft.Params.List) == 0 || len(ft.Params.List[0].Names) == 0 {
			return
		}
		// The format parameter is trusted by construction: every call of the
		// wrapper is checked. So any call inside the body that receives it (as
		// the format or as an argument) is fine.
		param := ft.Params.List[0].Names[0].Name
		ast.Inspect(body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for _, arg := range call.Args {
				if id, ok := arg.(*ast.Ident); ok && id.Name == param {
					forwarded[call] = true
				}
			}
			return true
		})
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				allowedTypes[x.Type] = true
				if printfLikeType(x.Type) {
					wrappers[x.Name.Name] = true
					forwarder(x.Type, x.Body)
				}
			case *ast.FuncLit:
				if printfLikeType(x.Type) {
					allowedTypes[x.Type] = true
					forwarder(x.Type, x.Body)
				}
			case *ast.Field:
				if ft, ok := x.Type.(*ast.FuncType); ok && printfLikeType(ft) && len(x.Names) > 0 {
					allowedTypes[ft] = true
					for _, name := range x.Names {
						wrappers[name.Name] = true
					}
				}
			}
			return true
		})
	}
	var out []string
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if forwarded[x] {
					return true
				}
				idx, name, ok := formatArgOf(x, wrappers)
				if !ok || idx >= len(x.Args) || trustedFormat(x.Args[idx]) {
					return true
				}
				out = append(out, fset.Position(x.Pos()).String()+": "+name+" format is not a literal or i18n.T(key)")
			case *ast.FuncType:
				if !allowedTypes[x] && printfLikeType(x) {
					out = append(out, fset.Position(x.Pos()).String()+": printf-style function type outside a named field or literal; use a named field of func(text string)")
				}
			}
			return true
		})
	}
	return out
}

// formatArgOf returns the index of the format argument of a call to a printf
// sink or to a printf wrapper of the scan, and the callee's name for reports.
func formatArgOf(call *ast.CallExpr, wrappers map[string]bool) (int, string, bool) {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		if wrappers[fn.Name] {
			return 0, fn.Name, true
		}
	case *ast.SelectorExpr:
		if pkg, ok := fn.X.(*ast.Ident); ok {
			if idx, ok := formatSinks[pkg.Name+"."+fn.Sel.Name]; ok {
				return idx, pkg.Name + "." + fn.Sel.Name, true
			}
		}
		if wrappers[fn.Sel.Name] {
			return 0, fn.Sel.Name, true
		}
	}
	return 0, "", false
}

// scanClientSources parses the non-test Go files of the client packages.
func scanClientSources(t *testing.T) (*token.FileSet, []*ast.File, []string) {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	var names []string
	for _, dir := range []string{"../../cmd/sshtrust", "../../internal/agent"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			files = append(files, file)
			names = append(names, path)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	return fset, files, names
}

// TestTranslatedTextIsNeverAFormat is the static guard of the printing rule:
// translated text (which may contain untrusted data) is printed with %s or
// Print, never used as the format of a printf-style call. Only the client's
// own packages are scanned.
func TestTranslatedTextIsNeverAFormat(t *testing.T) {
	fset, files, _ := scanClientSources(t)
	if len(files) == 0 {
		t.Fatal("no client sources found")
	}
	for _, v := range formatViolations(fset, files) {
		t.Errorf("translated text used as a format: %s (print it with %%s, or pass i18n.T(key) and the values as arguments)", v)
	}
}

// TestFormatGuardDetectsTheBug checks the guard itself on the shapes that made
// the output break, so a weakened guard cannot pass the repository scan silently.
func TestFormatGuardDetectsTheBug(t *testing.T) {
	cases := []struct {
		name string
		body string
		bad  int
	}{
		{"printf of translated text with values", `fmt.Fprintf(w, i18n.T("k", u))`, 1},
		{"Sprintf of translated text as format", `fmt.Errorf(fmt.Sprintf(i18n.T("k"), u))`, 1},
		{"variable format", `fmt.Fprintf(w, f, a)`, 1},
		{"wrapper called with a variable format", `warn(f, u)`, 1},
		{"key with arguments is fine", `fmt.Fprintf(w, i18n.T("k"), u)`, 0},
		{"literal format is fine", `fmt.Fprintf(w, "%s\n", u)`, 0},
		{"wrapper called with a key is fine", `warn(i18n.T("k"), u)`, 0},
		{"named printf field, translated text as format (M2)", `t.Out(i18n.T("k", u) + "\n")`, 1},
		{"named printf field, translated text as argument is fine", `t.Out("%s\n", i18n.T("k", u))`, 0},
		{"printf-style variable", `var out func(f string, a ...any); _ = out`, 1},
		{"text function variable is fine", `var out func(text string); _ = out`, 0},
		{"forwarding literal is fine", `g := func(f string, a ...any) { fmt.Fprintf(w, f, a...) }; _ = g`, 0},
	}
	for _, tc := range cases {
		src := "package p\n" +
			"type T struct{ Out func(format string, a ...any) }\n" +
			"var t T\n" +
			"func warn(format string, a ...any) {}\n" +
			"func f(w any, u, f string, a ...any) {\n" + tc.body + "\n}\n"
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "case.go", src, 0)
		if err != nil {
			t.Fatalf("%s: parse: %v", tc.name, err)
		}
		if got := len(formatViolations(fset, []*ast.File{file})); got != tc.bad {
			t.Errorf("%s: %d violations, want %d (%s)", tc.name, got, tc.bad, strconv.Quote(tc.body))
		}
	}
}
