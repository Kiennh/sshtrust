package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every ErrCode* constant is listed in ErrorCodes and the other way round: a
// code added to the contract but not to the list would be missing from the
// OpenAPI enum (checked in internal/server) and from client catalogs.
func TestErrorCodesListMatchesConstants(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "types.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]string{} // value -> name
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if !strings.HasPrefix(n.Name, "ErrCode") || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s is not a string literal", n.Name)
				}
				v, _ := strconv.Unquote(lit.Value)
				if prev, dup := consts[v]; dup {
					t.Errorf("%s and %s share the value %q", n.Name, prev, v)
				}
				consts[v] = n.Name
			}
		}
	}
	if len(consts) < 50 {
		t.Fatalf("parsed only %d ErrCode constants: the test is broken", len(consts))
	}
	listed := map[string]bool{}
	snake := regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)
	for _, c := range ErrorCodes {
		if listed[c] {
			t.Errorf("ErrorCodes lists %q twice", c)
		}
		listed[c] = true
		if _, ok := consts[c]; !ok {
			t.Errorf("ErrorCodes has %q, which no ErrCode* constant defines", c)
		}
		if !snake.MatchString(c) {
			t.Errorf("code %q is not snake_case", c)
		}
	}
	for v, name := range consts {
		if !listed[v] {
			t.Errorf("%s (%q) is missing from ErrorCodes", name, v)
		}
	}
}

func TestErrProofClockSkew(t *testing.T) {
	// Same text as before the sentinel existed: clients may show it.
	if got, want := ErrProofClockSkew.Error(), "proof timestamp outside ±2m0s"; got != want {
		t.Fatalf("message %q, want %q", got, want)
	}
}
