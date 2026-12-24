package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// A release starts mail on its defaults, with the internet's own DNS. No file of ur, under any build tag, may do more
// with urMailSettings than declare it with no value, compare it with nil and call it. Only the overlay of the terminal
// mail tests sets it, which lies outside this package, in the server's sidecare2e/testdata.
func TestUrMailSettingsAreNilInARelease(t *testing.T) {
	const name = "urMailSettings"
	if urMailSettings != nil {
		t.Error("a build of ur sets its mail's settings")
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	declared := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, entry.Name(), nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		allowed := map[*ast.Ident]bool{}
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.ValueSpec:
				for _, ident := range node.Names {
					if ident.Name == name && len(node.Values) == 0 {
						allowed[ident] = true
						declared += 1
					}
				}
			case *ast.BinaryExpr:
				left, leftOk := node.X.(*ast.Ident)
				right, rightOk := node.Y.(*ast.Ident)
				if leftOk && rightOk && right.Name == "nil" {
					allowed[left] = true
				}
			case *ast.CallExpr:
				if ident, ok := node.Fun.(*ast.Ident); ok {
					allowed[ident] = true
				}
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			if ident, ok := node.(*ast.Ident); ok && ident.Name == name && !allowed[ident] {
				t.Errorf("%s sets or passes on %s", files.Position(ident.Pos()), name)
			}
			return true
		})
		for _, group := range file.Comments {
			for _, comment := range group.List {
				if strings.HasPrefix(comment.Text, "//go:linkname") && strings.Contains(comment.Text, name) {
					t.Errorf("%s links to %s", files.Position(comment.Pos()), name)
				}
			}
		}
	}
	if declared != 1 {
		t.Errorf("%s is declared %d times with no value", name, declared)
	}
}
