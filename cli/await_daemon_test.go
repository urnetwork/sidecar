// A daemon method whose work has no bound of its own, Long or Finishes, is awaited: callDaemon ends every call after
// CallTimeout, and the daemon stops a Long method its caller left, so ur would cut off the work it asked for.

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestMethodsWithoutABoundAreAwaited(t *testing.T) {
	started := startTestUrDaemon(t, shortTestDirectory(t), nil)
	unbounded := map[string]bool{}
	for _, method := range urDaemonMethods("default", &urDaemonNetwork{daemon: started.daemon}, osKeyStoreKeyFile, nil) {
		unbounded[method.Name] = method.Long || method.Finishes
	}
	if !unbounded[urMethodEvsErase] || !unbounded[urMethodEvsName] || unbounded[urMethodStatus] {
		t.Fatalf("the methods without a bound read as %v", unbounded)
	}

	// the method names the root package gives, then ur's own constants
	names := map[string]string{}
	named := regexp.MustCompile(`(?m)^\s*(?:const )?(\w*Method\w*)\s*=\s*"([^"]+)"`)
	roots, err := filepath.Glob("../*.go")
	if err != nil || len(roots) == 0 {
		t.Fatalf("the root package's files: %d, %v", len(roots), err)
	}
	for _, path := range roots {
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range named.FindAllStringSubmatch(string(source), -1) {
			names["sidecar."+match[1]] = match[2]
		}
	}
	nameOf := func(value ast.Expr) string {
		switch value := value.(type) {
		case *ast.BasicLit:
			text, _ := strconv.Unquote(value.Value)
			return text
		case *ast.Ident:
			return names[value.Name]
		case *ast.SelectorExpr:
			if from, ok := value.X.(*ast.Ident); ok {
				return names[from.Name+"."+value.Sel.Name]
			}
		}
		return ""
	}
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files, positions := []*ast.File{}, token.NewFileSet()
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(positions, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
		ast.Inspect(file, func(node ast.Node) bool {
			if spec, ok := node.(*ast.ValueSpec); ok && len(spec.Names) == len(spec.Values) {
				for i, name := range spec.Names {
					if value := nameOf(spec.Values[i]); value != "" {
						names[name.Name] = value
					}
				}
			}
			return true
		})
	}
	called := 0
	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			if function, ok := call.Fun.(*ast.SelectorExpr); !ok || function.Sel.Name != "callDaemon" {
				return true
			}
			method := nameOf(call.Args[1])
			if method != "" {
				called += 1
			}
			if unbounded[method] {
				t.Errorf("%s: %s has no bound of its own and is called under CallTimeout: use awaitDaemon", positions.Position(call.Pos()), method)
			}
			return true
		})
	}
	if called == 0 {
		t.Fatal("no call of a daemon method was found")
	}
}
