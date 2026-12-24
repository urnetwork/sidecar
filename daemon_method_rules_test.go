//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The table of the daemon's methods (daemon_method_rules.go) against the code: every DaemonMethod that names itself by
// a constant has a row, and a row that gives content or a secret names what stands before an agent's shell. The cli's
// TestDaemonMethodsHaveTheirRules holds the methods ur daemon registers to it, with those whose names a loop gives.

package sidecar

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A row that gives content or a secret says what holds an agent's shell off, but for the few whose secret is made for
// the caller, each with why.
func TestDaemonMethodRulesNameWhatHolds(t *testing.T) {
	open := map[string]string{
		"gateway.run_token": "a token for a harness that an agent's own command starts, bound to that child and the runs above it",
		"gateway.key":       "a minute's key that proves the gateway's port to ur gateway token and ur gateway run, which a harness runs",
	}
	for name, rule := range daemonMethodRules {
		gives, held := rule.Gives()
		if why := open[name]; gives && !held && why == "" {
			t.Errorf("%s gives content or a secret and nothing holds an agent's shell off", name)
		} else if why != "" && (!gives || held) {
			t.Errorf("%s needs no exception any more", name)
		}
		if rule&methodGuarded != 0 && rule&methodPersonOnly != 0 {
			t.Errorf("%s is guarded and the person's alone", name)
		}
	}
}

// Every DaemonMethod literal of the core, the cli and the mcp package whose name is a constant has a row.
func TestDaemonMethodLiteralsHaveRows(t *testing.T) {
	constants, names := map[string]string{}, map[string]string{}
	files := []*ast.File{}
	set := token.NewFileSet()
	for _, pattern := range []string{"*.go", "cli/*.go", "mcp/*.go"} {
		paths, err := filepath.Glob(pattern)
		if err != nil || len(paths) == 0 {
			t.Fatalf("%s: %v", pattern, err)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
		}
	}
	text := func(expression ast.Expr) string {
		if literal, ok := expression.(*ast.BasicLit); ok && literal.Kind == token.STRING {
			value, _ := strconv.Unquote(literal.Value)
			return value
		}
		return ""
	}
	// the packages' own constants: a function's may have a parameter's name
	for _, file := range files {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range general.Specs {
				spec, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range spec.Names {
					if i < len(spec.Values) && text(spec.Values[i]) != "" {
						constants[name.Name] = text(spec.Values[i])
					}
				}
			}
		}
	}
	isMethod := func(expression ast.Expr) bool {
		if star, ok := expression.(*ast.StarExpr); ok {
			expression = star.X
		}
		switch expression := expression.(type) {
		case *ast.Ident:
			return expression.Name == "DaemonMethod"
		case *ast.SelectorExpr:
			return expression.Sel.Name == "DaemonMethod"
		}
		return false
	}
	take := func(literal *ast.CompositeLit) {
		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if key, ok := pair.Key.(*ast.Ident); !ok || key.Name != "Name" {
				continue
			}
			name := text(pair.Value)
			switch value := pair.Value.(type) {
			case *ast.Ident:
				name = constants[value.Name]
			case *ast.SelectorExpr:
				name = constants[value.Sel.Name]
			}
			// a name a parameter or a loop gives is the cli's test's to find
			if name != "" {
				names[name] = set.Position(literal.Pos()).String()
			}
		}
	}
	for _, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if isMethod(literal.Type) {
				take(literal)
			}
			if array, ok := literal.Type.(*ast.ArrayType); ok && isMethod(array.Elt) {
				for _, element := range literal.Elts {
					if element, ok := element.(*ast.CompositeLit); ok && element.Type == nil {
						take(element)
					}
				}
			}
			return true
		})
	}
	if len(names) < 350 {
		t.Fatalf("only %d methods found: the test reads the code no more", len(names))
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if _, ok := DaemonMethodRuleOf(name); !ok {
			t.Errorf("%s (%s) has no row in daemon_method_rules.go: say what it gives and what holds an agent's shell off", name, names[name])
		}
	}
}
