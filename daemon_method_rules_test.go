//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The table of the daemon's methods (daemon_method_rules.go) against the code: every DaemonMethod that names itself by
// a constant has a row, and a row that gives content or a secret names what stands before an agent's shell. The cli's
// TestDaemonMethodsHaveTheirRules holds the methods ur daemon registers to it, with those whose names a loop gives.

package sidecar

import (
	"errors"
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

// Every method with a row either needs the person's own yes or stands once under the reason why it needs none
// (daemon_method_confirms.go; owner decision 1171): a method added later fails here until somebody has decided it.
func TestEveryDaemonMethodHasAnAnswer(t *testing.T) {
	whys := map[string][]string{}
	for why, names := range daemonMethodsWithoutConfirm {
		for _, name := range names {
			whys[name] = append(whys[name], why)
			if _, ok := daemonMethodRules[name]; !ok {
				t.Errorf("%s has a reason, and no such method has a row", name)
			}
		}
	}
	for name, rule := range daemonMethodRules {
		switch why := whys[name]; {
		case rule.Confirms() && len(why) != 0:
			t.Errorf("%s needs a confirmation, and stands under why it doesn't: %q", name, why)
		case !rule.Confirms() && len(why) == 0:
			t.Errorf("%s has no answer: does it need the person's own yes? Make it a Confirm method, or put it under the reason in daemon_method_confirms.go", name)
		case !rule.Confirms() && len(why) != 1:
			t.Errorf("%s stands under %d reasons: %q", name, len(why), why)
		}
		if slices.Contains(whys[name], daemonNeedsNoYesPersonAlone) != (!rule.Confirms() && rule&methodPersonOnly != 0) {
			t.Errorf("%s: the reason %q and its row don't agree", name, daemonNeedsNoYesPersonAlone)
		}
	}
	// what owner decision 1171 asks a yes for
	for _, name := range []string{
		"bridge.discovery", "burner.pause", "burner.rotate", "enroll", "evs.rekey.start", "id.rm", "keychain.pass",
		"keychain.rotate", "keys.rotate", "logout", "mail.enable", "pair", "share.add", "socket.dial", "socket.listen",
		"tun.down", "tun.up",
	} {
		if !daemonMethodRules[name].Confirms() {
			t.Errorf("%s needs no confirmation", name)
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

// Whom a project's admins gave access is the person's to read and to end: the daemon asks no agent and no program.
func TestRepoAccessIsAnsweredToAPersonAlone(t *testing.T) {
	for _, method := range []*DaemonMethod{{Name: "directory.access"}, {Name: "directory.access.end", Confirm: true}} {
		rule, ruled := DaemonMethodRuleOf(method.Name)
		if !ruled || !DaemonMethodRefusesAgents(method.Name) {
			t.Errorf("%s is answered to an agent", method.Name)
		}
		if method.Confirm {
			rule |= methodPersonOnly
		}
		if _, err := ruledCallContext(t.Context(), rule, ruled, daemonNoGuard{}); !errors.Is(err, ErrDaemonMethodPersonOnly) {
			t.Errorf("%s from an agent's shell: %v", method.Name, err)
		}
		if _, err := (&Daemon{}).ruledContext(withSidecarProgramCaller(t.Context()), method, &DaemonCall{Confirmed: true}); !errors.Is(err, ErrDaemonMethodPersonOnly) {
			t.Errorf("%s from a program: %v", method.Name, err)
		}
	}
	if _, err := (&Daemon{}).ruledContext(withSidecarProgramCaller(t.Context()), &DaemonMethod{Name: "directory.projects"}, &DaemonCall{}); !errors.Is(err, ErrDaemonMethodPersonOnly) {
		t.Errorf("the projects, from a program: %v", err)
	}
}
