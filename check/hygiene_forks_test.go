//go:build sidecar_check

// §4.7's patched libraries, the names (QD-193): a file that builds off js names nothing that only a fork in third_party/
// has. Go ignores a dependency's replaces, so a project that requires the published root or smtpproof links the
// upstreams, where such a name does not compile. The release fixture proves the whole of it (§4.9), over hours; this
// reads the source alone, so make check says it the same day.
//
// A name added to a fork goes into forkOnlyNames, as its URNETWORK.md says. The other four forks have none: go-tdx-guest,
// go-sev-guest and rrule-go are as published, and google/logger's shim holds only names upstream has. js is left out,
// since upstream's mox does not build there.

package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// What a fork's package adds to its upstream's.
type forkOnly struct {
	// the name in the package's clause
	clauseName string
	// declared in the package: types, functions, variables
	names []string
	// of the package's types, read in the files that import it, whatever the value's type
	methods []string
}

// By import path: third_party's exported names that upstream lacks at the versions go.mod requires.
var forkOnlyNames = map[string]forkOnly{
	"github.com/emersion/go-smtp": {
		clauseName: "smtp",
		names:      []string{"ErrServeConnNotTls", "ServeConnOptions"},
		methods:    []string{"ServeConn", "ServeTlsConn"},
	},
	"github.com/mjl-/mox/dns": {
		clauseName: "dns",
		names:      []string{"DNSError", "Result", "TLSA", "TLSAMatchType", "TLSASelector", "TLSAUsage"},
	},
}

// The one use that compiles against upstream, by file and name.
var forkOnlyExceptions = map[string]string{
	"mail_smtp_serve.go ServeTlsConn": "called on an interface of the file's own, which upstream's server does not meet, so there a session refuses",
}

// Whether a file builds on js alone.
func (self *sourceFile) jsOnly() bool {
	name := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(self.path), ".go"), "_wasm")
	return strings.HasSuffix(name, "_js") || self.constraint != nil && requiresTag(self.constraint, "js")
}

// Each use of a name that only a fork has, by the key an exception is listed under, with its site.
func (self *repository) forkOnlyUses(t testing.TB) map[string][]string {
	t.Helper()
	uses := map[string][]string{}
	for _, file := range self.sourceFiles(t) {
		if file.isTest || file.jsOnly() {
			continue
		}
		// by the name the package has in this file, aliases included
		packages := map[string]forkOnly{}
		methods := map[string]bool{}
		for _, spec := range file.syntax.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			added, fork := forkOnlyNames[importPath]
			if !fork {
				continue
			}
			name := added.clauseName
			if spec.Name != nil {
				name = spec.Name.Name
			}
			packages[name] = added
			for _, method := range added.methods {
				methods[method] = true
			}
		}
		if len(packages) == 0 {
			continue
		}
		ast.Inspect(file.syntax, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			used := methods[selector.Sel.Name]
			if packageIdent, ok := selector.X.(*ast.Ident); ok {
				used = used || slices.Contains(packages[packageIdent.Name].names, selector.Sel.Name)
			}
			if used {
				key := path.Join(file.packageName, filepath.Base(file.path)) + " " + selector.Sel.Name
				uses[key] = append(uses[key], findingf("%s:%d", self.displayPath(file.path), file.fileSet.Position(selector.Pos()).Line))
			}
			return true
		})
	}
	return uses
}

// A use that no exception lists.
func (self *repository) forkOnlyFindings(t testing.TB) []string {
	t.Helper()
	findings := []string{}
	uses := self.forkOnlyUses(t)
	for _, key := range slices.Sorted(maps.Keys(uses)) {
		if _, listed := forkOnlyExceptions[key]; listed {
			continue
		}
		_, name, _ := strings.Cut(key, " ")
		for _, site := range uses[key] {
			findings = append(findings, findingf("%s: only the fork in third_party/ has %s, so a project that requires this module does not compile (§4.7)", site, name))
		}
	}
	return findings
}

// What the package of a fork declares off js at its top, its types' methods too, read from the fork's own folder.
func (self *repository) forkDeclaredNames(t testing.TB, importPath string) map[string]bool {
	t.Helper()
	directory := ""
	for modulePath, forkDirectory := range forkReplaces {
		if within, found := strings.CutPrefix(importPath, modulePath); found {
			directory = filepath.Join(self.topDirectory, forkDirectory, within)
		}
	}
	paths, err := filepath.Glob(filepath.Join(directory, "*.go"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("%s has no files in %q: %v", importPath, directory, err)
	}
	names := map[string]bool{}
	for _, filePath := range paths {
		expression, err := fileBuildConstraint(filePath)
		if err != nil {
			t.Fatal(err)
		}
		file := &sourceFile{path: filePath, constraint: expression}
		if file.jsOnly() || strings.HasSuffix(filePath, "_test.go") {
			continue
		}
		syntax, err := parser.ParseFile(token.NewFileSet(), filePath, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range syntax.Decls {
			switch typed := declaration.(type) {
			case *ast.FuncDecl:
				names[typed.Name.Name] = true
			case *ast.GenDecl:
				for _, spec := range typed.Specs {
					switch typed := spec.(type) {
					case *ast.TypeSpec:
						names[typed.Name.Name] = true
					case *ast.ValueSpec:
						for _, name := range typed.Names {
							names[name.Name] = true
						}
					}
				}
			}
		}
	}
	return names
}

// The table and its exceptions hold no more than there is: each name is in the fork, off js, and each exception is used.
func TestForkOnlyNamesAreTheForks(t *testing.T) {
	repository := openThisCheckout(t)
	uses := repository.forkOnlyUses(t)
	for key := range forkOnlyExceptions {
		if len(uses[key]) == 0 {
			t.Errorf("the exception %q matches nothing: remove it", key)
		}
	}
	for importPath, added := range forkOnlyNames {
		declared := repository.forkDeclaredNames(t, importPath)
		for _, name := range slices.Concat(added.names, added.methods) {
			t.Log(importPath, name)
			if !declared[name] {
				t.Errorf("%s declares no %s off js: take it out of forkOnlyNames", importPath, name)
			}
		}
	}
}
