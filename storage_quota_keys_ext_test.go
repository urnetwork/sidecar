//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The limits a held store's engines read by name, found in their source, are StorageQuotaSettings' EngineLimitKeys: one
// an engine starts to read would otherwise read 0, not included, while nothing is enforced, and refuse what it bounds.

package sidecar_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The keys directory's non-test files index a QuotaLimits' Limits by: a string constant of the package, or a variable
// some such constant is assigned to in the same file.
func storageQuotaKeysReadIn(t *testing.T, directory string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(directory, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	files := []*ast.File{}
	constants := map[string]string{}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fileSet, path, source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
		ast.Inspect(file, func(node ast.Node) bool {
			spec, ok := node.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, value := range spec.Values {
				literal, ok := value.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING || len(spec.Names) <= i {
					continue
				}
				if text, err := strconv.Unquote(literal.Value); err == nil {
					constants[spec.Names[i].Name] = text
				}
			}
			return true
		})
	}
	keys := map[string]bool{}
	for _, file := range files {
		// each variable's string constants, by the names assigned to it in the file
		assigned := map[string][]string{}
		ast.Inspect(file, func(node ast.Node) bool {
			if assignment, ok := node.(*ast.AssignStmt); ok && len(assignment.Lhs) == len(assignment.Rhs) {
				for i := range assignment.Lhs {
					left, leftOk := assignment.Lhs[i].(*ast.Ident)
					right, rightOk := assignment.Rhs[i].(*ast.Ident)
					if leftOk && rightOk {
						assigned[left.Name] = append(assigned[left.Name], right.Name)
					}
				}
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			index, ok := node.(*ast.IndexExpr)
			if !ok {
				return true
			}
			if selector, ok := index.X.(*ast.SelectorExpr); !ok || selector.Sel.Name != "Limits" {
				return true
			}
			names := []string{}
			switch key := index.Index.(type) {
			case *ast.BasicLit:
				if text, err := strconv.Unquote(key.Value); err == nil {
					keys[text] = true
					return true
				}
			case *ast.Ident:
				if _, ok := constants[key.Name]; ok {
					names = append(names, key.Name)
				} else {
					names = assigned[key.Name]
				}
			}
			if len(names) == 0 {
				t.Errorf("%s reads a limit by a key this test does not follow", fileSet.Position(index.Pos()))
			}
			for _, name := range names {
				if text, ok := constants[name]; ok {
					keys[text] = true
				} else {
					t.Errorf("%s reads a limit by %s, which is no string constant of the package", fileSet.Position(index.Pos()), name)
				}
			}
			return true
		})
	}
	return slices.Sorted(maps.Keys(keys))
}

func TestStorageQuotaKnowsEveryLimitAnEngineReads(t *testing.T) {
	// read by no held store's engine: the write budget's weight, which a holder has none of, and a spent network's read
	// rate, which a local store's reads never meet
	others := []string{"store_weight", "evs_unpaid_read_rate"}
	read := slices.Concat(storageQuotaKeysReadIn(t, "evsservice"), storageQuotaKeysReadIn(t, "gkmservice"))
	known := slices.Concat(sidecar.DefaultStorageQuotaSettings().EngineLimitKeys, others)
	slices.Sort(read)
	slices.Sort(known)
	if !slices.Equal(slices.Compact(read), known) {
		t.Fatalf("the engines read %v, StorageQuota knows %v", read, known)
	}
}
