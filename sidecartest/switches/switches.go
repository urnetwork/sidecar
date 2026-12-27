// Package switches finds, in a module's source, what a program starts with turned off: each bool setting that its
// default leaves false, and each bool that it declares false. A test holds the list with the reason for each,
// so something finished can't stay off unseen, and a new closed switch turns the test red.
package switches

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

// The folders whose code is no program of ours, or only ever runs in a test.
var skippedDirectories = []string{"third_party", "testdata", "sidecartest", "node_modules"}

// What starts turned off in the module at root, sorted: "<folder> <type>.<field>" for a setting, "<folder> <name>" for a
// declared bool, the module's own folder being ".". skip names more folders to pass over, by their path from root.
//
// A setting counts where its type's name ends in Settings and a function named Default… (or default…) makes one, or its
// name is Enabled, since a gate that a config file opens has no default. A declared bool counts unless its folder declares
// the name twice, under build constraints: then it tells of its platform.
func Closed(root string, skip ...string) ([]string, error) {
	type settings struct{ folder, name string }
	fields := map[settings][]string{}
	made := map[settings]bool{}
	open := map[string]bool{}
	closed := []string{}
	declared := map[string]int{}
	declaredFalse := []string{}
	files := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			name := entry.Name()
			if relative != "." && (strings.HasPrefix(name, ".") || slices.Contains(skippedDirectories, name) || slices.Contains(skip, relative)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, ".pb.go") {
			return nil
		}
		file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		folder := filepath.ToSlash(filepath.Dir(relative))
		for _, declaration := range file.Decls {
			switch declaration := declaration.(type) {
			case *ast.GenDecl:
				for _, spec := range declaration.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						if strings.HasSuffix(spec.Name.Name, "Settings") {
							key := settings{folder: folder, name: spec.Name.Name}
							fields[key] = append(fields[key], boolFields(spec.Type)...)
						}
					case *ast.ValueSpec:
						for i, name := range spec.Names {
							full := folder + " " + name.Name
							declared[full] += 1
							if i < len(spec.Values) && isFalse(spec.Values[i]) {
								declaredFalse = append(declaredFalse, full)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if declaration.Body == nil || !strings.HasPrefix(strings.ToLower(declaration.Name.Name), "default") {
					continue
				}
				ast.Inspect(declaration.Body, func(node ast.Node) bool {
					literal, ok := node.(*ast.CompositeLit)
					if !ok {
						return true
					}
					name, ok := literal.Type.(*ast.Ident)
					if !ok {
						return true
					}
					made[settings{folder: folder, name: name.Name}] = true
					for _, element := range literal.Elts {
						if pair, ok := element.(*ast.KeyValueExpr); ok && !isFalse(pair.Value) {
							if field, ok := pair.Key.(*ast.Ident); ok {
								open[folder+" "+name.Name+"."+field.Name] = true
							}
						}
					}
					return true
				})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, full := range declaredFalse {
		if declared[full] == 1 {
			closed = append(closed, full)
		}
	}
	for key, names := range fields {
		for _, name := range names {
			if full := key.folder + " " + key.name + "." + name; !open[full] && (made[key] || name == "Enabled") {
				closed = append(closed, full)
			}
		}
	}
	slices.Sort(closed)
	return slices.Compact(closed), nil
}

// What differs between the switches found and those that a list accounts for: found without a reason, and listed though
// they are on or gone.
func Compare(found []string, reasons map[string]string) (unlisted []string, stale []string) {
	for _, name := range found {
		if reasons[name] == "" {
			unlisted = append(unlisted, name)
		}
	}
	for name := range reasons {
		if !slices.Contains(found, name) {
			stale = append(stale, name)
		}
	}
	slices.Sort(stale)
	return unlisted, stale
}

func boolFields(expression ast.Expr) []string {
	names := []string{}
	if structure, ok := expression.(*ast.StructType); ok {
		for _, field := range structure.Fields.List {
			if kind, ok := field.Type.(*ast.Ident); ok && kind.Name == "bool" {
				for _, name := range field.Names {
					names = append(names, name.Name)
				}
			}
		}
	}
	return names
}

func isFalse(expression ast.Expr) bool {
	name, ok := expression.(*ast.Ident)
	return ok && name.Name == "false"
}
