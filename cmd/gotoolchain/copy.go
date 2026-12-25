// The copy of Go's own compiler and linker (DESIGN-COMPUTE.md §58.3, D-WASM-1; CO-193). Go refuses its cmd/ packages to
// other modules, so its own build copies them under another import path (cmd/dist/buildtool.go). This does the same from
// the pinned release, by the same list, and keeps the wasm backend alone. The copy is an output of the release build: it
// is checked against toolchain.sum and never committed or edited.

package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The module path of the copy. It has no host, as Go's own "bootstrap" has none, so nothing can require or fetch it.
const copyModulePath = "urgotool"

// The one architecture the copied tools write.
const targetArch = "wasm"

// The commands of cmd/dist's list that a Go app doesn't need: no assembly and no cgo (§58.3).
var leftOutCommands = []string{"cmd/asm", "cmd/cgo"}

// cmd/dist leaves the same files out (ignorePrefixes, ignoreSuffixes).
var leftOutPrefixes = []string{".", "_", "#"}
var leftOutSuffixes = []string{"_test.s", "_test.go", ".pgo", "~"}

// Go's flag package is copied too, so the tools have one of their own. The linker's package variables claim their flags as
// a program starts, and ur links the tools (embed.go): on the standard library's one flag set those names would stand
// among the names of everything else in ur.
var ownDirectories = []bootstrapDirectory{{path: "flag"}}

// The build tag that Go's own copy is built with: the tools then report nothing to Go's telemetry. It is settled in the
// copy, since a tag of a whole build would reach the standard library too.
const bootstrapTag = "compiler_bootstrap"

// The tag of cmd/dist's first go command, which stands beside the other in some files. The copy is no part of that one.
const goCommandBootstrapTag = "cmd_go_bootstrap"

// The two commands' documentation, which is of package main. The copy makes a package of each command (tool/), and a
// folder holds one package.
var leftOutFiles = []string{"cmd/compile/doc.go", "cmd/link/doc.go"}

// One directory of cmd/dist's list, relative to GOROOT/src.
type bootstrapDirectory struct {
	path string
	// true for an entry that ends with /...
	recursive bool
}

// Reads bootstrapDirs from the release's own cmd/dist/buildtool.go, so that the copy follows Go's list, and keeps the
// entries under cmd/ and internal/. The others are public packages of the standard library, which the release that builds
// the copy has already.
func readBootstrapDirectories(source fs.FS) ([]bootstrapDirectory, error) {
	const listPath = "cmd/dist/buildtool.go"
	content, err := fs.ReadFile(source, listPath)
	if err != nil {
		return nil, err
	}
	fileSet := token.NewFileSet()
	file, err := parser.ParseFile(fileSet, listPath, content, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	directories := []bootstrapDirectory{}
	for _, decl := range file.Decls {
		genDecl, ok := decl.(*ast.GenDecl)
		if !ok || genDecl.Tok != token.VAR {
			continue
		}
		for _, spec := range genDecl.Specs {
			valueSpec := spec.(*ast.ValueSpec)
			if len(valueSpec.Names) != 1 || valueSpec.Names[0].Name != "bootstrapDirs" || len(valueSpec.Values) != 1 {
				continue
			}
			list, ok := valueSpec.Values[0].(*ast.CompositeLit)
			if !ok {
				return nil, fmt.Errorf("%s: bootstrapDirs is no list", listPath)
			}
			for _, element := range list.Elts {
				literal, ok := element.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return nil, fmt.Errorf("%s: bootstrapDirs holds something other than a string", listPath)
				}
				entry, err := strconv.Unquote(literal.Value)
				if err != nil {
					return nil, err
				}
				directory, recursive := strings.CutSuffix(entry, "/...")
				if !strings.HasPrefix(directory, "cmd/") && !strings.HasPrefix(directory, "internal/") {
					continue
				}
				if slices.ContainsFunc(leftOutCommands, func(command string) bool { return isUnder(directory, command) }) {
					continue
				}
				directories = append(directories, bootstrapDirectory{path: directory, recursive: recursive})
			}
		}
	}
	if len(directories) == 0 {
		return nil, fmt.Errorf("%s: no bootstrapDirs", listPath)
	}
	return directories, nil
}

// True for the directory itself and for everything beneath it.
func isUnder(name string, directory string) bool {
	return name == directory || strings.HasPrefix(name, directory+"/")
}

// True for a backend of another architecture. cmd/internal/obj has them too, and keeps them: the compiler's operation
// table (ssa/opGen.go) names the registers of every architecture.
func isOtherBackend(directory string, backends []string) bool {
	for _, base := range []string{"cmd/compile/internal/", "cmd/link/internal/"} {
		name, ok := strings.CutPrefix(directory, base)
		if ok && slices.Contains(backends, name) && name != targetArch {
			return true
		}
	}
	return false
}

// The architectures with a backend of their own in both tools. Both have a package for each, under the same name.
func readBackends(source fs.FS) ([]string, error) {
	namesOf := func(directory string) (map[string]bool, error) {
		entries, err := fs.ReadDir(source, directory)
		if err != nil {
			return nil, err
		}
		names := map[string]bool{}
		for _, entry := range entries {
			if entry.IsDir() {
				names[entry.Name()] = true
			}
		}
		return names, nil
	}
	compileNames, err := namesOf("cmd/compile/internal")
	if err != nil {
		return nil, err
	}
	linkNames, err := namesOf("cmd/link/internal")
	if err != nil {
		return nil, err
	}
	backends := []string{}
	for name := range compileNames {
		if linkNames[name] {
			backends = append(backends, name)
		}
	}
	sort.Strings(backends)
	if !slices.Contains(backends, targetArch) {
		return nil, fmt.Errorf("no %s backend in both cmd/compile and cmd/link", targetArch)
	}
	return backends, nil
}

// The rewrite rules of an architecture that isn't the target's are 200,000 lines that never run. cmd/dist puts the same
// stub in their place while it bootstraps (isUnneededSSARewriteFile, bootstrapRewriteFile). The empty string means the
// file stays as it is.
func rewriteRulesStub(filePath string) string {
	name, ok := strings.CutPrefix(filePath, "cmd/compile/internal/ssa/rewrite")
	if !ok {
		return ""
	}
	name = strings.TrimSuffix(name, ".go")
	if name == "" || name[0] == '_' || ('a' <= name[0] && name[0] <= 'z') {
		return ""
	}
	arch := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(name), "splitload"), "latelower")
	if arch == targetArch {
		return ""
	}
	return fmt.Sprintf(`package ssa

func rewriteValue%s(v *Value) bool { panic("unused: another architecture") }
func rewriteBlock%s(b *Block) bool { panic("unused: another architecture") }
`, name, name)
}

// Every file of the copy by its path in it, before patches: the listed directories, without tests and other backends.
func readCopyFiles(source fs.FS, directories []bootstrapDirectory, backends []string) (map[string][]byte, error) {
	copyFiles := map[string][]byte{}
	for _, directory := range directories {
		err := fs.WalkDir(source, directory.path, func(filePath string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := path.Base(filePath)
			if entry.IsDir() {
				if name == "testdata" || (!directory.recursive && filePath != directory.path) || isOtherBackend(filePath, backends) {
					return fs.SkipDir
				}
				return nil
			}
			if slices.ContainsFunc(leftOutPrefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) ||
				slices.ContainsFunc(leftOutSuffixes, func(suffix string) bool { return strings.HasSuffix(name, suffix) }) ||
				slices.Contains(leftOutFiles, filePath) {
				return nil
			}
			content, err := fs.ReadFile(source, filePath)
			if err != nil {
				return err
			}
			if stub := rewriteRulesStub(filePath); stub != "" {
				content = []byte(stub)
			}
			copyFiles[filePath] = content
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return copyFiles, nil
}

// The file as a build with bootstrapTag has it, without its constraint, and false for one that such a build leaves out.
func settleBootstrapTag(filePath string, content []byte) ([]byte, bool, error) {
	start := 0
	for line := range strings.Lines(string(content)) {
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "package ") {
			break
		}
		if constraint.IsGoBuild(text) {
			expression, err := constraint.Parse(text)
			if err != nil {
				return nil, false, fmt.Errorf("%s: %w", filePath, err)
			}
			tags := map[string]bool{}
			for _, tag := range strings.FieldsFunc(expression.String(), func(r rune) bool { return strings.ContainsRune(" !&|()", r) }) {
				tags[tag] = true
			}
			if tags[bootstrapTag] {
				delete(tags, bootstrapTag)
				delete(tags, goCommandBootstrapTag)
				if len(tags) != 0 {
					return nil, false, fmt.Errorf("%s: %s together with another tag: %s", filePath, bootstrapTag, text)
				}
				if !expression.Eval(func(tag string) bool { return tag == bootstrapTag }) {
					return nil, false, nil
				}
				return slices.Concat(content[:start], content[start+len(line):]), true, nil
			}
		}
		start += len(line)
	}
	return content, true, nil
}

// Moves a file's imports of the copied packages under copyModulePath. An import of an internal/ package that isn't copied
// is an error, as in cmd/dist: only the release's own tools may use it.
func rewriteImports(filePath string, content []byte, isCopied func(packagePath string) bool) ([]byte, error) {
	fileSet := token.NewFileSet()
	file, err := parser.ParseFile(fileSet, filePath, content, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	rewritten := []byte{}
	end := 0
	for _, importSpec := range file.Imports {
		importPath, err := strconv.Unquote(importSpec.Path.Value)
		if err != nil {
			return nil, err
		}
		replacement := ""
		switch {
		case importPath == "internal/reflectlite":
			// cmd/dist's own replacement, which keeps the name the file uses
			replacement = `"reflect"`
			if importSpec.Name == nil {
				replacement = `reflectlite "reflect"`
			}
		case strings.HasPrefix(importPath, "cmd/"), strings.HasPrefix(importPath, "internal/"):
			if !isCopied(importPath) {
				if strings.HasPrefix(importPath, "cmd/") {
					return nil, fmt.Errorf("%s: imports %s, which isn't copied", filePath, importPath)
				}
				return nil, fmt.Errorf("%s: imports %s, which only Go's own tools may use", filePath, importPath)
			}
			replacement = strconv.Quote(copyModulePath + "/" + importPath)
		case importPath == "flag" && isCopied(importPath):
			replacement = strconv.Quote(copyModulePath + "/" + importPath)
		default:
			continue
		}
		start := fileSet.Position(importSpec.Path.Pos()).Offset
		rewritten = append(rewritten, content[end:start]...)
		rewritten = append(rewritten, replacement...)
		end = start + len(importSpec.Path.Value)
	}
	return append(rewritten, content[end:]...), nil
}

// Every file of the copy's module, by its path in it. source is GOROOT/src, and changes is the tool folder beside this
// file: the patches, and the module's own main package.
func copyTools(source fs.FS, changes fs.FS) (map[string][]byte, error) {
	directories, err := readBootstrapDirectories(source)
	if err != nil {
		return nil, err
	}
	backends, err := readBackends(source)
	if err != nil {
		return nil, err
	}
	copyFiles, err := readCopyFiles(source, slices.Concat(directories, ownDirectories), backends)
	if err != nil {
		return nil, err
	}
	if _, err := applyChanges(copyFiles, changes); err != nil {
		return nil, err
	}

	copiedPackages := map[string]bool{}
	importErrs := []error{}
	for filePath, content := range copyFiles {
		if !strings.HasSuffix(filePath, ".go") {
			continue
		}
		settled, kept, err := settleBootstrapTag(filePath, content)
		if err != nil {
			importErrs = append(importErrs, err)
		} else if !kept {
			delete(copyFiles, filePath)
		} else {
			copyFiles[filePath] = settled
			copiedPackages[path.Dir(filePath)] = true
		}
	}
	for filePath, content := range copyFiles {
		if !strings.HasSuffix(filePath, ".go") {
			continue
		}
		rewritten, err := rewriteImports(filePath, content, func(packagePath string) bool { return copiedPackages[packagePath] })
		if err != nil {
			importErrs = append(importErrs, err)
			continue
		}
		copyFiles[filePath] = rewritten
	}
	if len(importErrs) != 0 {
		return nil, errors.Join(importErrs...)
	}
	copyFiles["go.mod"] = []byte("module " + copyModulePath + "\n\ngo " + strings.TrimPrefix(goVersion, "go") + "\n")
	return copyFiles, nil
}

// Writes the files under directory, which must be empty or absent, so that nothing of an earlier copy stays.
func writeTree(directory string, files map[string][]byte) error {
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("%s isn't empty", directory)
	}
	for filePath, content := range files {
		target := filepath.Join(directory, filepath.FromSlash(filePath))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, content, 0o644); err != nil {
			return err
		}
	}
	return nil
}
