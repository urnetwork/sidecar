//go:build sidecar_check

// Our copy of the interpreter of mvdan.cc/sh, in sh (DESIGN-COMPUTE §61.5), is upstream's, file for file, but for what its
// URNETWORK.md names: the import paths, the lines that are marked, and the files of ours. The comparison is with the
// module that go.mod pins, so an upgrade of the parser that leaves the copy behind fails here too. And upstream's own
// interpreter is imported by nobody, since a panic in it ends the whole process.

package check

import (
	"bytes"
	"fmt"
	"go/format"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const shellModulePath = "mvdan.cc/sh/v3"

var (
	// the module's packages that the copy has
	shellCopyPackages = []string{"interp", "expand", "internal", "internal/arithm"}
	// ours, beside upstream's
	shellCopyOwnFiles = []string{"interp/urnetwork.go"}

	// a line of ours, after the one that says what upstream has there
	shellCopyMark = regexp.MustCompile(`(?m)^(\t*)// sidecar has the next line for: (.*)\n.*$`)
)

// How many lines are marked.
const shellCopyMarkCount = 3

func TestShellInterpreterIsUpstreams(t *testing.T) {
	repository := openThisCheckout(t)
	root := repository.module(t, ".")
	source, err := runGo(root.directory, goEnvironment(), "list", "-m", "-f", "{{.Dir}}", shellModulePath)
	if err != nil {
		t.Fatal(err)
	}
	findings := shellCopyFindings(os.DirFS(strings.TrimSpace(string(source))), os.DirFS(filepath.Join(root.directory, "sh")), root.file.Module.Path+"/sh")
	for _, file := range repository.sourceFiles(t) {
		for _, site := range file.imports() {
			if isUpstreamsInterpreter(site.importPath) {
				findings = append(findings, findingf("%s:%d imports %s, and ours is in sh", repository.displayPath(file.path), site.line, site.importPath))
			}
		}
	}
	failFindings(t, "SHL-22", findings)
}

// Only the parser is upstream's own, with the patterns that it needs.
func isUpstreamsInterpreter(importPath string) bool {
	name, ok := strings.CutPrefix(importPath, shellModulePath+"/")
	return ok && name != "syntax" && name != "pattern"
}

// Every difference of the copy, whose packages are below copyPath, from upstream.
func shellCopyFindings(upstream fs.FS, copied fs.FS, copyPath string) []string {
	findings, markCount := []string{}, 0
	for _, name := range shellCopyPackages {
		texts, err := shellPackageTexts(upstream, name)
		if err != nil {
			return []string{findingf("upstream: %v", err)}
		}
		ours, err := shellPackageTexts(copied, name)
		if err != nil {
			return []string{findingf("sh: %v", err)}
		}
		for _, file := range slices.Sorted(maps.Keys(ours)) {
			text, ok := texts[file]
			if slices.Contains(shellCopyOwnFiles, file) {
				continue
			}
			if !ok {
				findings = append(findings, findingf("sh/%s isn't upstream's, and URNETWORK.md doesn't name it", file))
				continue
			}
			markCount += len(shellCopyMark.FindAllString(ours[file], -1))
			theirs := strings.ReplaceAll(shellCopyMark.ReplaceAllString(ours[file], "$1$2"), `"`+copyPath+`/`, `"`+shellModulePath+`/`)
			if line, err := firstDifferentGoLine(theirs, text); err != nil {
				findings = append(findings, findingf("sh/%s: %v", file, err))
			} else if line != 0 {
				findings = append(findings, findingf("sh/%s isn't upstream's from about line %d on", file, line))
			}
		}
		for _, file := range slices.Sorted(maps.Keys(texts)) {
			if _, ok := ours[file]; !ok {
				findings = append(findings, findingf("sh/%s is missing, which upstream has", file))
			}
		}
	}
	if markCount != shellCopyMarkCount {
		findings = append(findings, findingf("sh has %d marked lines, and URNETWORK.md names %d", markCount, shellCopyMarkCount))
	}
	return findings
}

// The Go files of a package but its tests, by their paths.
func shellPackageTexts(files fs.FS, name string) (map[string]string, error) {
	entries, err := fs.ReadDir(files, name)
	if err != nil {
		return nil, err
	}
	texts := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		text, err := fs.ReadFile(files, path.Join(name, entry.Name()))
		if err != nil {
			return nil, err
		}
		texts[path.Join(name, entry.Name())] = string(text)
	}
	return texts, nil
}

// The first line in which two Go files differ, 0 for none. Other paths sort their imports in another order, which is none.
func firstDifferentGoLine(text string, other string) (int, error) {
	formatted, err := format.Source([]byte(text))
	if err != nil {
		return 0, err
	}
	otherFormatted, err := format.Source([]byte(other))
	if err != nil || bytes.Equal(formatted, otherFormatted) {
		return 0, err
	}
	return firstDifferentLine(formatted, otherFormatted), nil
}

func TestShellCopyFindings(t *testing.T) {
	const upstreams = "package interp\n\nimport (\n\t\"zoo.example/lamp\"\n\n\t\"mvdan.cc/sh/v3/expand\"\n\t\"mvdan.cc/sh/v3/syntax\"\n)\n\nfunc a() {\n\tgo b(1)\n\tgo b(2)\n\tgo b(3)\n}\n"
	const copyPath = "tree.example/sh"
	ours := strings.ReplaceAll(strings.ReplaceAll(upstreams, `"mvdan.cc/sh/v3/expand"`, `"tree.example/sh/expand"`), "\tgo b(", "\t// sidecar has the next line for: go b(")
	for i := range shellCopyMarkCount {
		ours = strings.Replace(ours, fmt.Sprintf("go b(%d)\n", i+1), fmt.Sprintf("go b(%d)\n\tgo guarded(b, %d)\n", i+1, i+1), 1)
	}
	tree := func(interp string, more ...string) fstest.MapFS {
		files := fstest.MapFS{"interp/api.go": {Data: []byte(interp)}, "expand/expand.go": {Data: []byte("package expand\n")},
			"internal/errors.go": {Data: []byte("package internal\n")}, "internal/arithm/arithm.go": {Data: []byte("package arithm\n")}}
		for _, name := range more {
			files[name] = &fstest.MapFile{Data: []byte("package more\n")}
		}
		return files
	}
	upstream := tree(upstreams, "interp/api_test.go")
	if findings := shellCopyFindings(upstream, tree(ours, "interp/urnetwork.go", "interp/urnetwork_test.go"), copyPath); len(findings) != 0 {
		t.Errorf("a copy as it should be: %q", findings)
	}
	missing := tree(ours)
	delete(missing, "expand/expand.go")
	missing["expand/other_test.go"] = &fstest.MapFile{Data: []byte("package expand\n")}
	for _, test := range []struct {
		copied fs.FS
		says   string
	}{
		{tree(strings.Replace(ours, "func a()", "func a(c int)", 1)), "interp/api.go isn't upstream's from about line"},
		{tree(strings.Replace(ours, "\t// sidecar has the next line for: go b(2)\n", "", 1)), "2 marked lines"},
		{tree(strings.Replace(ours, "for: go b(2)", "for: go b(4)", 1)), "interp/api.go isn't upstream's from about line"},
		{tree(ours, "expand/more.go"), "expand/more.go isn't upstream's, and"},
		{missing, "expand/expand.go is missing"},
		{fstest.MapFS{}, "sh: "},
	} {
		if findings := shellCopyFindings(upstream, test.copied, copyPath); !slices.ContainsFunc(findings, func(finding string) bool { return strings.Contains(finding, test.says) }) {
			t.Errorf("wanted %q, not %q", test.says, findings)
		}
	}
	for importPath, isIt := range map[string]bool{"mvdan.cc/sh/v3/interp": true, "mvdan.cc/sh/v3/expand": true, "mvdan.cc/sh/v3/syntax": false, "mvdan.cc/sh/v3/pattern": false, "tree.example/sh/interp": false} {
		if isUpstreamsInterpreter(importPath) != isIt {
			t.Errorf("%s: %t", importPath, !isIt)
		}
	}
}
