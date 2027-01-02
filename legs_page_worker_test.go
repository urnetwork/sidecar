//go:build !js

// ur.io's page Worker's own tests, in a Worker (§18.10's sidecar_page leg; owner decision 794). TestLegs builds that leg
// and no test of it, and the tests that only it compiles ran nowhere, so for weeks its test files did not compile.
package sidecar

import (
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The root's tests that this leg compiles and no native build does, read from the test files' build constraints, so that
// one added later runs here too.
func pageWorkerOnlyTests(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, path := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		// whether path is in a build where tag says which tags stand
		builds := func(tag func(name string) bool) bool {
			if strings.HasSuffix(path, "_js_test.go") && !tag("js") {
				return false
			}
			for _, group := range file.Comments {
				for _, comment := range group.List {
					if file.Package < comment.Pos() || !constraint.IsGoBuild(comment.Text) {
						continue
					}
					expression, err := constraint.Parse(comment.Text)
					if err != nil {
						t.Fatalf("%s: %v", path, err)
					}
					return expression.Eval(tag)
				}
			}
			return true
		}
		page := builds(func(name string) bool { return name == "js" || name == "wasm" || name == "sidecar_page" })
		native := builds(func(name string) bool { return name == "linux" || name == "unix" || name == "arm64" })
		if !page || native {
			continue
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok && function.Recv == nil && strings.HasPrefix(function.Name.Name, "Test") && function.Name.Name != "TestMain" {
				names = append(names, function.Name.Name)
			}
		}
	}
	return names
}

// The root's tests for GOOS=js with sidecar_page compile, and each that only a Worker can run passes in the harness: a
// page's fetch, tools, git and sign-in never reach the browser's own fetch. node keeps to its baseline compiler, since
// optimizing a test binary of this size ends it out of memory.
func TestPageLegPassesInAWorker(t *testing.T) {
	skipWithoutNode(t)
	wasmPath := filepath.Join(t.TempDir(), "sidecar.page.test.wasm")
	build := exec.Command("go", "test", "-c", "-tags", "sidecar_page", "-o", wasmPath, ".")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go test -c: %v\n%s", err, output)
	}
	names := pageWorkerOnlyTests(t)
	if len(names) == 0 {
		t.Fatal("no test is the page's Worker's alone")
	}
	args := []string{"-test.v", "-test.count=1", "-test.run", "^(" + strings.Join(names, "|") + ")$"}
	if deadline, ok := t.Deadline(); ok {
		args = append(args, "-test.timeout="+max(time.Second, time.Until(deadline)-30*time.Second).String())
	}
	output, err := runInHarness(t, workerHarness, wasmPath, []string{"--liftoff-only"}, nil, args...)
	if err != nil {
		t.Fatalf("the page leg's tests failed: %v\n%s", err, failedTestOutput(output))
	}
	for _, name := range names {
		if !strings.Contains(string(output), "--- PASS: "+name+" ") {
			t.Errorf("%s did not pass\n%s", name, output)
		}
	}
}
