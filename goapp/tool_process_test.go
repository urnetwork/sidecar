//go:build (darwin && (!ios || macos)) || (linux && !android) || windows

package goapp

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// This test binary stands in for the compiler: with the first argument below it is the tool.
const testToolCommand = "stand-in-tool"

const testToolChangedExitCode = 86

func TestMain(m *testing.M) {
	if 1 < len(os.Args) && os.Args[1] == testToolCommand {
		os.Exit(runTestTool(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runTestTool(arguments []string) int {
	switch arguments[0] {
	case "report":
		// what it was given: its environment without what a system insists on, and its files
		names := []string{}
		for _, variable := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(variable), "SYSTEMROOT=") {
				names = append(names, variable)
			}
		}
		fmt.Println("environment", names)
		for _, name := range arguments[1:] {
			content, err := os.ReadFile(name)
			fmt.Println(name, string(content), err)
		}
		os.WriteFile("out/report", []byte("done"), 0o600)
		return 0
	case "fail":
		fmt.Println("main.go:1:1: a fault")
		return 2
	case "flood":
		for range 4096 {
			fmt.Println(strings.Repeat("x", 1023))
		}
		return 0
	case "changed":
		return testToolChangedExitCode
	case "hang":
		time.Sleep(time.Hour)
	}
	return 1
}

func newTestProcessRunner(t *testing.T) *ProcessToolRunner {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultBuildSettings()
	settings.ToolOutputMaxByteCount = 64 * 1024
	return NewProcessToolRunner(&ProcessToolRunnerArgs{
		Settings: settings, ToolPath: executable, TemporaryDirectory: t.TempDir(), Files: fstest.MapFS{"lib/fmt.a": {Data: []byte("archive")}},
	})
}

func TestProcessToolRunnerGivesTheToolItsFilesAlone(t *testing.T) {
	t.Setenv("GO_APP_TEST_SECRET", "not for the tool")
	runner := newTestProcessRunner(t)
	result, err := runner.RunTool(t.Context(), &ToolCall{
		Arguments:   []string{testToolCommand, "report", "src/app/main.go", "lib/fmt.a"},
		PathFiles:   map[string]*ToolFile{"src/app/main.go": {Content: []byte("package main")}, "lib/fmt.a": {ToolchainFile: "lib/fmt.a", Size: 3}},
		OutputPaths: []string{"out/report", "out/other"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(result.Stdout), "\n")
	if lines[0] != "environment []" || lines[1] != "src/app/main.go package main <nil>" || lines[2] != "lib/fmt.a arc <nil>" {
		t.Errorf("the tool saw %q", lines)
	}
	if string(result.PathOutputs["out/report"]) != "done" || len(result.PathOutputs) != 1 || result.ExitCode != 0 {
		t.Errorf("result %+v", result)
	}
	if left, err := os.ReadDir(runner.args.TemporaryDirectory); err != nil || len(left) != 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}

func TestProcessToolRunnerReturnsAFault(t *testing.T) {
	result, err := newTestProcessRunner(t).RunTool(t.Context(), &ToolCall{Arguments: []string{testToolCommand, "fail"}})
	if err != nil || result.ExitCode != 2 || string(result.Stdout) != "main.go:1:1: a fault\n" {
		t.Errorf("%+v, %v", result, err)
	}
}

// ur takes a command of its own before the tool's arguments, and says so where an update put another ur in its place. A
// tool that can't tell ends with that code as with any other.
func TestProcessToolRunnerTellsAChangedProgram(t *testing.T) {
	runner := newTestProcessRunner(t)
	result, err := runner.RunTool(t.Context(), &ToolCall{Arguments: []string{testToolCommand, "changed"}})
	if err != nil || result.ExitCode != testToolChangedExitCode {
		t.Errorf("without the code: %+v, %v", result, err)
	}
	runner.args.ToolArguments, runner.args.ChangedExitCode = []string{testToolCommand}, testToolChangedExitCode
	if result, err := runner.RunTool(t.Context(), &ToolCall{Arguments: []string{"changed"}}); !errors.Is(err, ErrToolChanged) {
		t.Errorf("another ur: %+v, %v", result, err)
	}
	if result, err := runner.RunTool(t.Context(), &ToolCall{Arguments: []string{"fail"}}); err != nil || result.ExitCode != 2 {
		t.Errorf("a fault: %+v, %v", result, err)
	}
}

func TestProcessToolRunnerKeepsALimitedOutput(t *testing.T) {
	result, err := newTestProcessRunner(t).RunTool(t.Context(), &ToolCall{Arguments: []string{testToolCommand, "flood"}})
	if err != nil || len(result.Stdout) != 64*1024 {
		t.Errorf("%d bytes, %v", len(result.Stdout), err)
	}
}

func TestProcessToolRunnerEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := newTestProcessRunner(t).RunTool(ctx, &ToolCall{Arguments: []string{testToolCommand, "hang"}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v", err)
	}
}

func TestProcessToolRunnerRefusesAPathOutside(t *testing.T) {
	runner := newTestProcessRunner(t)
	for _, name := range []string{"../out", "/etc/out", "a/../../out", "."} {
		if _, err := runner.RunTool(t.Context(), &ToolCall{Arguments: []string{testToolCommand, "report"}, PathFiles: map[string]*ToolFile{name: {Content: []byte("x")}}}); err == nil {
			t.Errorf("an input at %s was placed", name)
		}
		if _, err := runner.RunTool(t.Context(), &ToolCall{Arguments: []string{testToolCommand, "report"}, OutputPaths: []string{name}}); err == nil {
			t.Errorf("an output at %s was taken", name)
		}
		if _, err := runner.RunTool(t.Context(), &ToolCall{Arguments: []string{testToolCommand, "report"}, PathFiles: map[string]*ToolFile{"x": {ToolchainFile: name}}}); err == nil {
			t.Errorf("the toolchain's file %s was read", name)
		}
	}
}

func TestDirectoryCompileCacheKeepsTheNewest(t *testing.T) {
	cache := NewDirectoryCompileCache(filepath.Join(t.TempDir(), "compiled"), 3*(100+sha256.Size))
	for i := range 5 {
		cache.PutCompiled(fmt.Sprint(i), []byte(strings.Repeat(fmt.Sprint(i), 100)))
		// the order is the files' times
		at := time.Now().Add(time.Duration(i-10) * time.Second)
		if err := os.Chtimes(filepath.Join(cache.directory, fmt.Sprint(i)+compiledSuffix), at, at); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		archive, ok := cache.GetCompiled(fmt.Sprint(i))
		if ok != (2 <= i) || (ok && string(archive) != strings.Repeat(fmt.Sprint(i), 100)) {
			t.Errorf("%d: %t, %q", i, ok, archive)
		}
	}
	// a file that somebody changed or cut isn't used
	path := filepath.Join(cache.directory, "4"+compiledSuffix)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range [][]byte{content[:len(content)-1], append(slices.Clone(content[:len(content)-1]), 'x'), content[:10], nil} {
		if err := os.WriteFile(path, changed, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := cache.GetCompiled("4"); ok {
			t.Errorf("a file of %d bytes was used", len(changed))
		}
	}
}
