//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappbuilder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/urnetwork/sidecar/goapp"
	"github.com/urnetwork/sidecar/goappengine"
)

// A toolchain's folder whose compiler is content.
func writeTestFolder(t *testing.T, content string) string {
	t.Helper()
	folder := t.TempDir()
	manifest := strings.Replace(testManifest, `"packages"`, `"wasmTool":{"file":"go-tool.wasm"},"packages"`, 1)
	for name, content := range map[string]string{"manifest.json": manifest, "go-tool.wasm": content} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

func TestFolderToolchainIsTheAppsOwn(t *testing.T) {
	if _, err := OpenDesktopToolchainFolder(t.TempDir(), t.TempDir()); !errors.Is(err, ErrNoDesktopToolchain) {
		t.Errorf("an empty folder: %v", err)
	}
	folder := writeTestFolder(t, "no program")
	if err := os.Remove(filepath.Join(folder, "go-tool.wasm")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDesktopToolchainFolder(folder, t.TempDir()); !errors.Is(err, ErrNoDesktopToolchain) {
		t.Errorf("a library without its compiler: %v", err)
	}
	folder, stateDirectory := writeTestFolder(t, "no program"), t.TempDir()
	toolchain, err := OpenDesktopToolchainFolder(folder, stateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer toolchain.Close()
	if toolchain.Toolchain.Manifest.Id != "test" {
		t.Errorf("manifest %+v", toolchain.Toolchain.Manifest)
	}
	if entries, err := os.ReadDir(stateDirectory); err != nil || len(entries) != 0 {
		t.Errorf("before the first build the state folder holds %v, %v", entries, err)
	}
	if _, err := toolchain.Runner.RunTool(t.Context(), &goapp.ToolCall{Arguments: []string{"compile"}}); err == nil || !strings.HasPrefix(err.Error(), "Go's compile: ") {
		t.Errorf("a compiler that is no program: %v", err)
	}
}

// The builders of one app's networks have one compiler, which goes with the last of them.
func TestFolderToolchainsShareTheirCompiler(t *testing.T) {
	folder, stateDirectory := writeTestFolder(t, "no program"), t.TempDir()
	open := func(stateDirectory string) (*DesktopToolchain, *programToolRunner) {
		toolchain, err := OpenDesktopToolchainFolder(folder, stateDirectory)
		if err != nil {
			t.Fatal(err)
		}
		return toolchain, toolchain.Runner.(*programToolRunner)
	}
	first, firstRunner := open(stateDirectory)
	second, secondRunner := open(stateDirectory)
	other, otherRunner := open(t.TempDir())
	defer other.Close()
	if firstRunner.program != secondRunner.program || firstRunner.program == otherRunner.program {
		t.Error("the compilers aren't shared by their folders")
	}
	// a second close of one says nothing about the other
	for range 2 {
		if err := first.Close(); err != nil {
			t.Error(err)
		}
	}
	third, thirdRunner := open(stateDirectory)
	if thirdRunner.program != secondRunner.program {
		t.Error("the compiler went while a toolchain had it")
	}
	second.Close()
	third.Close()
	fourth, fourthRunner := open(stateDirectory)
	defer fourth.Close()
	if fourthRunner.program == thirdRunner.program {
		t.Error("the compiler stayed after its last toolchain")
	}
}

func TestFolderRunnerReadsAsMuchAsTheToolDoes(t *testing.T) {
	runner := &programToolRunner{files: fstest.MapFS{"lib/fmt.a": {Data: []byte("archive")}}}
	content := []byte("package main")
	for want, file := range map[string]*goapp.ToolFile{
		"package main": {Content: content}, "archive": {ToolchainFile: "lib/fmt.a"}, "arc": {ToolchainFile: "lib/fmt.a", Size: 3}, "": {},
	} {
		if read, err := runner.read(file); err != nil || string(read) != want {
			t.Errorf("read %q, %v, not %q", read, err, want)
		}
	}
	// the program may write to it
	read, _ := runner.read(&goapp.ToolFile{Content: content})
	read[0] = 'x'
	if content[0] != 'p' {
		t.Error("the caller's bytes were given away")
	}
	if _, err := runner.read(&goapp.ToolFile{ToolchainFile: "../lib/fmt.a"}); err == nil {
		t.Error("a file outside of the toolchain")
	}
}

// ur.app holds signed code alone beside its programs.
func TestDesktopToolchainInAMacsApp(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("an app's folders are a Mac's")
	}
	contents := t.TempDir()
	for _, name := range []string{"MacOS", "Helpers/" + DesktopToolName, "Resources/" + DesktopLibraryName} {
		if err := os.MkdirAll(filepath.Join(contents, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for appFolder, name := range map[string]string{"Helpers": DesktopToolName, "Resources": DesktopLibraryName} {
		if path, err := besideProgram(filepath.Join(contents, "MacOS"), appFolder, name); err != nil || path != filepath.Join(contents, appFolder, name) {
			t.Errorf("%s: %q, %v", name, path, err)
		}
	}
}

func TestTooLittleMemoryIsSaidPlainly(t *testing.T) {
	if err := programFault(fmt.Errorf("compile: %w", goappengine.ErrProgramMemory)); !errors.Is(err, ErrTooLittleMemory) {
		t.Errorf("fault %v", err)
	}
	if other := errors.New("other"); programFault(other) != other || programFault(nil) != nil {
		t.Error("another fault changed")
	}
}
