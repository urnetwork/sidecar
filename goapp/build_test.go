package goapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

// The driver against a stand-in toolchain: what it asks the compiler and the linker for, and what it makes of the
// answers. toolchain_test.go runs it with the real one.

// A manifest of a few packages, with the real one's shape.
func testToolchain(t *testing.T) *Toolchain {
	t.Helper()
	importPathImports := map[string][]string{
		"runtime": {"internal/abi"}, "internal/abi": nil, "fmt": {"os", "runtime"}, "os": {"runtime"}, "embed": {"runtime"},
		"net/http": {"fmt", "vendor/golang.org/x/net/http/httpguts"}, "vendor/golang.org/x/net/http/httpguts": {"runtime"}, "bridge.example/ur": {"fmt"},
		"net": {"runtime"}, "net/smtp": {"net"}, bridgeImportPath: {"net", "fmt"},
	}
	manifest := &ToolchainManifest{
		FormatVersion: 1, GoVersion: "go1.27.5", Id: "test",
		Godebugs: []GodebugDefault{{Name: "old1", Changed: 25, Old: "1"}, {Name: "old2", Changed: 27, Old: "0"}},
	}
	for importPath, imports := range importPathImports {
		manifest.Packages = append(manifest.Packages, &LibraryPackage{
			ImportPath: importPath, ToolchainFile: ToolchainFile{File: "lib/" + importPath + ".a"}, Imports: imports, ExportSize: 100,
		})
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	toolchain, err := ReadToolchain(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return toolchain
}

// Answers every call with an archive that names it, or with what answer gives.
type testRunner struct {
	answer func(call *ToolCall) *ToolResult

	stateLock sync.Mutex
	calls     []*ToolCall
}

func (self *testRunner) RunTool(ctx context.Context, call *ToolCall) (*ToolResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
	if self.answer != nil {
		if result := self.answer(call); result != nil {
			return result, nil
		}
	}
	pathOutputs := map[string][]byte{}
	for _, outputPath := range call.OutputPaths {
		pathOutputs[outputPath] = []byte("output of " + strings.Join(call.Arguments, " "))
	}
	return &ToolResult{PathOutputs: pathOutputs}, nil
}

// The value after a flag of the call.
func flagOf(call *ToolCall, name string) string {
	if i := slices.Index(call.Arguments, name); 0 <= i && i+1 < len(call.Arguments) {
		return call.Arguments[i+1]
	}
	return ""
}

func (self *testRunner) compiled() []string {
	importPaths := []string{}
	for _, call := range self.calls {
		if call.Arguments[0] == "compile" {
			importPaths = append(importPaths, flagOf(call, "-p"))
		}
	}
	return importPaths
}

func sourceOf(nameContents map[string]string) fstest.MapFS {
	source := fstest.MapFS{}
	for name, content := range nameContents {
		source[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return source
}

func TestBuildCompilesEachPackageAfterItsImports(t *testing.T) {
	runner := &testRunner{}
	progresses := []BuildProgress{}
	result, err := Build(t.Context(), &BuildArgs{
		Toolchain: testToolchain(t), Runner: runner, Progress: func(progress BuildProgress) { progresses = append(progresses, progress) },
		Source: sourceOf(map[string]string{
			"go.mod":            "module notes.example/app\n\ngo 1.26\n",
			"main.go":           "package main\n\nimport (\n\t\"fmt\"\n\t\"notes.example/app/store\"\n)\n\nfunc main() { fmt.Println(store.Name) }\n",
			"main_test.go":      "package main\n\nimport \"testing\"\n\nfunc TestX(*testing.T) {}\n",
			"main_linux.go":     "package main\n\nimport \"syscall\"\n",
			"store/store.go":    "package store\n\nimport \"notes.example/app/store/internal/disk\"\n\nconst Name = disk.Name\n",
			"store/x_wasip1.go": "package store\n",
			"store/internal/disk/disk.go": "package disk\n\nimport (\n\t_ \"embed\"\n)\n\n//go:embed text/* one.txt\nvar text string\n\n" +
				"const Name = \"disk\"\n",
			"store/internal/disk/one.txt": "1", "store/internal/disk/text/a.txt": "a", "store/internal/disk/text/.hidden": "h",
			"unused/unused.go": "package unused\n\nimport \"no.example/such\"\n",
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := runner.compiled(); !slices.Equal(got, []string{"notes.example/app/store/internal/disk", "notes.example/app/store", "main"}) {
		t.Fatalf("compiled %v", got)
	}
	disk, store, main, link := runner.calls[0], runner.calls[1], runner.calls[2], runner.calls[3]
	if got := string(disk.PathFiles["embedcfg"].Content); got != `{"Patterns":{"one.txt":["one.txt"],"text/*":["text/.hidden","text/a.txt"]},`+
		`"Files":{"one.txt":"src/notes.example/app/store/internal/disk/one.txt",`+
		`"text/.hidden":"src/notes.example/app/store/internal/disk/text/.hidden","text/a.txt":"src/notes.example/app/store/internal/disk/text/a.txt"}}` {
		t.Errorf("embedcfg %s", got)
	}
	if got := store.Arguments[len(store.Arguments)-2:]; !slices.Equal(got, []string{"src/notes.example/app/store/store.go", "src/notes.example/app/store/x_wasip1.go"}) {
		t.Errorf("store's files %v", got)
	}
	if got := string(main.PathFiles["importcfg"].Content); got != "packagefile fmt=lib/fmt.a\npackagefile notes.example/app/store=pkg/notes.example/app/store.a\n" {
		t.Errorf("main's importcfg %q", got)
	}
	if !slices.Contains(main.Arguments, "-lang=go1.26") || !slices.Contains(main.Arguments, "-complete") || main.Arguments[len(main.Arguments)-1] != "src/notes.example/app/main.go" {
		t.Errorf("main's arguments %v", main.Arguments)
	}
	if file := main.PathFiles["lib/fmt.a"]; file.ToolchainFile != "lib/fmt.a" || file.Size != 100 {
		t.Errorf("fmt's file %+v", file)
	}
	config := string(link.PathFiles["importcfg"].Content)
	for _, line := range []string{"packagefile runtime=lib/runtime.a\n", "packagefile internal/abi=lib/internal/abi.a\n", "packagefile os=lib/os.a\n", "packagefile notes.example/app/store=pkg/notes.example/app/store.a\n", "modinfo \""} {
		if !strings.Contains(config, line) {
			t.Errorf("the link's importcfg lacks %q:\n%s", line, config)
		}
	}
	if strings.Contains(config, "net/http") {
		t.Error("the link's importcfg has a package nothing imports")
	}
	if !slices.Contains(link.Arguments, "-buildmode=c-shared") || !slices.Contains(link.Arguments, "-X=runtime.godebugDefault=old2=0") {
		t.Errorf("the link's arguments %v", link.Arguments)
	}
	if string(result.File) != "output of "+strings.Join(link.Arguments, " ") || len(result.Sha256) != 64 || result.GoVersion != "go1.27.5" || len(result.ChangedFiles) != 0 {
		t.Errorf("result %+v", result)
	}
	if last := progresses[len(progresses)-1]; last.Phase != BuildPhaseLink || last.DoneCount != 1 || last.TotalCount != 1 {
		t.Errorf("last progress %+v", last)
	}
}

func TestBuildOfAFolderWithoutGoMod(t *testing.T) {
	runner := &testRunner{}
	result, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(map[string]string{"main.go": "package main\n\nfunc main() {}\n"})})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(result.ChangedFiles["go.mod"]); got != "module app\n\ngo 1.27\n" {
		t.Errorf("go.mod %q", got)
	}
}

// A package of the toolchain whose path has a dot, as the bridge's has, needs no line in go.mod.
func TestBuildTakesTheToolchainsOwnPackageFirst(t *testing.T) {
	runner := &testRunner{}
	result, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(map[string]string{
		"go.mod": "module app\n\ngo 1.27\n", "main.go": "package main\n\nimport _ \"bridge.example/ur\"\n\nfunc main() {}\n",
	})})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(runner.calls[1].PathFiles["importcfg"].Content); !strings.Contains(got, "packagefile bridge.example/ur=lib/bridge.example/ur.a\n") || len(result.ChangedFiles) != 0 {
		t.Errorf("the link's importcfg\n%s", got)
	}
}

// A program that has net in it, by whichever package, links the bridge that net dials by, and no other program does.
func TestBuildLinksTheBridgeWhereNetIs(t *testing.T) {
	for _, c := range []struct {
		name      string
		files     map[string]string
		isLinked  bool
		mainFiles []string
	}{
		{"no net", map[string]string{"main.go": "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println() }\n"}, false, []string{"src/app/main.go"}},
		{"net below another package", map[string]string{
			"main.go": "package main\n\nimport \"app/post\"\n\nfunc main() { post.Send() }\n", "post/post.go": "package post\n\nimport _ \"net/smtp\"\n\nfunc Send() {}\n",
		}, true, []string{"src/app/main.go", "src/" + bridgeImportPath + "/linked.go"}},
		{"net and the bridge itself", map[string]string{
			"main.go": "package main\n\nimport (\n\t_ \"net\"\n\t_ \"" + bridgeImportPath + "\"\n)\n\nfunc main() {}\n",
		}, true, []string{"src/app/main.go", "src/" + bridgeImportPath + "/linked.go"}},
	} {
		runner := &testRunner{}
		if _, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(c.files)}); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		main, link := runner.calls[len(runner.calls)-2], runner.calls[len(runner.calls)-1]
		line := "packagefile " + bridgeImportPath + "=lib/" + bridgeImportPath + ".a\n"
		for _, call := range []*ToolCall{main, link} {
			if count := strings.Count(string(call.PathFiles["importcfg"].Content), line); c.isLinked && count != 1 || !c.isLinked && count != 0 {
				t.Errorf("%s: the bridge is %d times in the importcfg of %s", c.name, count, call.Arguments[0])
			}
		}
		if got := main.Arguments[len(main.Arguments)-len(c.mainFiles):]; !slices.Equal(got, c.mainFiles) {
			t.Errorf("%s: main's files are %v", c.name, main.Arguments)
		}
		if linked := main.PathFiles["src/"+bridgeImportPath+"/linked.go"]; c.isLinked && string(linked.Content) != "package main\n\nimport _ \""+bridgeImportPath+"\"\n" {
			t.Errorf("%s: the added file is %q", c.name, linked.Content)
		}
	}
}

// Every fault of every package, by the person's own file names.
func TestBuildReportsFaultsByFileAndLine(t *testing.T) {
	runner := &testRunner{answer: func(call *ToolCall) *ToolResult {
		switch flagOf(call, "-p") {
		case "app/a":
			return &ToolResult{ExitCode: 2, Stdout: []byte("src/app/a/a.go:3:5: undefined: x\nsrc/app/a/a.go:9:1: cannot use y (variable of type int) as string value\n\thave int\n\twant string\n")}
		case "app/b":
			return &ToolResult{ExitCode: 2, Stderr: []byte("app/b/b.go:4: missing return\n")}
		}
		return nil
	}}
	_, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(map[string]string{
		"go.mod": "module app\n\ngo 1.27\n", "main.go": "package main\n\nimport (\n\t_ \"app/a\"\n\t_ \"app/b\"\n)\n\nfunc main() {}\n",
		"a/a.go": "package a\n", "b/b.go": "package b\n",
	})})
	sourceErr := (*SourceError)(nil)
	if !errors.As(err, &sourceErr) {
		t.Fatalf("error %v", err)
	}
	want := "a/a.go:3:5: undefined: x\na/a.go:9:1: cannot use y (variable of type int) as string value\n\thave int\n\twant string\nb/b.go:4: missing return"
	if got := err.Error(); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if slices.Contains(runner.compiled(), "main") {
		t.Error("main was compiled after its imports failed")
	}
}

// Faults the driver finds itself.
func TestBuildRefusesWhatAGoAppCannotHave(t *testing.T) {
	const main = "package main\n\nimport _ %q\n\nfunc main() {}\n"
	for _, c := range []struct {
		name         string
		nameContents map[string]string
		want         string
	}{
		{"no package", map[string]string{"main.go": fmt.Sprintf(main, "nosuch")}, "main.go:3:8: package nosuch is not in the Go library"},
		{"no folder", map[string]string{"main.go": fmt.Sprintf(main, "app/nosuch")}, "main.go:3:8: the app's folder has no package app/nosuch"},
		{"no module", map[string]string{"main.go": fmt.Sprintf(main, "no.example/such")}, "main.go:3:8: no module in go.mod has the package no.example/such"},
		{"the library's internals", map[string]string{"main.go": fmt.Sprintf(main, "internal/abi")}, "main.go:3:8: use of internal package internal/abi not allowed"},
		{"the library's vendored copies", map[string]string{"main.go": fmt.Sprintf(main, "vendor/golang.org/x/net/http/httpguts")}, "main.go:3:8: package vendor/golang.org/x/net/http/httpguts is not in the Go library"},
		{"another folder's internals", map[string]string{"main.go": fmt.Sprintf(main, "app/a/internal/b"), "a/internal/b/b.go": "package b\n"}, "main.go:3:8: use of internal package app/a/internal/b not allowed"},
		{"a relative import", map[string]string{"main.go": fmt.Sprintf(main, "./a")}, "main.go:3:8: import \"./a\": a Go app imports by full path, not by a relative one"},
		{"a program", map[string]string{"main.go": fmt.Sprintf(main, "app/a"), "a/a.go": "package main\n"}, "main.go:3:8: import \"app/a\" is a program, not an importable package"},
		{"a cycle", map[string]string{"main.go": fmt.Sprintf(main, "app/a"), "a/a.go": "package a\n\nimport _ \"app/b\"\n", "b/b.go": "package b\n\nimport _ \"app/a\"\n"},
			"b/b.go:3:8: import cycle not allowed: app/a imports app/b imports app/a"},
		{"cgo", map[string]string{"main.go": "package main\n\nimport \"C\"\n\nfunc main() {}\n"}, "app: no Go file for a Go app: each is for another system, or uses cgo"},
		{"no main", map[string]string{"main.go": "package notes\n"}, "app is package notes, and a Go app is package main"},
		{"a syntax fault", map[string]string{"main.go": "package main\n\nimport \"fmt\n"}, "main.go:3:8: string literal not terminated"},
		{"assembly", map[string]string{"main.go": "package main\n", "x_wasm.s": "// a function\nTEXT ·f(SB),NOSPLIT,$0\n\tRET\n"}, "x_wasm.s: a Go app can't have assembly"},
		{"an embedded file that isn't there", map[string]string{"main.go": "package main\n\nimport _ \"embed\"\n\n//go:embed none.txt\nvar s string\n"}, "main.go:5:12: pattern none.txt: no matching files found"},
		{"a newer Go", map[string]string{"main.go": "package main\n", "go.mod": "module app\n\ngo 1.28\n"}, "go.mod: it needs Go 1.28, and this app has 1.27.5: update the app"},
		{"a replacement outside", map[string]string{"main.go": "package main\n", "go.mod": "module app\n\ngo 1.27\n\nrequire a.example/b v1.0.0\n\nreplace a.example/b => ../b\n"}, "go.mod: the replacement ../b is outside the app's folder"},
	} {
		if _, ok := c.nameContents["go.mod"]; !ok {
			c.nameContents["go.mod"] = "module app\n\ngo 1.27\n"
		}
		runner := &testRunner{}
		_, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(c.nameContents)})
		sourceErr := (*SourceError)(nil)
		if !errors.As(err, &sourceErr) {
			t.Errorf("%s: error %v", c.name, err)
			continue
		}
		if got := err.Error(); got != c.want && !strings.HasPrefix(got, c.want+"\n") {
			t.Errorf("%s: got\n%s\nwant\n%s", c.name, got, c.want)
		}
		if len(runner.calls) != 0 {
			t.Errorf("%s: a tool ran", c.name)
		}
	}
}

// An empty assembly file says that a function's body is elsewhere, so the package isn't complete.
func TestBuildTakesEmptyAssembly(t *testing.T) {
	runner := &testRunner{}
	_, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(map[string]string{
		"main.go": "package main\n\nfunc main() {}\n", "empty.s": "// see main.go\n\n/* and\nmore */\n#include \"textflag.h\"\n",
	})})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(runner.calls[0].Arguments, "-complete") {
		t.Error("compiled as complete")
	}
}

type testCache struct {
	stateLock   sync.Mutex
	keyArchives map[string][]byte
}

func (self *testCache) GetCompiled(key string) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	archive, ok := self.keyArchives[key]
	return archive, ok
}

func (self *testCache) PutCompiled(key string, archive []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keyArchives[key] = archive
}

// Only the changed package and those above it compile again.
func TestBuildCompilesAgainOnlyWhatChanged(t *testing.T) {
	source := sourceOf(map[string]string{
		"go.mod": "module app\n\ngo 1.27\n", "main.go": "package main\n\nimport (\n\t_ \"app/a\"\n\t_ \"app/b\"\n)\n\nfunc main() {}\n",
		"a/a.go": "package a\n", "b/b.go": "package b\n",
	})
	cache := &testCache{keyArchives: map[string][]byte{}}
	build := func() []string {
		runner := &testRunner{answer: func(call *ToolCall) *ToolResult {
			// an archive that holds the source, as a real one depends on it
			content := []byte{}
			for _, argument := range call.Arguments {
				if file, ok := call.PathFiles[argument]; ok {
					content = append(content, file.Content...)
				}
			}
			return &ToolResult{PathOutputs: map[string][]byte{call.OutputPaths[0]: content}}
		}}
		if _, err := Build(t.Context(), &BuildArgs{Toolchain: testToolchain(t), Runner: runner, Source: source, Cache: cache}); err != nil {
			t.Fatal(err)
		}
		return runner.compiled()
	}
	if got := build(); !slices.Equal(got, []string{"app/a", "app/b", "main"}) {
		t.Errorf("first build compiled %v", got)
	}
	if got := build(); len(got) != 0 {
		t.Errorf("an unchanged build compiled %v", got)
	}
	source["b/b.go"] = &fstest.MapFile{Data: []byte("package b\n\nvar X = 1\n")}
	if got := build(); !slices.Equal(got, []string{"app/b", "main"}) {
		t.Errorf("after a change to b it compiled %v", got)
	}
}

// Packages that don't wait for each other compile at the same time, up to the setting.
func TestBuildCompilesSideBySide(t *testing.T) {
	source := map[string]string{"go.mod": "module app\n\ngo 1.27\n"}
	imports := ""
	for i := range 4 {
		source[fmt.Sprintf("p%d/p.go", i)] = "package p\n"
		imports += fmt.Sprintf("import _ \"app/p%d\"\n", i)
	}
	source["main.go"] = "package main\n\n" + imports + "\nfunc main() {}\n"
	settings := DefaultBuildSettings()
	settings.CompileMaxCount = 4
	runner := &meetingRunner{testRunner: &testRunner{}, meet: make(chan struct{}), waitCount: 4}
	if _, err := Build(t.Context(), &BuildArgs{Settings: settings, Toolchain: testToolchain(t), Runner: runner, Source: sourceOf(source)}); err != nil {
		t.Fatal(err)
	}
}

// Holds the first waitCount compiles until all of them are there.
type meetingRunner struct {
	*testRunner
	meet chan struct{}

	stateLock sync.Mutex
	waitCount int
}

func (self *meetingRunner) RunTool(ctx context.Context, call *ToolCall) (*ToolResult, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.waitCount -= 1
		if self.waitCount == 0 {
			close(self.meet)
		}
	}()
	select {
	case <-self.meet:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return self.testRunner.RunTool(ctx, call)
}

func TestAppAreasAreTheImportList(t *testing.T) {
	name := func(text string) string { return string(rune(len(text))) + text }
	imports := "\x05" + name("ur.mail") + name("open") + "\x00\x01" + name("ur.rt") + name("idle") + "\x00\x02" + name("ur.evs") + name("open") + "\x00\x03" +
		name("ur.pipe") + name("read") + "\x00\x04" + name("wasi_snapshot_preview1") + name("fd_write") + "\x00\x05"
	file := "\x00asm\x01\x00\x00\x00" + "\x01\x02\x01\x60" + "\x02" + string(rune(len(imports))) + imports
	areas, err := AppAreas([]byte(file))
	if err != nil || !slices.Equal(areas, []string{"ur.evs", "ur.mail"}) {
		t.Errorf("%v, %v", areas, err)
	}
	for cut := range len(file) {
		// a cut at a section's end is a shorter file that reads
		if areas, err := AppAreas([]byte(file[:cut])); err == nil && len(areas) != 0 {
			t.Errorf("cut at %d gives %v", cut, areas)
		}
	}
	if _, err := AppAreas([]byte("#!/bin/sh\n")); !errors.Is(err, errNoWasm) {
		t.Errorf("a script gives %v", err)
	}
}
