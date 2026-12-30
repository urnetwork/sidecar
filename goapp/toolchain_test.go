//go:build sidecar_go_toolchain

// The driver with the real toolchain: Go apps are built with the native and the wasm compiler and run in Node, whose
// WASI isn't the apps' own (DESIGN-COMPUTE.md §58.3, §58.5; WASM-3, WASM-10). make go-apps-test builds the toolchain and
// names its folder in GO_APPS_TOOLCHAIN. Each test takes well under a minute alone.

package goapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

// The toolchain that the environment names.
func builtToolchain(t *testing.T) (*Toolchain, string) {
	t.Helper()
	directory := os.Getenv("GO_APPS_TOOLCHAIN")
	if directory == "" {
		t.Fatal("GO_APPS_TOOLCHAIN names no folder: make go-apps-test does")
	}
	manifest, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	toolchain, err := ReadToolchain(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return toolchain, directory
}

func nativeRunner(t *testing.T) *ProcessToolRunner {
	t.Helper()
	toolchain, directory := builtToolchain(t)
	for _, tool := range toolchain.Manifest.NativeTools {
		if tool.Goos == runtime.GOOS && tool.Goarch == runtime.GOARCH {
			return NewProcessToolRunner(&ProcessToolRunnerArgs{
				ToolPath: filepath.Join(directory, filepath.FromSlash(tool.File)), Files: os.DirFS(directory), TemporaryDirectory: t.TempDir(),
			})
		}
	}
	t.Fatalf("the toolchain has no compiler for %s/%s", runtime.GOOS, runtime.GOARCH)
	return nil
}

// Runs the wasm program in Node, with copies of its files, since WASI lets no link out of a folder. A library archive is
// cut to the bytes the call says it reads.
type nodeToolRunner struct {
	t         *testing.T
	directory string
	toolchain *Toolchain
}

func newNodeToolRunner(t *testing.T) *nodeToolRunner {
	toolchain, directory := builtToolchain(t)
	return &nodeToolRunner{t: t, directory: directory, toolchain: toolchain}
}

func (self *nodeToolRunner) RunTool(ctx context.Context, call *ToolCall) (*ToolResult, error) {
	callDirectory := self.t.TempDir()
	for name, file := range call.PathFiles {
		content := file.Content
		if file.ToolchainFile != "" {
			archive, err := os.ReadFile(filepath.Join(self.directory, filepath.FromSlash(file.ToolchainFile)))
			if err != nil {
				return nil, err
			}
			if 0 < file.Size {
				archive = archive[:file.Size]
			}
			content = archive
		}
		if err := writeFileWhole(filepath.Join(callDirectory, filepath.FromSlash(name)), content); err != nil {
			return nil, err
		}
	}
	for _, name := range call.OutputPaths {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(callDirectory, filepath.FromSlash(name))), 0o700); err != nil {
			return nil, err
		}
	}
	command := exec.CommandContext(ctx, "node", slices.Concat([]string{"--disable-warning=ExperimentalWarning", "testdata/tool.mjs", filepath.Join(self.directory, filepath.FromSlash(self.toolchain.Manifest.WasmTool.File)), callDirectory}, call.Arguments)...)
	stdout, stderr := bytes.Buffer{}, bytes.Buffer{}
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil && !errors.As(err, new(*exec.ExitError)) {
		return nil, err
	}
	result := &ToolResult{ExitCode: command.ProcessState.ExitCode(), Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), PathOutputs: map[string][]byte{}}
	for _, name := range call.OutputPaths {
		if output, err := os.ReadFile(filepath.Join(callDirectory, filepath.FromSlash(name))); err == nil {
			result.PathOutputs[name] = output
		}
	}
	return result, nil
}

func buildWith(t *testing.T, runner ToolRunner, source fs.FS, cache CompileCache) (*BuildResult, error) {
	t.Helper()
	toolchain, _ := builtToolchain(t)
	settings := DefaultBuildSettings()
	settings.CompileMaxCount = 2
	return Build(t.Context(), &BuildArgs{Settings: settings, Toolchain: toolchain, Runner: runner, Source: source, Cache: cache})
}

// Runs a built file in the tests' host. Returns what it printed and its exit code.
func runFile(t *testing.T, file []byte, directory string) (string, string, int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.wasm")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "node", "--disable-warning=ExperimentalWarning", "testdata/host.mjs", path, directory)
	stdout, stderr := bytes.Buffer{}, bytes.Buffer{}
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil && !errors.As(err, new(*exec.ExitError)) {
		t.Fatal(err)
	}
	if code := command.ProcessState.ExitCode(); code == -1 {
		t.Errorf("node itself ended: %s", command.ProcessState)
	}
	return stdout.String(), stderr.String(), command.ProcessState.ExitCode()
}

// The files are the ones the manifest names, and every app's toolchain has the same.
func TestToolchainIsItsManifests(t *testing.T) {
	toolchain, directory := builtToolchain(t)
	files := []ToolchainFile{toolchain.Manifest.WasmTool}
	for _, tool := range toolchain.Manifest.NativeTools {
		files = append(files, tool.ToolchainFile)
	}
	for _, libraryPackage := range toolchain.Manifest.Packages {
		files = append(files, libraryPackage.ToolchainFile)
		if libraryPackage.ExportSize <= 0 || libraryPackage.Size < libraryPackage.ExportSize {
			t.Errorf("%s: %d bytes of %d are for a compile", libraryPackage.ImportPath, libraryPackage.ExportSize, libraryPackage.Size)
		}
	}
	for _, file := range files {
		content, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(file.File)))
		if err != nil {
			t.Error(err)
			continue
		}
		hash := sha256.Sum256(content)
		if hex.EncodeToString(hash[:]) != file.Sha256 || int64(len(content)) != file.Size {
			t.Errorf("%s isn't the manifest's", file.File)
		}
	}
}

// WASM-3: one source gives one file, and each package one archive, by the native compiler and the wasm one.
func TestNativeAndWasmToolsBuildTheSameFile(t *testing.T) {
	for _, name := range []string{"hello", "notes"} {
		caches := []*testCache{}
		results := []*BuildResult{}
		for _, runner := range []ToolRunner{nativeRunner(t), newNodeToolRunner(t)} {
			cache := &testCache{keyArchives: map[string][]byte{}}
			result, err := buildWith(t, runner, os.DirFS(filepath.Join("testdata", name)), cache)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			caches = append(caches, cache)
			results = append(results, result)
		}
		if !maps.EqualFunc(caches[0].keyArchives, caches[1].keyArchives, bytes.Equal) {
			t.Errorf("%s: the two compilers' archives differ", name)
		}
		if !bytes.Equal(results[0].File, results[1].File) {
			at := 0
			for at < min(len(results[0].File), len(results[1].File)) && results[0].File[at] == results[1].File[at] {
				at += 1
			}
			t.Errorf("%s: %d and %d bytes, the first difference at %d", name, len(results[0].File), len(results[1].File), at)
		}
		t.Logf("%s: %d bytes, sha256 %s", name, len(results[0].File), results[0].Sha256)
	}
}

// The compiler inside a release's ur gives the same file as the apps' (WASM-3), through ur's own command and with no
// daemon. GO_APPS_UR names a ur that make build built with this toolchain.
func TestUrBuildsTheSameFile(t *testing.T) {
	ur := os.Getenv("GO_APPS_UR")
	if ur == "" {
		t.Fatal("GO_APPS_UR names no ur: make go-apps-test does")
	}
	home := t.TempDir()
	for _, name := range []string{"hello", "notes"} {
		want, err := buildWith(t, newNodeToolRunner(t), os.DirFS(filepath.Join("testdata", name)), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// ur writes a go.mod where the source has none, so it gets a folder of its own
		folder := filepath.Join(t.TempDir(), name)
		if err := os.CopyFS(folder, os.DirFS(filepath.Join("testdata", name))); err != nil {
			t.Fatal(err)
		}
		outputPath := filepath.Join(t.TempDir(), name+".wasm")
		command := exec.CommandContext(t.Context(), ur, "go", "build", folder, "--output="+outputPath, "--offline")
		// the person's caches and state stay out of it
		command.Env = append(os.Environ(), "HOME="+home, "XDG_CACHE_HOME="+home, "XDG_STATE_HOME="+home, "XDG_CONFIG_HOME="+home, "LOCALAPPDATA="+home, "UR_INSTANCE=go-apps-test")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, output)
		}
		if built, err := os.ReadFile(outputPath); err != nil || !bytes.Equal(built, want.File) {
			t.Errorf("%s: %d bytes and %d of the wasm compiler's, %v", name, len(built), len(want.File), err)
		}
	}
}

func TestGoAppsRun(t *testing.T) {
	result, err := buildWith(t, nativeRunner(t), os.DirFS("testdata/hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runFile(t, result.File, t.TempDir())
	// the same program built by Go's own tools for this computer prints this
	command := exec.CommandContext(t.Context(), "go", "run", "./testdata/hello")
	want, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || stdout != string(want) || stderr != "" {
		t.Errorf("hello ended with %d\n%s%swant\n%s", code, stdout, stderr, want)
	}

	if result, err = buildWith(t, nativeRunner(t), os.DirFS("testdata/notes"), nil); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runFile(t, result.File, t.TempDir())
	want = []byte(`text/one.txt: one
text/more/_two.txt: two
notes.example/app/main.go 26
notes.example/app/store/store.go 7
go1.27.5 notes.example/app notes.example/app (devel)
wasip1 wasm go1.27.5
tracebacklabels=0,urlstrictcolons=0,x509sslcertoverrideplatform=0
`)
	if code != 0 || stdout != string(want) || stderr != "" {
		t.Errorf("notes ended with %d\n%s%swant\n%s", code, stdout, stderr, want)
	}
	if areas, err := AppAreas(result.File); err != nil || len(areas) != 0 {
		t.Errorf("areas %v, %v", areas, err)
	}
}

// WASM-10: waits of every kind give the engine back and come back in time. testdata/waiting says which.
func TestGoAppsWait(t *testing.T) {
	result, err := buildWith(t, nativeRunner(t), os.DirFS("testdata/waiting"), nil)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runFile(t, result.File, t.TempDir())
	if code != 0 || !strings.HasSuffix(stdout, "ok all\nok deferred\n") || strings.Contains(stdout, "FAIL") {
		t.Errorf("it ended with %d\n%s%s", code, stdout, stderr)
	}
}

// The ur package that the library carries, from a built file: calls at once and in turn, one given up, a folder that is
// followed, and http.Serve on a published name (WASM-10; §58.5). testdata/bridge says which.
func TestGoAppsUseTheBridge(t *testing.T) {
	main, err := os.ReadFile("testdata/bridge/main.go.txt")
	if err != nil {
		t.Fatal(err)
	}
	result, err := buildWith(t, nativeRunner(t), fstest.MapFS{"main.go": {Data: main}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runFile(t, result.File, t.TempDir())
	want := `bridge desk true
no file: true true
written: 1 <nil>
on an old version: true
given up: true
at once: 200 200 <nil>
read: 2 <nil> <nil>
wrote: /evs/family/count.txt <nil> 1
holds: 2 visits <nil>
not for it: true
somebody else wrote: true theirs
closed: true
changed: notes/a.txt written 8 true
taken back: true
published: https://notes.home.example members
HTTP/1.1 200 OK
Content-Length: 13
Content-Type: text/plain; charset=utf-8
Connection: close

GET /all: one
stopped: true
`
	if code != 0 || stdout != want || stderr != "" {
		t.Errorf("it ended with %d\n%s%swant\n%s", code, stdout, stderr, want)
	}
	// what it never calls, mail, isn't in the file
	if areas, err := AppAreas(result.File); err != nil || !slices.Equal(areas, []string{"ur.device", "ur.evs", "ur.tls"}) {
		t.Errorf("areas %v, %v", areas, err)
	}
}

// http.Get, net.Dial and the rest of Go's own network reach the outside through the app around the file, and need no word
// of ur in the source (WASM-10; §58.5). testdata/dialing says which.
func TestGoAppsDialWithGosOwnNetwork(t *testing.T) {
	result, err := buildWith(t, nativeRunner(t), os.DirFS("testdata/dialing"), nil)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runFile(t, result.File, t.TempDir())
	want := `200 asked for /hello at example.com <nil>
200 its own /here <nil>
192.0.2.7:80 true <nil>
given up: true
refused: dial tcp refused.example:80: ur device.dial refused.example:80: refused
certificates: true
`
	if code != 0 || stdout != want || stderr != "" {
		t.Errorf("it ended with %d\n%s%swant\n%s", code, stdout, stderr, want)
	}
	if areas, err := AppAreas(result.File); err != nil || !slices.Equal(areas, []string{"ur.device"}) {
		t.Errorf("areas %v, %v", areas, err)
	}
}

// Each way a Go app ends reaches the host.
func TestGoAppsEnd(t *testing.T) {
	result, err := buildWith(t, nativeRunner(t), os.DirFS("testdata/ending"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		way        string
		wantCode   int
		wantStderr string
	}{
		{"return", 0, ""}, {"write", 0, ""}, {"exit", 3, ""},
		{"panic", 2, "app/main.go:22"}, {"goroutine", 2, "app/main.go:24"}, {"deadlock", 90, "every goroutine waits"},
	} {
		directory := t.TempDir()
		if err := os.WriteFile(filepath.Join(directory, "input.txt"), []byte(c.way), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runFile(t, result.File, directory)
		if code != c.wantCode || stdout != "" || !strings.Contains(stderr, c.wantStderr) || (c.wantStderr == "" && stderr != "") {
			t.Errorf("%s ended with %d\n%s%s", c.way, code, stdout, stderr)
		}
		if written, err := os.ReadFile(filepath.Join(directory, "output.txt")); (c.way == "write") != (string(written) == "written") {
			t.Errorf("%s: output.txt has %q, %v", c.way, written, err)
		}
	}
}

// The compiler's own faults by file, line and column, all of them, from every package.
func TestCompilersFaultsAreDiagnostics(t *testing.T) {
	main := "package main\n\nimport (\n\t\"os\"\n\t\"app/a\"\n)\n\nfunc main() {\n\ta.F()\n}\n"
	a := "package a\n\nfunc F() {\n"
	want := []string{}
	for i := range 15 {
		a += "\tnone" + string(rune('a'+i)) + "()\n"
		want = append(want, "a/a.go:"+[]string{"4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"}[i]+":2: undefined: none"+string(rune('a'+i)))
	}
	a += "}\n"
	source := fstest.MapFS{"go.mod": {Data: []byte("module app\n\ngo 1.27\n")}, "main.go": {Data: []byte(main)}, "a/a.go": {Data: []byte(a)}}
	for _, runner := range []ToolRunner{nativeRunner(t), newNodeToolRunner(t)} {
		_, err := buildWith(t, runner, source, nil)
		sourceErr := (*SourceError)(nil)
		if !errors.As(err, &sourceErr) || err.Error() != strings.Join(want, "\n") {
			t.Errorf("got\n%v\nwant\n%s", err, strings.Join(want, "\n"))
		}
	}

	source["a/a.go"] = &fstest.MapFile{Data: []byte("package a\n\nfunc F() {}\n")}
	_, err := buildWith(t, nativeRunner(t), source, nil)
	if err == nil || err.Error() != "main.go:4:2: \"os\" imported and not used" {
		t.Errorf("an unused import: %v", err)
	}

	// a feature newer than go.mod's Go
	source["go.mod"] = &fstest.MapFile{Data: []byte("module app\n\ngo 1.21\n")}
	source["main.go"] = &fstest.MapFile{Data: []byte("package main\n\nfunc main() {\n\tfor range 3 {\n\t}\n}\n")}
	_, err = buildWith(t, nativeRunner(t), source, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "main.go:4:12: cannot range over 3") {
		t.Errorf("a newer feature: %v", err)
	}
}

// Every package of the library compiles into an importing package and links, each for itself in one Go app.
func TestEveryLibraryPackageLinks(t *testing.T) {
	toolchain, _ := builtToolchain(t)
	imports := strings.Builder{}
	count := 0
	for _, libraryPackage := range toolchain.Manifest.Packages {
		importPath := libraryPackage.ImportPath
		if strings.HasPrefix(importPath, "vendor/") || !mayImportInternal("app", importPath) {
			continue
		}
		imports.WriteString("import _ \"" + importPath + "\"\n")
		count += 1
	}
	source := fstest.MapFS{"main.go": {Data: []byte("package main\n\n" + imports.String() + "\nfunc main() { println(\"ok\") }\n")}}
	result, err := buildWith(t, nativeRunner(t), source, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runFile(t, result.File, t.TempDir()); code != 0 || stderr != "ok\n" {
		t.Errorf("it ended with %d: %s", code, stderr)
	}
	t.Logf("%d packages, %d bytes", count, len(result.File))
}

// A build takes its files from the call alone, so two at once don't meet.
func TestBuildsAtOnceDontMeet(t *testing.T) {
	runner := nativeRunner(t)
	waitGroup := sync.WaitGroup{}
	hashes := make([]string, max(2, min(4, runtime.NumCPU())))
	for i := range hashes {
		waitGroup.Go(func() {
			result, err := buildWith(t, runner, os.DirFS("testdata/ending"), nil)
			if err != nil {
				t.Error(err)
				return
			}
			hashes[i] = result.Sha256
		})
	}
	waitGroup.Wait()
	if len(slices.Compact(hashes)) != 1 {
		t.Errorf("files %v", hashes)
	}
}
