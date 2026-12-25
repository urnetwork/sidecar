//go:build sidecar_go_toolchain && ((darwin && (!ios || macos)) || (linux && !android) || windows)

package goappbuilder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
	"github.com/urnetwork/sidecar/goappengine"
)

// Keeps every compiled package by its key.
type keepingCache struct {
	stateLock   sync.Mutex
	keyArchives map[string][]byte
}

func (self *keepingCache) GetCompiled(key string) ([]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	archive, ok := self.keyArchives[key]
	return archive, ok
}

func (self *keepingCache) PutCompiled(key string, archive []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keyArchives[key] = archive
}

// The compiler inside this process and the native one build the same file and the same packages (WASM-3), and a build
// that is stopped is gone. make go-apps-test names the toolchain's folder.
func TestCompilerInThisProcessBuildsTheNativeOnesFile(t *testing.T) {
	directory := os.Getenv("GO_APPS_TOOLCHAIN")
	if directory == "" {
		t.Fatal("GO_APPS_TOOLCHAIN names no folder: make go-apps-test does")
	}
	toolchain, err := OpenDesktopToolchainFolder(directory, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer toolchain.Close()
	tools := toolchain.Toolchain.Manifest.NativeTools
	at := slices.IndexFunc(tools, func(tool goapp.NativeTool) bool { return tool.Goos == runtime.GOOS && tool.Goarch == runtime.GOARCH })
	if at < 0 {
		t.Fatalf("the toolchain has no compiler for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	native := goapp.NewProcessToolRunner(&goapp.ProcessToolRunnerArgs{
		ToolPath: filepath.Join(directory, filepath.FromSlash(tools[at].File)), Files: os.DirFS(directory), TemporaryDirectory: t.TempDir(),
	})
	for _, name := range []string{"hello", "notes"} {
		source := os.DirFS(filepath.Join("..", "goapp", "testdata", name))
		results, caches := []*goapp.BuildResult{}, []*keepingCache{}
		for _, runner := range []goapp.ToolRunner{native, toolchain.Runner} {
			cache := &keepingCache{keyArchives: map[string][]byte{}}
			result, err := goapp.Build(t.Context(), &goapp.BuildArgs{Toolchain: toolchain.Toolchain, Runner: runner, Source: source, Cache: cache})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			results, caches = append(results, result), append(caches, cache)
		}
		if !bytes.Equal(results[0].File, results[1].File) || !maps.EqualFunc(caches[0].keyArchives, caches[1].keyArchives, bytes.Equal) {
			t.Errorf("%s: %s of %d bytes and %s of %d bytes", name, results[0].Sha256, len(results[0].File), results[1].Sha256, len(results[1].File))
		}
	}

	errStop := errors.New("stopped by the test")
	ctx, cancel := context.WithTimeoutCause(t.Context(), 100*time.Millisecond, errStop)
	defer cancel()
	if _, err := goapp.Build(ctx, &goapp.BuildArgs{Toolchain: toolchain.Toolchain, Runner: toolchain.Runner, Source: os.DirFS("../goapp/testdata/hello")}); !errors.Is(err, errStop) {
		t.Errorf("a stopped build: %v", err)
	}
}

type silentPipe struct{}

func (self silentPipe) Attach(send func(frames []byte)) {}
func (self silentPipe) Open(area string, stream uint32) {}
func (self silentPipe) Write(frames []byte)             {}

// What an app on a computer does with a Go app: its builder makes the file with the compiler inside this process, and its
// engine runs it, waits and a panic too (WASM-2, WASM-10). It needs no native compiler, so it runs on every desktop.
func TestADesktopAppBuildsAndRunsGoApps(t *testing.T) {
	directory := os.Getenv("GO_APPS_TOOLCHAIN")
	if directory == "" {
		t.Fatal("GO_APPS_TOOLCHAIN names no folder: make go-apps-test does")
	}
	stateDirectory, networkId := t.TempDir(), sidecar.Id{1}
	toolchain, err := OpenDesktopToolchainFolder(directory, stateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	builder := NewDesktopGoAppBuilder(t.Context(), &DesktopGoAppBuilderArgs{
		Toolchain: toolchain, NetworkId: func() *sidecar.Id { return &networkId }, StateDirectory: stateDirectory,
	})
	engine, err := goappengine.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close(context.Background())
	testdata := filepath.Join("..", "goapp", "testdata")
	for _, c := range []struct {
		name       string
		source     fs.FS
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"hello", os.DirFS(filepath.Join(testdata, "hello")), 0, "100000 rows, 3722788 bytes, sha256 33e8be2340f047f6d899ac71f61cb47975eeb26030ad722a9503b6bb2fdafad8\n", ""},
		{"waiting", os.DirFS(filepath.Join(testdata, "waiting")), 0, "ok all\nok deferred\n", ""},
		{"panic", fstest.MapFS{"main.go": {Data: []byte("package main\n\nfunc main() {\n\tpanic(\"the test's own\")\n}\n")}}, 2, "", "panic: the test's own"},
	} {
		start := time.Now()
		built, err := builder.BuildGoApp(t.Context(), &sidecar.GoAppBuildRun{Source: c.source})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		builtTimeout := time.Since(start)
		stateLock, stdout, stderr := sync.Mutex{}, strings.Builder{}, strings.Builder{}
		start = time.Now()
		end, err := engine.RunGoApp(t.Context(), &sidecar.GoAppEngineRun{
			File: built.File, Args: []string{c.name}, MaxMemoryByteCount: 256 * 1024 * 1024, MaxFileByteCount: 16 * 1024 * 1024, Started: func(modules []string) {},
			Output: func(isErr bool, content []byte, droppedByteCount int64) {
				stateLock.Lock()
				defer stateLock.Unlock()
				if isErr {
					stderr.Write(content)
				} else {
					stdout.Write(content)
				}
			},
			// these programs ask nothing of the app
			Areas: sidecar.GoAppAreas(), Pipe: silentPipe{},
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if end.Reason != sidecar.GoAppEndExited || end.ExitCode != c.wantCode || !strings.HasSuffix(stdout.String(), c.wantStdout) || strings.Contains(stdout.String(), "FAIL") ||
			!strings.Contains(stderr.String(), c.wantStderr) || (c.wantStderr == "" && stderr.Len() != 0) {
			t.Errorf("%s: %+v\n%s%s", c.name, end, stdout.String(), stderr.String())
		}
		t.Logf("%s on %s/%s: built in %s, %d bytes, sha256 %x; ran in %s", c.name, runtime.GOOS, runtime.GOARCH, builtTimeout.Round(time.Millisecond), len(built.File), sha256.Sum256(built.File), time.Since(start).Round(time.Millisecond))
	}
}
