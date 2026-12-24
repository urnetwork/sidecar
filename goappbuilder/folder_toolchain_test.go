//go:build sidecar_go_toolchain && ((darwin && (!ios || macos)) || (linux && !android) || windows)

package goappbuilder

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/goapp"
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
