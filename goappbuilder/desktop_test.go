//go:build (darwin && (!ios || macos)) || (linux && !android) || windows

package goappbuilder

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

func TestDesktopToolchainIsBesideTheProgram(t *testing.T) {
	folder := t.TempDir()
	if _, err := OpenDesktopToolchain(folder); !errors.Is(err, ErrNoDesktopToolchain) {
		t.Errorf("an empty folder: %v", err)
	}
	toolName := DesktopToolName
	if runtime.GOOS == "windows" {
		toolName += ".exe"
	}
	if err := os.WriteFile(filepath.Join(folder, toolName), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDesktopToolchain(folder); !errors.Is(err, ErrNoDesktopToolchain) {
		t.Errorf("a tool without its library: %v", err)
	}
	library := bytes.Buffer{}
	writer := zip.NewWriter(&library)
	entry, err := writer.Create(desktopManifestName)
	if err != nil {
		t.Fatal(err)
	}
	entry.Write([]byte(testManifest))
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, DesktopLibraryName), library.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	toolchain, err := OpenDesktopToolchain(folder)
	if err != nil {
		t.Fatal(err)
	}
	if toolchain.Toolchain.Manifest.Id != "test" || string(toolchain.Manifest) != testManifest {
		t.Errorf("manifest %+v", toolchain.Toolchain.Manifest)
	}
	if err := toolchain.Close(); err != nil {
		t.Error(err)
	}
}

// What builds made is kept by network, and nothing before there is one.
func TestDesktopKeepsBuildsByNetwork(t *testing.T) {
	stateDirectory, networkId := t.TempDir(), (*sidecar.Id)(nil)
	kept := &networkFiles{
		networkId: func() *sidecar.Id { return networkId }, directory: stateDirectory, compiledMaxByteCount: DefaultDesktopSettings().CompiledMaxByteCount,
	}
	key := strings.Repeat("ab", 32)
	kept.PutCompiled(key, []byte("before"))
	if _, ok := kept.GetCompiled(key); ok {
		t.Error("a package was kept without a network")
	}
	first, second := sidecar.Id{1}, sidecar.Id{2}
	networkId = &first
	kept.PutCompiled(key, []byte("first"))
	if err := kept.WriteModuleFile(t.Context(), "text.example/@v/v1.0.0.mod", []byte("module text.example\n")); err != nil {
		t.Fatal(err)
	}
	networkId = &second
	if _, ok := kept.GetCompiled(key); ok {
		t.Error("another network's package was given")
	}
	if _, err := kept.ReadModuleFile(t.Context(), "text.example/@v/v1.0.0.mod"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("another network's module: %v", err)
	}
	networkId = &first
	if archive, ok := kept.GetCompiled(key); !ok || string(archive) != "first" {
		t.Errorf("kept %q, %t", archive, ok)
	}
	if entries, err := os.ReadDir(stateDirectory); err != nil || len(entries) != 1 || entries[0].Name() != first.String() {
		t.Errorf("the folder holds %v, %v", entries, err)
	}
}

// A desktop's builder keeps a network's packages under its state folder, and lets go of the library when it ends.
func TestDesktopBuilderBuilds(t *testing.T) {
	parsed, err := goapp.ReadToolchain([]byte(testManifest))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	library := &testCloser{closed: make(chan struct{})}
	stateDirectory, networkId := t.TempDir(), sidecar.Id{1}
	builder := NewDesktopGoAppBuilder(ctx, &DesktopGoAppBuilderArgs{
		Toolchain: &DesktopToolchain{Toolchain: parsed, Manifest: []byte(testManifest), Runner: &testRunner{}, library: library},
		NetworkId: func() *sidecar.Id { return &networkId }, StateDirectory: stateDirectory,
	})
	built, err := builder.BuildGoApp(ctx, &sidecar.GoAppBuildRun{Source: testSource("fmt")})
	if err != nil || string(built.File) != testFile {
		t.Fatalf("built %+v, %v", built, err)
	}
	if entries, err := os.ReadDir(filepath.Join(stateDirectory, "goapps", networkId.String(), "compiled")); err != nil || len(entries) == 0 {
		t.Errorf("the network's folder holds %v, %v", entries, err)
	}
	cancel()
	<-library.closed
}

type testCloser struct {
	closed chan struct{}
}

func (self *testCloser) Close() error {
	close(self.closed)
	return nil
}
