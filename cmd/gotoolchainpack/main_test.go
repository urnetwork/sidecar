package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

func testToolchain(t *testing.T) fstest.MapFS {
	t.Helper()
	toolchain := fstest.MapFS{"LICENSE": {Data: []byte("the Go license")}}
	file := func(name string, content string) goapp.ToolchainFile {
		toolchain[name] = &fstest.MapFile{Data: []byte(content)}
		sum := sha256.Sum256([]byte(content))
		return goapp.ToolchainFile{File: name, Sha256: hex.EncodeToString(sum[:]), Size: int64(len(content))}
	}
	driver := file("go-build.wasm", "ur.io's driver")
	manifest := &goapp.ToolchainManifest{
		FormatVersion: 1, GoVersion: goapp.ToolchainGoVersion, Id: "id", WasmTool: file("go-tool.wasm", strings.Repeat("compiler ", 100)), BuildTool: &driver,
		NativeTools: []goapp.NativeTool{{Goos: "linux"}},
		Packages:    []*goapp.LibraryPackage{{ToolchainFile: file("lib/fmt.a", "fmt")}, {ToolchainFile: file("lib/errors.a", "errors")}},
	}
	content, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	toolchain["manifest.json"] = &fstest.MapFile{Data: content}
	return toolchain
}

// The pack has the compiler and the library under the names that a phone's app reads, says so in its own list, leaves a
// desktop's compiler and the driver out, and is the same each time.
func TestPackIsTheSameEachTime(t *testing.T) {
	content, _, err := pack(testToolchain(t))
	if err != nil {
		t.Fatal(err)
	}
	if again, _, err := pack(testToolchain(t)); err != nil || !bytes.Equal(content, again) {
		t.Errorf("the same toolchain gives another pack: %v", err)
	}
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range reader.File {
		names = append(names, entry.Name)
		if entry.Method != zip.Store {
			t.Errorf("%s is compressed twice", entry.Name)
		}
	}
	if got := strings.Join(names, " "); got != "LICENSE manifest.json.z go-tool.wasm.z lib/errors.a.z lib/fmt.a.z" {
		t.Errorf("the pack has %s", got)
	}
	unpacked := func(name string) string {
		file, err := reader.Open(name + ".z")
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		plain, err := gzip.NewReader(file)
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(plain)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	if unpacked("lib/fmt.a") != "fmt" {
		t.Error("a library isn't what it was")
	}
	listed := &goapp.ToolchainManifest{}
	if err := json.Unmarshal([]byte(unpacked("manifest.json")), listed); err != nil || listed.BuildTool != nil || len(listed.NativeTools) != 0 || len(listed.Packages) != 2 {
		t.Errorf("its list is %+v: %v", listed, err)
	}
}

func TestPackRefusesAnotherFile(t *testing.T) {
	toolchain := testToolchain(t)
	toolchain["lib/fmt.a"] = &fstest.MapFile{Data: []byte("fmT")}
	if _, _, err := pack(toolchain); err == nil {
		t.Error("a file that the list doesn't name is packed")
	}
}

// The list of released files gets the pack once and stays a list, and the api's folder has all that its store reads.
func TestPackIsNamedAndPlaced(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "infer_manifest_released.json")
	if err := os.WriteFile(path, []byte("[\n  {\"name\":\"a model\"}\n]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pin := &sidecar.GoToolchainPin{GoVersion: "go1.99.1", Sha256: strings.Repeat("a", 64), IndexSha256: strings.Repeat("b", 64), ByteCount: 4}
	if err := errors.Join(writeReleased(path, pin), writeReleased(path, pin)); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	files := []*sidecar.InferReleasedModelFile{}
	if err := json.Unmarshal(content, &files); err != nil || len(files) != 2 || files[1].Name != "go-toolchain-go1.99.1.pack" || files[1].Sha256 != pin.Sha256 || files[1].ByteCount != 4 {
		t.Errorf("the list is %s: %v", content, err)
	}
	version := filepath.Join(directory, "1")
	if err := writeConfig(version, pin, []byte("pack"), []byte("index")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"go-toolchain-go1.99.1.pack": "pack", "go-toolchain-go1.99.1.pack.index.json": "index"} {
		if content, err := os.ReadFile(filepath.Join(version, name)); err != nil || string(content) != want {
			t.Errorf("%s is %q: %v", name, content, err)
		}
	}
	if content, err := os.ReadFile(filepath.Join(version, "manifest.json")); err != nil || !strings.Contains(string(content), pin.Sha256) {
		t.Errorf("the manifest is %s: %v", content, err)
	}
	if err := writeConfig(version, pin, nil, nil); err == nil {
		t.Error("a version that is there was written over")
	}
}
