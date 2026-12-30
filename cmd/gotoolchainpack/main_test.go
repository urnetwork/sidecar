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

// A pin says which source of the ur package an app's compiler has, so a toolchain that was made from another one, or whose
// list doesn't say, gives no pack and no pin.
func TestPackRefusesAToolchainOfAnotherSource(t *testing.T) {
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	if err := errors.Join(
		os.CopyFS(path("source"), fstest.MapFS{"ur/ur.go": {Data: []byte("package ur\n")}, "protocol/wire/wire.go": {Data: []byte("package wire\n")}}),
		os.CopyFS(path("go-apps"), testToolchain(t)),
		os.Mkdir(path("pin"), 0o755),
	); err != nil {
		t.Fatal(err)
	}
	const released = "[\n  {\"name\":\"a model\"}\n]\n"
	if err := os.WriteFile(path("pin/infer_manifest_released.json"), []byte(released), 0o644); err != nil {
		t.Fatal(err)
	}
	made := func(bridgeSum string) error {
		content, err := os.ReadFile(path("go-apps/manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		manifest := &goapp.ToolchainManifest{}
		if err := json.Unmarshal(content, manifest); err != nil {
			t.Fatal(err)
		}
		manifest.BridgeSum = bridgeSum
		if content, err = json.Marshal(manifest); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path("go-apps/manifest.json"), content, 0o644); err != nil {
			t.Fatal(err)
		}
		return run([]string{"-toolchain", path("go-apps"), "-bridge", path("source/ur"), "-out", path("pack"), "-pin", path("pin")})
	}
	sum := func() string {
		bridge, err := sidecar.GoToolchainBridgeSum(os.DirFS(path("source/ur")), os.DirFS(path("source/protocol/wire")))
		if err != nil {
			t.Fatal(err)
		}
		return bridge
	}
	refused := func(what string, bridgeSum string) {
		if err := made(bridgeSum); err == nil {
			t.Errorf("%s: a pack was made", what)
		}
		content, err := os.ReadFile(path("pin/infer_manifest_released.json"))
		if err != nil || string(content) != released {
			t.Errorf("%s: the released files are %s, %v", what, content, err)
		}
		for _, name := range []string{"pack", "pin/go_toolchain_pack.json", "pin/go_toolchain_pack_index.json"} {
			if _, err := os.Stat(path(name)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: %s is there: %v", what, name, err)
			}
		}
	}
	refused("a list that names no source", "")
	before := sum()
	for _, changed := range []string{"source/ur/ur.go", "source/protocol/wire/wire.go"} {
		if err := os.WriteFile(path(changed), []byte("package changed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		refused(changed+" changed since", before)
		before = sum()
	}
	if err := made(before); err != nil {
		t.Fatalf("a toolchain of this source: %v", err)
	}
	pin := &sidecar.GoToolchainPin{}
	content, err := os.ReadFile(path("pin/go_toolchain_pack.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, pin); err != nil || pin.BridgeSum != before {
		t.Errorf("the pin is %s, %v, of the source %s", content, err, before)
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
