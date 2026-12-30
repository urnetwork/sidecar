// gotoolchainpack makes the one file that an app without the Go compiler downloads it as (DESIGN-COMPUTE.md §58.3;
// go_toolchain_pack.go), and what the app holds that download to:
//
//	go run ./cmd/gotoolchainpack -toolchain <go-apps> -bridge ur -out <file> -pin .
//	go run ./cmd/gotoolchainpack -toolchain <go-apps> -bridge ur -out <file> -config <config>/all/models/<version>
//
// The toolchain is what `cmd/gotoolchain build -bridge ur` wrote, from the ur package that is here: one of another source is
// refused, since an app would get that one. The pack is a zip whose entries are the files that a phone's app
// carries in Google Play's version, compressed one by one as sdk's goapp/pack.mjs does and named the same, so that the app
// reads either the same way. It has no compiler for a desktop and no driver, which is part of the app. The same toolchain
// gives the same pack on every machine.
//
// -pin writes go_toolchain_pack.json and go_toolchain_pack_index.json, which are committed: every app is built with them. It
// also names the pack in infer_manifest_released.json, which the api and `sidecarctl compute models check` hold their files
// to; take one out there that no release ever had. A release whose toolchain gives another pack than they say needs them
// anew first. Without -pin the pack is held to the committed ones.
//
// -config writes the pack as a version of the model files that the api serves, a new folder: the pack, its index and the
// manifest.json that names both. It is there before an app with that pin is out.

package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

// Small enough that a phone's connection that drops loses little.
const chunkByteCount = 4 * 1024 * 1024

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gotoolchainpack:", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	flags := flag.NewFlagSet("gotoolchainpack", flag.ContinueOnError)
	toolchainPath := flags.String("toolchain", "", "the folder that gotoolchain build made")
	bridgePath := flags.String("bridge", "ur", "the folder of the ur package that the toolchain was built with")
	outputPath := flags.String("out", "", "the pack's file")
	pinPath := flags.String("pin", "", "the folder to write the pin and the index to; empty holds the pack to the committed ones")
	configPath := flags.String("config", "", "a new folder for the pack as the api's config holds it; empty writes none")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *toolchainPath == "" || *outputPath == "" {
		return errors.New("-toolchain or -out is missing")
	}
	content, manifest, err := pack(os.DirFS(*toolchainPath))
	if err != nil {
		return err
	}
	bridge, err := sidecar.GoToolchainBridgeSum(os.DirFS(*bridgePath), os.DirFS(filepath.Join(*bridgePath, "..", "protocol", "wire")))
	if err != nil {
		return err
	}
	if manifest.BridgeSum != bridge {
		// a pin of it would say that apps get this source, and they would get what the toolchain has
		return fmt.Errorf("the toolchain's ur package wasn't made from the source in %s: make the toolchain anew, then its pack", *bridgePath)
	}
	index, err := sidecar.InferModelIndexBuild(bytes.NewReader(content), chunkByteCount, sidecar.DefaultInferSettings())
	if err != nil {
		return err
	}
	pin := &sidecar.GoToolchainPin{Id: manifest.Id, GoVersion: manifest.GoVersion, ToolSha256: manifest.WasmTool.Sha256, BridgeSum: bridge,
		ByteCount: index.ByteCount(), Sha256: index.FileSha256(), IndexSha256: index.IndexSha256()}
	if err := os.WriteFile(*outputPath, content, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s %d bytes, sha256 %s\n", *outputPath, pin.ByteCount, pin.Sha256)
	if *pinPath == "" {
		if committed := sidecar.ReleaseGoToolchainPin(); committed == nil || *committed != *pin {
			return errors.New("this isn't the pack that the apps are built to ask for: write the pin anew with -pin, and commit it")
		}
		return writeConfig(*configPath, pin, content, index.Bytes())
	}
	pinContent, err := json.MarshalIndent(pin, "", "  ")
	if err != nil {
		return err
	}
	return errors.Join(
		os.WriteFile(filepath.Join(*pinPath, "go_toolchain_pack.json"), append(pinContent, '\n'), 0o644),
		os.WriteFile(filepath.Join(*pinPath, "go_toolchain_pack_index.json"), index.Bytes(), 0o644),
		writeReleased(filepath.Join(*pinPath, "infer_manifest_released.json"), pin),
		writeConfig(*configPath, pin, content, index.Bytes()),
	)
}

// The pack's name where it stands among the api's files. The apps ask for it by its SHA-256.
func packName(pin *sidecar.GoToolchainPin) string {
	return "go-toolchain-" + pin.GoVersion + ".pack"
}

// Adds the pack to the files that releases ask for, unless it is there.
func writeReleased(path string, pin *sidecar.GoToolchainPin) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines, isWhole := bytes.CutSuffix(content, []byte("}\n]\n"))
	if !isWhole {
		return errors.New(path + " isn't a list with an entry on each line")
	}
	if bytes.Contains(content, []byte(pin.Sha256)) {
		return nil
	}
	entry, err := json.Marshal(map[string]any{"name": packName(pin), "byte_count": pin.ByteCount, "sha256": pin.Sha256, "index_sha256": pin.IndexSha256})
	if err != nil {
		return err
	}
	return os.WriteFile(path, slices.Concat(lines, []byte("},\n  "), entry, []byte("\n]\n")), 0o644)
}

// Writes the pack as a version of the api's model files (server's ComputeModelConfigStore reads it), into a folder that
// isn't there.
func writeConfig(directory string, pin *sidecar.GoToolchainPin, content []byte, index []byte) error {
	if directory == "" {
		return nil
	}
	manifest, err := json.MarshalIndent(map[string]any{
		// the Go project's, and this repository's for the ur package
		"license": "BSD-3-Clause AND MPL-2.0",
		"files":   []any{map[string]any{"name": packName(pin), "bytes": pin.ByteCount, "sha256": pin.Sha256, "index_sha256": pin.IndexSha256}},
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0o755); err != nil {
		return err
	}
	return errors.Join(
		os.WriteFile(filepath.Join(directory, packName(pin)), content, 0o644),
		os.WriteFile(filepath.Join(directory, packName(pin)+".index.json"), index, 0o644),
		os.WriteFile(filepath.Join(directory, "manifest.json"), append(manifest, '\n'), 0o644),
	)
}

// The pack of a toolchain, each file held to the toolchain's own list.
func pack(toolchain fs.FS) ([]byte, *goapp.ToolchainManifest, error) {
	manifestContent, err := fs.ReadFile(toolchain, "manifest.json")
	if err != nil {
		return nil, nil, err
	}
	manifest := &goapp.ToolchainManifest{}
	if err := json.Unmarshal(manifestContent, manifest); err != nil {
		return nil, nil, err
	}
	if manifest.GoVersion != goapp.ToolchainGoVersion {
		return nil, nil, fmt.Errorf("the toolchain is of %s, and the apps name %s", manifest.GoVersion, goapp.ToolchainGoVersion)
	}
	license, err := fs.ReadFile(toolchain, "LICENSE")
	if err != nil {
		return nil, nil, err
	}
	output := bytes.Buffer{}
	writer := zip.NewWriter(&output)
	write := func(name string, content []byte) error {
		// stored: each is compressed already, and the app hands it on as it is
		entry, err := writer.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err == nil {
			_, err = entry.Write(content)
		}
		return err
	}
	compressed := func(name string, content []byte) error {
		packed, err := compress(content)
		if err != nil {
			return err
		}
		return write(name+".z", packed)
	}
	// the list says what is here: neither a desktop's compiler nor the driver
	listed := *manifest
	listed.NativeTools, listed.BuildTool, listed.BridgeSum = nil, nil, ""
	listedContent, err := json.Marshal(&listed)
	if err != nil {
		return nil, nil, err
	}
	if err := errors.Join(write("LICENSE", license), compressed("manifest.json", listedContent)); err != nil {
		return nil, nil, err
	}
	files := []goapp.ToolchainFile{manifest.WasmTool}
	for _, library := range manifest.Packages {
		files = append(files, library.ToolchainFile)
	}
	slices.SortFunc(files, func(a goapp.ToolchainFile, b goapp.ToolchainFile) int { return strings.Compare(a.File, b.File) })
	for _, file := range files {
		content, err := fs.ReadFile(toolchain, file.File)
		if err != nil {
			return nil, nil, err
		}
		if sum := sha256.Sum256(content); hex.EncodeToString(sum[:]) != file.Sha256 || int64(len(content)) != file.Size {
			return nil, nil, fmt.Errorf("%s isn't the file that the toolchain's list names", file.File)
		}
		if err := compressed(file.File, content); err != nil {
			return nil, nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, nil, err
	}
	return output.Bytes(), manifest, nil
}

// gzip without a time or a name in it, so the same file is always the same bytes.
func compress(content []byte) ([]byte, error) {
	output := bytes.Buffer{}
	writer, err := gzip.NewWriterLevel(&output, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(writer, bytes.NewReader(content)); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
