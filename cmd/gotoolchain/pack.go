package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The files beside ur in its release, which cli/cmd_go.go reads: the tool for the release's own system, and the library
// with its manifest and license, the same for each system. A release archive may hold 256 files, and the library has
// more, so it is one.
const (
	releaseToolName    = "ur-go-tool"
	releaseLibraryName = "ur-go-library.zip"
)

// Puts a toolchain that build made where a release of ur is put together: <os>/<arch>/ur-go-tool beside that target's
// ur, and ur-go-library.zip at the top. Each file is held to the manifest first.
func pack(toolchain fs.FS, outputDirectory string) error {
	content, err := fs.ReadFile(toolchain, "manifest.json")
	if err != nil {
		return err
	}
	manifest := toolchainManifest{}
	if err := json.Unmarshal(content, &manifest); err != nil {
		return fmt.Errorf("manifest.json: %w", err)
	}
	if len(manifest.NativeTools) == 0 {
		return errors.New("the toolchain has no tool for any desktop: build it with -native")
	}
	for _, tool := range manifest.NativeTools {
		toolContent, err := readManifestFile(toolchain, tool.manifestFile)
		if err != nil {
			return err
		}
		name := releaseToolName
		if tool.Goos == "windows" {
			name += ".exe"
		}
		if _, err := writeOutput(outputDirectory, tool.Goos+"/"+tool.Goarch+"/"+name, toolContent, 0o755); err != nil {
			return err
		}
	}
	library, err := zipLibrary(toolchain, content, manifest.Packages)
	if err != nil {
		return err
	}
	_, err = writeOutput(outputDirectory, releaseLibraryName, library, 0o644)
	return err
}

// The library as one zip that is the same on every machine: names in order and no times.
func zipLibrary(toolchain fs.FS, manifestContent []byte, packages []manifestPackage) ([]byte, error) {
	license, err := fs.ReadFile(toolchain, "LICENSE")
	if err != nil {
		return nil, err
	}
	output := bytes.Buffer{}
	writer := zip.NewWriter(&output)
	writer.RegisterCompressor(zip.Deflate, func(compressed io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(compressed, flate.BestCompression)
	})
	write := func(name string, content []byte) error {
		entry, err := writer.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			return err
		}
		_, err = entry.Write(content)
		return err
	}
	if err := errors.Join(write("LICENSE", license), write("manifest.json", manifestContent)); err != nil {
		return nil, err
	}
	sorted := slices.SortedFunc(slices.Values(packages), func(a manifestPackage, b manifestPackage) int { return strings.Compare(a.File, b.File) })
	for _, manifestPackage := range sorted {
		content, err := readManifestFile(toolchain, manifestPackage.manifestFile)
		if err != nil {
			return nil, err
		}
		if err := write(manifestPackage.File, content); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func readManifestFile(toolchain fs.FS, file manifestFile) ([]byte, error) {
	content, err := fs.ReadFile(toolchain, file.File)
	if err != nil {
		return nil, err
	}
	if sha256 := hashBytes(content); sha256 != file.Sha256 {
		return nil, fmt.Errorf("%s is %s, and the manifest says %s", file.File, sha256, file.Sha256)
	}
	return content, nil
}

// The toolchain's folder and the release's, for the pack command.
func packDirectories(toolchainPath string, outputPath string) error {
	if toolchainPath == "" {
		return errors.New("-toolchain is missing")
	}
	outputDirectory, err := filepath.Abs(outputPath)
	if err != nil {
		return err
	}
	return pack(os.DirFS(toolchainPath), outputDirectory)
}
