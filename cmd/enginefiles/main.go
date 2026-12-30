// enginefiles holds a release's local engine to infer_manifest.json, and writes what it is there (DESIGN-COMPUTE §6.5,
// CO-274). The engine's library is part of ur's download, beside ur-engine, and ur-engine loads none that isn't on the pin
// that ur was built with. So the build that packs ur checks the files first:
//
//	enginefiles -manifest infer_manifest.json -dir <folder> [-into <folder>]
//	enginefiles -manifest infer_manifest.json -dir <folder> -pin -platform darwin/arm64 -version v0.21.0 -commit <commit> -gpu
//
// The folder has <os>/<arch>/<file> for each platform. The first passes once every file is on its pin, and prints them. With
// -into it then writes each to the same place in another folder, where `make engine` puts ur-engine. -platform holds it to one
// platform.
//
// -pin writes one platform's entry from what lies in its folder: the library, and Dawn's where there is one. A signature
// changes a file's bytes, so a library is signed first, then pinned, then ur is built, and nothing signs it again. Without
// -commit it is Google's own build.
//
// exit: 0 done; 1 not, and why
//
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// infer_manifest.json, whose format sidecar's infer_manifest.go keeps: the engines as they are there, and the rest as it was
// read.
type manifest struct {
	ProjectionsSha256 string          `json:"projections_sha256,omitempty"`
	Version           int             `json:"version"`
	Support           bool            `json:"support"`
	Engines           []*engine       `json:"engines"`
	Models            json.RawMessage `json:"models"`
}

type engine struct {
	Platform  string        `json:"platform"`
	Version   string        `json:"version"`
	Commit    string        `json:"commit,omitempty"`
	Gpu       bool          `json:"gpu,omitempty"`
	NeedsAvx  bool          `json:"needs_avx,omitempty"`
	Libraries []*engineFile `json:"libraries"`
	Dawn      *engineFile   `json:"dawn,omitempty"`
}

type engineFile struct {
	Name      string `json:"name"`
	ByteCount int64  `json:"byte_count"`
	Sha256    string `json:"sha256"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "enginefiles:", err)
		os.Exit(1)
	}
}

func run(arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("enginefiles", flag.ContinueOnError)
	manifestPath := flags.String("manifest", "infer_manifest.json", "the release's manifest")
	directory := flags.String("dir", "", "the folder of the engine's files, <os>/<arch>/<file>")
	into := flags.String("into", "", "a folder to write the checked files to, as <os>/<arch>/<file>; empty writes none")
	platform := flags.String("platform", "", "one platform, <os>/<arch>; empty takes every one that the manifest names")
	pin := flags.Bool("pin", false, "write the platform's entry from its folder")
	version := flags.String("version", "", "with -pin, LiteRT-LM's version")
	commit := flags.String("commit", "", "with -pin, the commit of our fork that the library was built from")
	gpu := flags.Bool("gpu", false, "with -pin, the library computes on the graphics chip")
	needsAvx := flags.Bool("needs-avx", false, "with -pin, the library ends its process on a processor without AVX")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *directory == "" || flags.NArg() != 0 {
		return errors.New("name the folder with -dir")
	}
	data, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	release := &manifest{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(release); err != nil {
		return fmt.Errorf("%s: %w", *manifestPath, err)
	}
	if !*pin {
		return release.check(*directory, *platform, *into, stdout)
	}
	if *platform == "" || *version == "" || *into != "" {
		return errors.New("-pin needs -platform and -version, and writes no files")
	}
	entry := &engine{Platform: *platform, Version: *version, Commit: *commit, Gpu: *gpu, NeedsAvx: *needsAvx}
	if err := entry.read(filepath.Join(*directory, filepath.FromSlash(*platform))); err != nil {
		return err
	}
	i := slices.IndexFunc(release.Engines, func(engine *engine) bool { return engine.Platform == *platform })
	if i < 0 {
		return fmt.Errorf("%s has no engine for %s", *manifestPath, *platform)
	}
	release.Engines[i] = entry
	written := &bytes.Buffer{}
	encoder := json.NewEncoder(written)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(release); err != nil {
		return err
	}
	return os.WriteFile(*manifestPath, written.Bytes(), 0o644)
}

// Holds the files in directory to the manifest, those of platform alone where it is not empty, prints them, and writes them
// to into where that is not empty: the bytes that were checked, and none where one file is off its pin.
func (self *manifest) check(directory string, platform string, into string, stdout io.Writer) error {
	type checkedFile struct {
		path    string
		content []byte
	}
	checked, faults := []checkedFile{}, []error{}
	for _, engine := range self.Engines {
		files := slices.Clone(engine.Libraries)
		if engine.Dawn != nil {
			files = append(files, engine.Dawn)
		}
		if platform != "" && engine.Platform != platform {
			continue
		}
		for _, file := range files {
			path := filepath.Join(filepath.FromSlash(engine.Platform), file.Name)
			held, content, err := readEngineFile(filepath.Join(directory, path))
			switch {
			case err != nil:
				faults = append(faults, fmt.Errorf("%s: %w", engine.Platform, err))
			case *held != *file:
				faults = append(faults, fmt.Errorf("%s: %s is %d bytes, SHA-256 %s, and the manifest pins %d bytes, %s",
					engine.Platform, file.Name, held.ByteCount, held.Sha256, file.ByteCount, file.Sha256))
			}
			checked = append(checked, checkedFile{path: path, content: content})
		}
	}
	if len(checked) == 0 {
		faults = append(faults, errors.New("the manifest names no engine file there"))
	}
	if err := errors.Join(faults...); err != nil {
		return err
	}
	for _, file := range checked {
		if into != "" {
			path := filepath.Join(into, file.path)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, file.content, 0o644); err != nil {
				return err
			}
		}
		fmt.Fprintln(stdout, filepath.ToSlash(file.path))
	}
	return nil
}

// Names the files of folder: Dawn's by its name, and the one other, the engine's library.
func (self *engine) read(folder string) error {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return err
	}
	self.Libraries = []*engineFile{}
	for _, entry := range entries {
		file, _, err := readEngineFile(filepath.Join(folder, entry.Name()))
		if err != nil {
			return err
		}
		switch isDawn := strings.Contains(entry.Name(), "webgpu_dawn"); {
		case isDawn && self.Dawn == nil:
			self.Dawn = file
		case !isDawn && len(self.Libraries) == 0:
			self.Libraries = append(self.Libraries, file)
		default:
			return fmt.Errorf("%s has more than the library and Dawn's: %s", folder, entry.Name())
		}
	}
	if len(self.Libraries) == 0 {
		return fmt.Errorf("%s has no library", folder)
	}
	return nil
}

// The file at path as the manifest names it, and its content.
func readEngineFile(path string) (*engineFile, []byte, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256(content)
	return &engineFile{Name: filepath.Base(path), ByteCount: int64(len(content)), Sha256: hex.EncodeToString(digest[:])}, content, nil
}
