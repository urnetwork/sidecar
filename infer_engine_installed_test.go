//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Each file of the engine beside ur-engine is held to its pin: one that is gone and one that was changed are told apart,
// by name, and a release with none for the platform has nothing to miss.
func TestEngineInstalledTellsAMissingAndAChangedFile(t *testing.T) {
	manifest := testInferManifest()
	engine := manifest.Engine("darwin/arm64")
	directory := t.TempDir()
	helperPath := filepath.Join(directory, "ur-engine")
	write := func(file *InferManifestEngineFile, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, file.Name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(platform string) *InferEngineInstalled {
		t.Helper()
		installed, err := readInferEngineInstalled(manifest, helperPath, platform, func() (*InferDeviceCapabilities, error) {
			return testInferDevice(platform, InferDeviceClassDesktop, 64, true), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return installed
	}
	library, dawn := engine.Libraries[0], engine.Dawn
	library.Sha256, dawn.Sha256 = testInferSha256("library"), testInferSha256("dawn")
	write(library, "library")
	if installed := read("darwin/arm64"); len(installed.Changed) != 0 || !slices.Equal(installed.Missing, []string{dawn.Name}) {
		t.Errorf("without Dawn's file: %+v", installed)
	}
	write(dawn, "dawn")
	if installed := read("darwin/arm64"); len(installed.Missing) != 0 || len(installed.Changed) != 0 {
		t.Errorf("a whole engine: %+v", installed)
	}
	write(library, "Library")
	if installed := read("darwin/arm64"); len(installed.Missing) != 0 || !slices.Equal(installed.Changed, []string{library.Name}) {
		t.Errorf("with a changed library: %+v", installed)
	}
	for _, platform := range []string{"windows/amd64", "ios/arm64"} {
		if installed := read(platform); installed.Runs != InferEngineRunsNone || len(installed.Missing) != 0 {
			t.Errorf("%s, which has no file: %+v", platform, installed)
		}
	}
}

// Which chip runs a model takes three: the engine's library, a model and the computer. Each that lacks its part is named.
func TestEngineInstalledSaysWhichChipRunsAModel(t *testing.T) {
	for _, c := range []struct {
		engine   bool
		models   bool
		computer bool
		want     InferEngineRuns
	}{
		{engine: true, models: true, computer: true, want: InferEngineRunsOnGpu},
		{models: true, computer: true, want: InferEngineRunsOnCpuByEngine},
		{engine: true, computer: true, want: InferEngineRunsOnCpuByModels},
		{engine: true, models: true, want: InferEngineRunsOnCpuByComputer},
	} {
		manifest := testInferManifest()
		manifest.Engine("darwin/arm64").Gpu = c.engine
		for _, model := range manifest.Models {
			if !c.models {
				model.Accelerators = []InferAccelerator{InferAcceleratorCpu}
			}
		}
		accelerators := []InferAccelerator{InferAcceleratorCpu}
		if c.computer {
			accelerators = append(accelerators, InferAcceleratorGpu)
		}
		installed, err := readInferEngineInstalled(manifest, filepath.Join(t.TempDir(), "ur-engine"), "darwin/arm64", func() (*InferDeviceCapabilities, error) {
			return testInferDevice("darwin/arm64", InferDeviceClassDesktop, 64, true, accelerators...), nil
		})
		if err != nil || installed.Runs != c.want {
			t.Errorf("%+v runs on the %s, %v", c, installed.Runs, err)
		}
	}
}

// What an earlier version downloaded of the engine goes, whole or in part, and the classifier's runtime beside it stays.
func TestRemoveInferPulledEngineLeavesTheRuntime(t *testing.T) {
	directory := t.TempDir()
	kept := filepath.Join(directory, "safety", "runtime")
	if err := os.MkdirAll(filepath.Dir(kept), 0o700); err != nil {
		t.Fatal(err)
	}
	gone := []string{}
	for _, name := range inferEnginePulledNames {
		gone = append(gone, filepath.Join(directory, name), filepath.Join(directory, name+inferModelPartSuffix))
	}
	for _, path := range append(slices.Clone(gone), kept) {
		if err := os.WriteFile(path, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a second time finds nothing, which is no error, and neither is a folder that was never made
	for _, folder := range []string{directory, directory, filepath.Join(directory, "absent")} {
		if err := RemoveInferPulledEngine(folder); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range gone {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stays: %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the runtime went: %v", err)
	}
}
