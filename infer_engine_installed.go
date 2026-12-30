//go:build !ios_extension && !sidecar_http

// The local engine as ur's own download holds it (DESIGN-COMPUTE §6.5, CO-274): ur-engine, and beside it the engine's
// library that the manifest names. What reads it here only looks: ur doctor, and what copies ur's programs. The load is
// refused by the helper's own check, which reads each file through before it opens it (inferEngineCheckFile).

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
)

// The names of the engine's files that lie beside ur-engine in this build's release for platform, none where it has none.
func InferEngineFileNames(platform string) ([]string, error) {
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil {
		return nil, err
	}
	names := []string{}
	if engine := manifest.Engine(platform); engine != nil {
		for _, file := range engine.files() {
			names = append(names, file.Name)
		}
	}
	return names, nil
}

// Which chip runs this computer's local models, and why.
type InferEngineRuns string

const (
	InferEngineRunsNone InferEngineRuns = "no engine"
	// the graphics chip, which the engine, a model and the computer all have a part for
	InferEngineRunsOnGpu InferEngineRuns = "graphics chip"
	// the processor, since the engine's library doesn't compute on the graphics chip
	InferEngineRunsOnCpuByEngine InferEngineRuns = "processor, by the engine"
	// the processor, since no model of the release has a build for the graphics chip
	InferEngineRunsOnCpuByModels InferEngineRuns = "processor, by the models"
	// the processor, since the computer shows no graphics chip that the engine can use
	InferEngineRunsOnCpuByComputer InferEngineRuns = "processor, by the computer"
)

// The engine as it is on the disk.
type InferEngineInstalled struct {
	// The files that are not there, and those that are not the ones this release came with, by name.
	Missing []string
	Changed []string
	Runs    InferEngineRuns
}

// The engine beside the helper at helperPath, each of its files read through and held to its pin. An error is a file that
// does not read.
func ReadInferEngineInstalled(helperPath string, platform string) (*InferEngineInstalled, error) {
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil {
		return nil, err
	}
	return readInferEngineInstalled(manifest, helperPath, platform, inferEngineDeviceCapabilities)
}

func readInferEngineInstalled(manifest *InferManifest, helperPath string, platform string, device func() (*InferDeviceCapabilities, error)) (*InferEngineInstalled, error) {
	installed := &InferEngineInstalled{Runs: InferEngineRunsNone}
	engine := manifest.Engine(platform)
	if engine == nil || len(engine.Libraries) == 0 {
		return installed, nil
	}
	for _, file := range engine.files() {
		path := filepath.Join(filepath.Dir(helperPath), file.Name)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			installed.Missing = append(installed.Missing, file.Name)
		} else if err != nil {
			return nil, err
		} else if err := inferEngineCheckFile(&inferEngineFile{Path: path, Sha256: file.Sha256}); err != nil {
			installed.Changed = append(installed.Changed, file.Name)
		}
	}
	models := slices.ContainsFunc(manifest.Models, func(model *InferManifestModel) bool {
		return slices.Contains(model.Accelerators, InferAcceleratorGpu)
	})
	switch {
	case !engine.Gpu:
		installed.Runs = InferEngineRunsOnCpuByEngine
	case !models:
		installed.Runs = InferEngineRunsOnCpuByModels
	default:
		installed.Runs = InferEngineRunsOnCpuByComputer
		if capabilities, err := device(); err == nil && slices.Contains(capabilities.Accelerators, InferAcceleratorGpu) {
			installed.Runs = InferEngineRunsOnGpu
		}
	}
	return installed, nil
}

// The names under which a version before CO-274 kept the engine that it downloaded.
var inferEnginePulledNames = []string{"libCLiteRTLM_mac.dylib", "liblitert-lm.dylib", "liblitert-lm.so", "litert-lm.dll"}

// Removes the engine that an earlier version downloaded into directory (InferEngineDirectory), whole or in part. What else
// is there stays: the classifier's runtime.
func RemoveInferPulledEngine(directory string) error {
	errs := []error{}
	for _, name := range inferEnginePulledNames {
		path := filepath.Join(directory, name)
		errs = append(errs, inferRemoveIfExists(path), inferRemoveIfExists(path+inferModelPartSuffix))
	}
	return errors.Join(errs...)
}
