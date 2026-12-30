package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

// What ur doctor says of which chip runs a local model.
var urDoctorEngineRuns = map[sidecar.InferEngineRuns]string{
	sidecar.InferEngineRunsNone:            "This release has no local model engine for this computer.",
	sidecar.InferEngineRunsOnGpu:           "Local models run on the graphics chip.",
	sidecar.InferEngineRunsOnCpuByEngine:   "Local models run on the processor: this release's engine doesn't use the graphics chip on this system.",
	sidecar.InferEngineRunsOnCpuByModels:   "Local models run on the processor: this release has no model for the graphics chip yet.",
	sidecar.InferEngineRunsOnCpuByComputer: "Local models run on the processor: this computer shows no graphics chip that the engine can use.",
}

// Where this release has ur-engine: inside ur.app on a Mac, where ur runs from its bundle, else beside ur.
func (self *urDoctor) enginePath() string {
	executable, err := filepath.EvalSymlinks(self.executable)
	if err != nil {
		executable = self.executable
	}
	goos := self.updater.host.goos
	if bundle, ok := strings.CutSuffix(executable, "/Contents/MacOS/ur"); ok && goos == "darwin" {
		return urDoctorBundleEnginePath(bundle)
	}
	name := "ur-engine"
	if goos == "windows" {
		name += ".exe"
	}
	return filepath.Join(filepath.Dir(executable), name)
}

func urDoctorBundleEnginePath(bundle string) string {
	return filepath.Join(bundle, "Contents", "Helpers", "ur-engine.app", "Contents", "MacOS", "ur-engine")
}

// The local model engine, which is part of ur's download (DESIGN-COMPUTE §6.5): whether each of its files is there and is
// the one this release came with, and which chip runs a model.
func (self *urDoctor) localModels(ctx context.Context) []urDoctorFinding {
	host := self.updater.host
	path := self.enginePath()
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		if host.version == "" {
			return []urDoctorFinding{urDoctorNote("No local model runs: this ur was built from source, with no ur-engine beside it.")}
		}
		return []urDoctorFinding{urDoctorFailure("No local model runs: ur-engine is missing. Reinstall ur.")}
	}
	read := self.engine
	if read == nil {
		read = sidecar.ReadInferEngineInstalled
	}
	installed, err := read(path, host.goos+"/"+host.goarch)
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Cannot read the local model engine beside " + path + ". Reinstall ur.")}
	}
	found := []urDoctorFinding{}
	for _, name := range installed.Missing {
		found = append(found, urDoctorFailure(fmt.Sprintf("No local model runs: %s is missing beside ur-engine. Reinstall ur.", name)))
	}
	for _, name := range installed.Changed {
		found = append(found, urDoctorFailure(fmt.Sprintf("No local model runs: %s is not the file this release came with. Reinstall ur.", name)))
	}
	if 0 < len(found) {
		return found
	}
	return []urDoctorFinding{urDoctorNote(urDoctorEngineRuns[installed.Runs])}
}
