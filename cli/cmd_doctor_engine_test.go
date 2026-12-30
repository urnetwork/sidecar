package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// On a Mac ur-engine lies in ur.app at Contents/Helpers/ur-engine.app, where the release puts it (build/all/ur/macos/bundle.zsh).
// ur doctor finds it there, and says so where it is missing.
func TestDoctorFindsTheEngineInTheMacBundle(t *testing.T) {
	doctor, _, _ := testUrDoctor(t)
	doctor.updater.host.goos = "darwin"
	bundle := filepath.Join(t.TempDir(), "ur.app")
	executable := filepath.Join(bundle, "Contents", "MacOS", "ur")
	testInstallFile(t, executable, "fixture", 0700)
	if err := os.Remove(doctor.executable); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(executable, doctor.executable); err != nil {
		t.Fatal(err)
	}
	missing := func() bool {
		return slices.ContainsFunc(doctor.binary(t.Context()), func(finding urDoctorFinding) bool {
			return strings.Contains(finding.message, "ur-engine is missing")
		})
	}
	if !missing() {
		t.Error("a bundle without ur-engine passes")
	}
	testInstallFile(t, filepath.Join(bundle, "Contents", "Helpers", "ur-engine.app", "Contents", "MacOS", "ur-engine"), "fixture", 0700)
	if missing() {
		t.Error("ur-engine is not found where the release puts it")
	}
	if path := doctor.enginePath(); path != urDoctorBundleEnginePath(testRealPath(t, bundle)) {
		t.Errorf("its library is looked for beside %s", path)
	}
}

// The engine's files are part of ur's download: one that is missing, or is not the file the release came with, is told by
// its name with what to do, and otherwise which chip runs a model, and why.
func TestDoctorReadsTheEngineBesideUr(t *testing.T) {
	doctor, _, _ := testUrDoctor(t)
	say := func() (string, bool) {
		t.Helper()
		found := doctor.localModels(t.Context())
		if len(found) != 1 {
			t.Fatalf("%d findings: %+v", len(found), found)
		}
		return found[0].message, found[0].failure
	}
	if message, failure := say(); failure || !strings.Contains(message, "built from source") {
		t.Errorf("a source build with no engine: %q", message)
	}
	doctor.updater.host.version = "0.4.2"
	if message, failure := say(); !failure || !strings.Contains(message, "ur-engine is missing") {
		t.Errorf("a release with no engine: %q", message)
	}
	target, err := filepath.EvalSymlinks(doctor.executable)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(target), "ur-engine")
	testInstallFile(t, path, "fixture", 0700)
	for _, c := range []struct {
		installed sidecar.InferEngineInstalled
		failure   bool
		words     string
	}{
		{installed: sidecar.InferEngineInstalled{Missing: []string{"liblitert-lm.so"}}, failure: true, words: "liblitert-lm.so is missing beside ur-engine"},
		{installed: sidecar.InferEngineInstalled{Changed: []string{"liblitert-lm.so"}}, failure: true, words: "liblitert-lm.so is not the file this release came with"},
		{installed: sidecar.InferEngineInstalled{Runs: sidecar.InferEngineRunsOnGpu}, words: "on the graphics chip."},
		{installed: sidecar.InferEngineInstalled{Runs: sidecar.InferEngineRunsOnCpuByEngine}, words: "on the processor: this release's engine"},
		{installed: sidecar.InferEngineInstalled{Runs: sidecar.InferEngineRunsOnCpuByModels}, words: "on the processor: this release has no model"},
		{installed: sidecar.InferEngineInstalled{Runs: sidecar.InferEngineRunsOnCpuByComputer}, words: "on the processor: this computer"},
		{installed: sidecar.InferEngineInstalled{Runs: sidecar.InferEngineRunsNone}, words: "no local model engine"},
	} {
		doctor.engine = func(helperPath string, platform string) (*sidecar.InferEngineInstalled, error) {
			if helperPath != path || platform != "linux/"+doctor.updater.host.goarch {
				t.Errorf("read %s for %s", helperPath, platform)
			}
			return &c.installed, nil
		}
		if message, failure := say(); failure != c.failure || !strings.Contains(message, c.words) {
			t.Errorf("%+v reads %q", c.installed, message)
		}
	}
}

// path with its links resolved.
func testRealPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}
