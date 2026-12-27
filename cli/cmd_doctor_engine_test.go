package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
}
