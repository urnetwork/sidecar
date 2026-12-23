// Resolve the Linux command path for persistent settings (DESIGN-COMPUTE §45.6).
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
)

// The script link takes precedence over the package path only when it identifies this very
// executable. A missing link, a different installed copy, or a development build keeps its path.
// The local engine still runs beside the resolved binary for the lifetime of this daemon.
func urStableExecutable(goos, executable string, settings *urUpdateSettings) (string, error) {
	path, err := filepath.Abs(executable)
	if err != nil || goos != "linux" {
		return path, err
	}
	running, err := os.Stat(path)
	if err != nil || !running.Mode().IsRegular() {
		return path, nil
	}
	for _, candidate := range []string{filepath.Join(settings.ScriptBinDirectory, "ur"), settings.PackageBinPath} {
		if !filepath.IsAbs(candidate) {
			continue
		}
		if file, err := os.Stat(candidate); err == nil && os.SameFile(running, file) {
			return candidate, nil
		}
	}
	return path, nil
}

// The app's installed ur, where this daemon runs from a copy of it (app_daemon_copy.go), nil otherwise.
var urAppProgramPath atomic.Pointer[string]

// All persistent command writers use the same locations as the updater. A daemon that runs from a copy of the app's ur
// names the app's, which stays where it is as releases change.
func urStableCommandPath(executable string) (string, error) {
	if path := urAppProgramPath.Load(); path != nil {
		return *path, nil
	}
	return urStableExecutable(runtime.GOOS, executable, defaultUrUpdateSettings())
}
