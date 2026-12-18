// Resolve the Linux command path for persistent settings (DESIGN-COMPUTE §45.6).
package main

import (
	"os"
	"path/filepath"
	"runtime"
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

// All persistent command writers use the same locations as the updater.
func urStableCommandPath(executable string) (string, error) {
	return urStableExecutable(runtime.GOOS, executable, defaultUrUpdateSettings())
}
