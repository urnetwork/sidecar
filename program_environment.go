//go:build !ios_extension

package sidecar

import (
	"os"
	"path/filepath"
	"strings"
)

// The environment for a program of the computer's that ur starts, git above all: this process's, less what an AppImage's
// start puts there for the programs inside it. A desktop app runs ur's daemon in its own process (daemon_in_app.go), and
// a git that loaded the AppImage's libraries in place of the computer's may not run.
func ProgramEnvironment() []string {
	return programEnvironment(os.Environ())
}

// The environment entry that keeps a git, and every program it starts, to repositories on this computer: git allows no
// other transport under it, whatever its configuration says.
const GitLocalOnlyEnvironment = "GIT_ALLOW_PROTOCOL=file"

// The rule itself: APPDIR is where the AppImage is mounted, and names of folders below it go.
func programEnvironment(environment []string) []string {
	bundle := ""
	for _, entry := range environment {
		if directory, ok := strings.CutPrefix(entry, "APPDIR="); ok && filepath.IsAbs(directory) {
			bundle = filepath.Clean(directory)
		}
	}
	if bundle == "" {
		return environment
	}
	bundled := func(path string) bool {
		return path == bundle || strings.HasPrefix(path, bundle+"/")
	}
	kept := make([]string, 0, len(environment))
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		switch name {
		case "APPDIR", "APPIMAGE", "ARGV0", "OWD", "GDK_PIXBUF_MODULE_FILE":
			// the last is a list of the bundle's loaders, kept in the person's cache folder
			continue
		case "GSETTINGS_SCHEMA_DIR", "GIO_MODULE_DIR":
			if bundled(value) {
				continue
			}
		case "LD_LIBRARY_PATH", "XDG_DATA_DIRS":
			paths := []string{}
			for path := range strings.SplitSeq(value, ":") {
				if path != "" && !bundled(path) {
					paths = append(paths, path)
				}
			}
			if len(paths) == 0 {
				continue
			}
			entry = name + "=" + strings.Join(paths, ":")
		}
		kept = append(kept, entry)
	}
	return kept
}
