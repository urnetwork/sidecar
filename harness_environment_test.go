//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The probe names a repository's test command from its files, and none where they define no test, as a Makefile with
// lint alone does.
func TestHarnessEnvironmentProbeNamesADefinedTest(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash runs the container's probe here")
	}
	for name, row := range map[string]struct {
		files  map[string]string
		marker string
	}{
		"a Go module":                {map[string]string{"go.mod": "module api.example\n", "Makefile": "lint:\n\t@true\n"}, "go"},
		"a test script":              {map[string]string{"package.json": `{"scripts": {"test": "vitest run"}}`}, "node"},
		"no script":                  {map[string]string{"package.json": `{"scripts": {"lint": "eslint ."}}`}, "unknown"},
		"npm's own placeholder":      {map[string]string{"package.json": `{"scripts": {"test": "echo \"Error: no test specified\" && exit 1"}}`}, "unknown"},
		"lint alone":                 {map[string]string{"Makefile": ".PHONY: lint test\nlint:\n\t@python3 tools/lint.py\n"}, "unknown"},
		"a variable named test":      {map[string]string{"Makefile": "test := ./...\nlint:\n\t@true\n"}, "unknown"},
		"a test target":              {map[string]string{"Makefile": "lint:\n\t@true\ntest: lint\n\t@true\n"}, "make"},
		"a test beside other names":  {map[string]string{"Makefile": "check test verify:\n\t@true\n"}, "make"},
		"make behind a bare package": {map[string]string{"package.json": `{"private": true}`, "Makefile": "test:\n\t@true\n"}, "make"},
	} {
		folder := t.TempDir()
		for file, text := range row.files {
			if err := os.WriteFile(filepath.Join(folder, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		command := exec.Command(bash, "-c", harnessEnvironmentProbe)
		command.Dir = folder
		output, err := command.Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if marker, _, _ := strings.Cut(string(output), "\n"); marker != row.marker {
			t.Errorf("%s reads as %q, want %q", name, marker, row.marker)
		}
	}
}
