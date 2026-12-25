//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// The source files that name a row of the waits register.

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The sources the end-to-end test reads are every file of this package that names a row of the waits register, so a
// wait added in a new file is checked there as it is here.
func TestHookHarnessWaitSourcesHoldEveryRow(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	rowPattern := regexp.MustCompile(`"K-[1-9][0-9]*"`)
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !rowPattern.Match(source) {
			continue
		}
		embedded, err := fs.ReadFile(TestHookHarnessWaitSources(), path)
		if err != nil || !bytes.Equal(embedded, source) {
			t.Errorf("%s names a row of the waits register and is not among TestHookHarnessWaitSources: %v", path, err)
		}
	}
}
