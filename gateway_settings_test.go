//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The release's tested harness list is the Codex releases sidecartest/conformance pins transcripts of (DESIGN-COMPUTE
// §8.13, §18's gateway row; GW-M12-07), so ur status's line naming an untested release and the conformance run name the
// same releases.
func TestTestedHarnessVersionsAreTheTranscripts(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("sidecartest", "conformance", "testdata", "codex"))
	if err != nil {
		t.Fatal(err)
	}
	pinned := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			pinned = append(pinned, entry.Name())
		}
	}
	tested := slices.Clone(DefaultGatewaySettings().TestedHarnessVersions["codex"])
	slices.Sort(pinned)
	slices.Sort(tested)
	if len(pinned) == 0 || !slices.Equal(pinned, tested) {
		t.Errorf("tested %v, the conformance transcripts %v", tested, pinned)
	}
}
