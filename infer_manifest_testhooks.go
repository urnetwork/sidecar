//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A synthetic release manifest lets a source-build test exercise the ordinary
// app model catalog, verifier, downloader and loader together.
package sidecar

import (
	"encoding/json"
	"testing"
)

// Installs a checked manifest for a nonparallel test and restores the embedded
// manifest at cleanup. All readers still parse and verify the same format.
func UseInferReleaseManifestForTest(t testing.TB, manifest *InferManifest) {
	t.Helper()
	if !testing.Testing() {
		panic("UseInferReleaseManifestForTest runs only in a test binary")
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseInferManifest(data, DefaultInferSettings()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("URNETWORK_TEST_INFER_MANIFEST", "1")
	previous := inferReleaseManifestForTest.Swap(&data)
	t.Cleanup(func() { inferReleaseManifestForTest.Store(previous) })
}
