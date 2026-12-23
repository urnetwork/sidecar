//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A synthetic release manifest lets a source-build test exercise the ordinary
// app model catalog, verifier, downloader and loader together.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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

// Reads data as the manifest of the release a process stands for, in place of the embedded one, until the process ends: a
// page's Worker is no test binary, so UseInferReleaseManifestForTest does not run there. It is parsed as a release's own
// is, so one the build would refuse is refused here and changes nothing. Call it before anything reads the manifest.
func SetInferReleaseManifestForTest(data []byte) error {
	if _, err := ParseInferManifest(data, DefaultInferSettings()); err != nil {
		return err
	}
	data = bytes.Clone(data)
	inferReleaseManifestForTest.Store(&data)
	return nil
}

// Installs release as the projections the build ships, for a nonparallel test, and pins them in the manifest in force, as
// the release pipeline does. The picker checks the pin and the document as it would a release's.
func UseInferReleaseProjectionsForTest(t testing.TB, release *PickerRelease) {
	t.Helper()
	if !testing.Testing() {
		panic("UseInferReleaseProjectionsForTest runs only in a test binary")
	}
	document, pin := testReleaseProjections(t, release)
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	manifest.ProjectionsSha256 = pin
	previous := inferReleaseProjectionsForTest.Swap(&document)
	t.Cleanup(func() { inferReleaseProjectionsForTest.Store(previous) })
	UseInferReleaseManifestForTest(t, manifest)
}

// Installs release as the projections this device's build ships, whatever the process's other devices run: a device that
// has not updated keeps its own release's prices beside one that has. The store checks the pin as it would a release's.
func (self *ComputePolicyStore) UseReleaseProjectionsForTest(t testing.TB, release *PickerRelease) {
	t.Helper()
	if !testing.Testing() {
		panic("UseReleaseProjectionsForTest runs only in a test binary")
	}
	document, pin := testReleaseProjections(t, release)
	self.buildForTest.Store(&inferReleaseBuild{projections: document, projectionsSha256: pin})
}

// A release's projections as its pipeline writes them, and the digest its manifest pins.
func testReleaseProjections(t testing.TB, release *PickerRelease) ([]byte, string) {
	t.Helper()
	document, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseProjections(document, DefaultAttestSettings()); err != nil {
		t.Fatalf("the projections do not read: %v", err)
	}
	digest := sha256.Sum256(document)
	return document, hex.EncodeToString(digest[:])
}
