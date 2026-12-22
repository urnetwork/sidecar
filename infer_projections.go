//go:build !ios_extension && !sidecar_http

// Verify the publisher and the release pin before pricing measurements on this device.
package sidecar

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sync/atomic"
	"time"
)

// Empty in a source build. The release pipeline supplies the analysis and pins it in the manifest.
//
//go:embed projections.json
var inferProjectionsJson []byte

// A test's projections in place of the embedded ones, which its manifest pins as a release does
// (UseInferReleaseProjectionsForTest). Always nil in a shipped build.
var inferReleaseProjectionsForTest atomic.Pointer[[]byte]

// The projections one test device's build ships and its manifest's pin of them, where several builds run in one process
// (UseReleaseProjectionsForTest). Always nil in a shipped build.
type inferReleaseBuild struct {
	projections       []byte
	projectionsSha256 string
}

// This build's projections, which the manifest's pin must match before anything reads them.
func inferReleaseProjections() []byte {
	if fixture := inferReleaseProjectionsForTest.Load(); fixture != nil {
		return *fixture
	}
	return inferProjectionsJson
}

// Apply the same shape, duplicate, integer and size rules as policy.
func parseProjections(document []byte, settings *AttestSettings) (*PickerRelease, error) {
	if len(document) == 0 || len(document) > settings.PolicyMaxByteCount {
		return nil, inferManifestFault("invalid projections size")
	}
	if err := computePolicyJsonStrict(document, reflect.TypeFor[PickerRelease](), settings); err != nil {
		return nil, err
	}
	release := &PickerRelease{}
	if err := json.Unmarshal(document, release); err != nil {
		return nil, err
	}
	if _, err := NewPickerTable(*release, nil); err != nil {
		return nil, err
	}
	return release, nil
}

// Check a publisher's detached copy before it is pinned in the release.
// A downloaded copy can never override the manifest's price table on a device.
func (self *ComputePolicyVerifier) VerifyProjections(document []byte, signature []byte, now time.Time) (*PickerRelease, error) {
	if len(document) > self.settings.PolicyMaxByteCount {
		return nil, errComputePolicyTooLarge
	}
	if _, err := self.verifySignature(document, signature, now); err != nil {
		return nil, err
	}
	return parseProjections(document, self.settings)
}

// Check a public results file using the signed policy's certified key.
// The returned counts alone do not authorize a policy change.
func (self *ComputePolicyVerifier) VerifyTagResults(document []byte, signature []byte, now time.Time) (*PickerResults, error) {
	if len(document) > self.settings.PolicyMaxByteCount {
		return nil, errComputePolicyTooLarge
	}
	if _, err := self.verifySignature(document, signature, now); err != nil {
		return nil, err
	}
	return ParseTagResults(document, self.settings)
}

// The owner's build input, shared with the public verifier.
func ParseTagResults(document []byte, settings *AttestSettings) (*PickerResults, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	if len(document) > settings.PolicyMaxByteCount {
		return nil, errComputePolicyTooLarge
	}
	if err := computePolicyJsonStrict(document, reflect.TypeFor[PickerResults](), settings); err != nil {
		return nil, err
	}
	results := &PickerResults{}
	if err := json.Unmarshal(document, results); err != nil {
		return nil, err
	}
	if err := results.Validate(); err != nil {
		return nil, fmt.Errorf("invalid benchmark results: %w", err)
	}
	return results, nil
}

// Accept only the file whose bytes match the release's own pin.
func (self *InferManifest) pickerTable(document []byte, measurements *PickerResults) (*PickerTable, error) {
	digest := sha256.Sum256(document)
	if self.ProjectionsSha256 == "" || self.ProjectionsSha256 != hex.EncodeToString(digest[:]) {
		return nil, inferManifestFault("projections do not match this release")
	}
	release, err := parseProjections(document, DefaultAttestSettings())
	if err != nil {
		return nil, err
	}
	return NewPickerTable(*release, measurements)
}

// Compute tags independently of catalog price changes, telemetry or a person's own runs.
// A source build with no signed projections supplies no numbers.
func (self *ComputePolicyStore) PickerTable() (*PickerTable, error) {
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil {
		return nil, err
	}
	document := inferReleaseProjections()
	if build := self.buildForTest.Load(); build != nil {
		document, manifest.ProjectionsSha256 = build.projections, build.projectionsSha256
	}
	if manifest.ProjectionsSha256 == "" {
		return nil, nil
	}
	var measurements *PickerResults
	if policy := self.Newest(); policy != nil {
		measurements = policy.Tags
	}
	return manifest.pickerTable(document, measurements)
}
