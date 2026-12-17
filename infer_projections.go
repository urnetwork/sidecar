//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/urnetwork/sidecar/picker"
)

// Empty in a source build. The release pipeline supplies the analysis and pins it in the manifest.
//
//go:embed projections.json
var inferProjectionsJson []byte

// parseProjections applies the same shape, duplicate, integer and size rules as policy.
func parseProjections(document []byte, settings *AttestSettings) (*picker.Release, error) {
	if len(document) == 0 || len(document) > settings.PolicyMaxByteCount {
		return nil, inferManifestFault("invalid projections size")
	}
	if err := computePolicyJsonStrict(document, reflect.TypeFor[picker.Release](), settings); err != nil {
		return nil, err
	}
	release := &picker.Release{}
	if err := json.Unmarshal(document, release); err != nil {
		return nil, err
	}
	if _, err := picker.NewTable(*release, nil); err != nil {
		return nil, err
	}
	return release, nil
}

// VerifyProjections checks a publisher's detached copy before it is pinned in the release.
// A downloaded copy can never override the manifest's price table on a device.
func (self *ComputePolicyVerifier) VerifyProjections(document []byte, signature []byte, now time.Time) (*picker.Release, error) {
	if len(document) > self.settings.PolicyMaxByteCount {
		return nil, errComputePolicyTooLarge
	}
	if _, err := self.verifySignature(document, signature, now); err != nil {
		return nil, err
	}
	return parseProjections(document, self.settings)
}

// VerifyTagResults checks a public results file using the signed policy's certified key.
// The returned counts alone do not authorize a policy change.
func (self *ComputePolicyVerifier) VerifyTagResults(document []byte, signature []byte, now time.Time) (*picker.Results, error) {
	if len(document) > self.settings.PolicyMaxByteCount {
		return nil, errComputePolicyTooLarge
	}
	if _, err := self.verifySignature(document, signature, now); err != nil {
		return nil, err
	}
	return ParseTagResults(document, self.settings)
}

// ParseTagResults is the owner's build input, shared with the public verifier.
func ParseTagResults(document []byte, settings *AttestSettings) (*picker.Results, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	if len(document) > settings.PolicyMaxByteCount {
		return nil, errComputePolicyTooLarge
	}
	if err := computePolicyJsonStrict(document, reflect.TypeFor[picker.Results](), settings); err != nil {
		return nil, err
	}
	results := &picker.Results{}
	if err := json.Unmarshal(document, results); err != nil {
		return nil, err
	}
	if err := results.Validate(); err != nil {
		return nil, fmt.Errorf("invalid benchmark results: %w", err)
	}
	return results, nil
}

// pickerTable accepts only the file whose bytes match the release's own pin.
func (self *InferManifest) pickerTable(document []byte, measurements *picker.Results) (*picker.Table, error) {
	digest := sha256.Sum256(document)
	if self.ProjectionsSha256 == "" || self.ProjectionsSha256 != hex.EncodeToString(digest[:]) {
		return nil, inferManifestFault("projections do not match this release")
	}
	release, err := parseProjections(document, DefaultAttestSettings())
	if err != nil {
		return nil, err
	}
	return picker.NewTable(*release, measurements)
}

// PickerTable never takes input from catalog price changes, telemetry or a person's own runs.
// A source build with no signed projections supplies no numbers.
func (self *ComputePolicyStore) PickerTable() (*picker.Table, error) {
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil {
		return nil, err
	}
	if manifest.ProjectionsSha256 == "" {
		return nil, nil
	}
	var measurements *picker.Results
	if policy := self.Newest(); policy != nil {
		measurements = policy.Tags
	}
	return manifest.pickerTable(inferProjectionsJson, measurements)
}
