//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The owner's checks of a release's signed tag file (attest_policy_build_tags.go).

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// PICK-15. The owner's checks take a release's projections as themselves alone, and a signature by the owner's keys alone.
func TestComputePolicyTagFileChecks(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	price := PickerClasses{Fresh: 100, Output: 500}
	document, err := json.Marshal(PickerRelease{Version: "fixture", Analysis: "v3.1", Baseline: "reference", BaselineName: "Opus 5.5",
		BaselineSetup: PickerSetup{Provider: "test", Serving: "one", Quantization: "fixture", Effort: "high", Strength: "strong"},
		PriceDate:     "2026-12-17", PriceSource: "fixture", Rates: PickerReferenceRates(price, 100_000_000),
		Models:      []PickerModel{{Id: "reference", Provider: "test", Serving: "one", Route: "direct", Price: PickerPrice{NanoUsd: price}}},
		Projections: []PickerProjection{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := builder.CheckTagFile(ComputePolicyTagProjections, document); err != nil {
		t.Fatalf("a release's projections may not be signed: %v", err)
	}
	for _, kind := range []ComputePolicyTagFile{ComputePolicyTagResults, "policy"} {
		if err := builder.CheckTagFile(kind, document); !errors.Is(err, ErrComputePolicyBuildRefused) {
			t.Errorf("projections as %s: %v", kind, err)
		}
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, document)
	if err := builder.VerifyTagFile(ComputePolicyTagProjections, document, signature); err != nil {
		t.Fatalf("signed projections do not verify: %v", err)
	}
	if err := builder.VerifyTagFile(ComputePolicyTagResults, document, signature); err == nil {
		t.Error("projections verify as results")
	}
	if err := builder.VerifyTagFile(ComputePolicyTagProjections, bytes.Replace(document, []byte("v3.1"), []byte("v3.2"), 1), signature); err == nil {
		t.Error("changed projections verify")
	}
	for name, other := range map[string]*ComputePolicySigningKeys{"another owner's": keys.otherRelease, "the build machine's": keys.builder} {
		if err := builder.VerifyTagFile(ComputePolicyTagProjections, document, testAttestSign(t, other, ComputePolicyNamespace, document)); err == nil {
			t.Errorf("projections signed with %s keys verify", name)
		}
	}
	// a builder that pins the build machine's keys too, as every device does, still takes the owner's alone
	builder.verifier.builderKeys = keys.builder.Public()
	if err := builder.VerifyTagFile(ComputePolicyTagProjections, document, testAttestSign(t, keys.builder, ComputePolicyNamespace, document)); !errors.Is(err, ErrComputePolicyBuildRefused) {
		t.Errorf("the build machine signed projections: %v", err)
	}
	if err := builder.VerifyTagFile(ComputePolicyTagProjections, document, signature); err != nil {
		t.Errorf("the owner's projections beside a pinned build machine: %v", err)
	}
}
