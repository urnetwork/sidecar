//go:build !ios_extension && !sidecar_http && !js

// Use signed synthetic files to exercise release pins and cumulative results.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
)

// Verify both the publisher's test key and the release pin, including a correctly
// signed but malformed input. Source builds deliberately carry no real baseline.
func TestPickerSignedProjections(t *testing.T) {
	keys := newTestAttestKeys(t)
	verifier := keys.verifier(false)
	price := PickerClasses{Fresh: 100, Output: 500}
	release := PickerRelease{Version: "fixture", Analysis: "v3.1", Baseline: "reference", BaselineName: "Opus 5.5",
		BaselineSetup: PickerSetup{Provider: "test", Serving: "one", Quantization: "fixture", Effort: "high", Strength: "strong"},
		PriceDate:     "2026-12-17", PriceSource: "fixture", Rates: PickerReferenceRates(price, 100_000_000),
		Models:      []PickerModel{{Id: "reference", Provider: "test", Serving: "one", Route: "direct", Price: PickerPrice{NanoUsd: price}}},
		Projections: []PickerProjection{}}
	document, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, document)
	if _, err := verifier.VerifyProjections(document, signature, testAttestNow); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(document)
	manifest := &InferManifest{ProjectionsSha256: hex.EncodeToString(digest[:])}
	if _, err := manifest.pickerTable(document, nil); err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(document, []byte("v3.1"), []byte("v3.2"), 1)
	if _, err := verifier.VerifyProjections(changed, signature, testAttestNow); err == nil {
		t.Fatal("accepted modified projections")
	}
	if _, err := manifest.pickerTable(changed, nil); err == nil {
		t.Fatal("accepted another release's prices")
	}
	duplicate := bytes.Replace(document, []byte(`"analysis":`), []byte(`"analysis":"x","analysis":`), 1)
	signed := testAttestSign(t, keys.release, ComputePolicyNamespace, duplicate)
	if _, err := verifier.VerifyProjections(duplicate, signed, testAttestNow); err == nil {
		t.Fatal("accepted repeated input")
	}
}

// The signed results file and policy round-trip identical counts.
// A later update cannot silently discard an unfavorable measurement.
func TestPickerPolicyMeasurements(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	tags := &PickerResults{Bench: "fixture"}
	for _, task := range PickerTasks() {
		for i := range DefaultPickerSettings().TaskCount {
			tags.Commitments = append(tags.Commitments, PickerCommitment{Task: task, Id: fmt.Sprintf("%s-%d", task, i), Digest: fmt.Sprintf("%064x", len(tags.Commitments)+1)})
		}
	}
	cell := PickerMeasurement{Task: PickerFiles, Combination: "worker", Date: "2026-12-17", Bench: "fixture",
		Worker: PickerSetup{Provider: "test", Serving: "one", Quantization: "recorded", Effort: "high", Strength: "strong"}}
	for round := range DefaultPickerSettings().RoundCount {
		for i := range DefaultPickerSettings().TaskCount {
			cell.Trials = append(cell.Trials, PickerTrial{TaskId: fmt.Sprintf("files-%d", i), Round: int64(round + 1), BudgetNanoUsd: 1_000_000_000,
				Counts: PickerCounts{Worker: PickerUsage{Tokens: PickerClasses{Fresh: 150}}, ElapsedMs: 100}})
		}
	}
	tags.Cells = []PickerMeasurement{cell}
	document, err := json.Marshal(tags)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, document)
	checked, err := keys.verifier(false).VerifyTagResults(document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	next, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{Tags: checked}})
	if err != nil {
		t.Fatal(err)
	}
	signature = testAttestSign(t, keys.release, ComputePolicyNamespace, next.Document)
	policy, err := keys.verifier(false).Verify(next.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip, err := json.Marshal(policy.Tags)
	if err != nil || !bytes.Equal(roundtrip, document) {
		t.Fatalf("changed counts, %v", err)
	}
	original := checked.Commitments[0].Digest
	checked.Commitments[0].Digest = fmt.Sprintf("%064x", 1000)
	if err := checked.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: policy, Changes: &ComputePolicyChangeSet{Tags: checked}}); err == nil {
		t.Fatal("replaced the published task under an unchanged benchmark release")
	}
	checked.Commitments[0].Digest = original
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: policy, Changes: &ComputePolicyChangeSet{Tags: checked}}); err != nil {
		t.Fatalf("unchanged task set was not accepted: %v", err)
	}
	checked.Cells = []PickerMeasurement{}
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: policy, Changes: &ComputePolicyChangeSet{Tags: checked}}); err == nil {
		t.Fatal("lost a measurement")
	}
}
