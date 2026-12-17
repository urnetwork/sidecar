//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar/picker"
)

// Verify both the publisher's test key and the release pin, including a correctly
// signed but malformed input. Source builds deliberately carry no real baseline.
func TestPickerSignedProjections(t *testing.T) {
	keys := newTestAttestKeys(t)
	verifier := keys.verifier(false)
	price := picker.Classes{Fresh: 100, Output: 500}
	release := picker.Release{Version: "fixture", Analysis: "v3.1", Baseline: "reference", BaselineName: "Opus 5.5",
		BaselineSetup: picker.Setup{Provider: "test", Serving: "one", Quantization: "fixture", Effort: "high", Strength: "strong"},
		PriceDate:     "2026-12-17", PriceSource: "fixture", Rates: picker.ReferenceRates(price, 100_000_000),
		Models:      []picker.Model{{Id: "reference", Provider: "test", Serving: "one", Route: "direct", Price: picker.Price{NanoUsd: price}}},
		Projections: []picker.Projection{}}
	document, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.policy, ComputePolicyNamespace, document)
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
	signed := testAttestSign(t, keys.policy, ComputePolicyNamespace, duplicate)
	if _, err := verifier.VerifyProjections(duplicate, signed, testAttestNow); err == nil {
		t.Fatal("accepted repeated input")
	}
}

// The signed results file and policy round-trip identical counts.
// A later update cannot silently discard an unfavorable measurement.
func TestPickerPolicyMeasurements(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	first := testAttestBuildFirst(t, builder)
	tags := &picker.Results{Bench: "fixture"}
	for _, task := range picker.Tasks() {
		for i := range picker.TaskCount {
			tags.Commitments = append(tags.Commitments, picker.Commitment{Task: task, Id: fmt.Sprintf("%s-%d", task, i), Digest: fmt.Sprintf("%064x", len(tags.Commitments)+1)})
		}
	}
	cell := picker.Measurement{Task: picker.Files, Combination: "worker", Date: "2026-12-17", Bench: "fixture",
		Worker: picker.Setup{Provider: "test", Serving: "one", Quantization: "recorded", Effort: "high", Strength: "strong"}}
	for round := range picker.RoundCount {
		for i := range picker.TaskCount {
			cell.Trials = append(cell.Trials, picker.Trial{TaskId: fmt.Sprintf("files-%d", i), Round: int64(round + 1), BudgetNanoUsd: 1_000_000_000,
				Counts: picker.Counts{Worker: picker.Usage{Tokens: picker.Classes{Fresh: 150}}, ElapsedMs: 100}})
		}
	}
	tags.Cells = []picker.Measurement{cell}
	document, err := json.Marshal(tags)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.policy, ComputePolicyNamespace, document)
	checked, err := keys.verifier(false).VerifyTagResults(document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	next, err := builder.Build(&ComputePolicyBuildArgs{Previous: first.Policy, Changes: &ComputePolicyChangeSet{Tags: checked}})
	if err != nil {
		t.Fatal(err)
	}
	signature = testAttestSign(t, keys.policy, ComputePolicyNamespace, next.Document)
	policy, err := keys.verifier(false).Verify(next.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip, err := json.Marshal(policy.Tags)
	if err != nil || !bytes.Equal(roundtrip, document) {
		t.Fatalf("changed counts, %v", err)
	}
	checked.Cells = []picker.Measurement{}
	if _, err := builder.Build(&ComputePolicyBuildArgs{Previous: policy, Changes: &ComputePolicyChangeSet{Tags: checked}}); err == nil {
		t.Fatal("lost a measurement")
	}
}
