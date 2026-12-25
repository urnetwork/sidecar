//go:build !ios_extension && !sidecar_http && !js

// Follow measured cache rates from a signed policy through provider selection.
package sidecar

import (
	"math"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A bench measurement survives policy signing and a catalog join. The first
// placement and picker use the same weighted cost. The next placement uses
// the program's last run and the active run takes precedence over both.
func TestBenchCacheSignedRateReachesPlacementAndPicker(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	model := changes.Providers[0].Models[0]
	model.BenchCache = []InferBenchCache{
		{TaskType: "code", Strength: "strong", InputTokens: 1000, CachedTokens: 900, CeilingTokens: 940},
		{TaskType: "research", Strength: "weak", InputTokens: 3000, CachedTokens: 1500},
	}
	build, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.policy, ComputePolicyNamespace, build.Document)
	policy, err := builder.Verify(build.Document, signature, testAttestCertificateOf(t, keys.policy))
	if err != nil {
		t.Fatal(err)
	}
	if points, ok := policy.BenchCacheUse("teetest", model.Model); !ok || points != 6000 {
		t.Fatalf("weighted rate %d %v", points, ok)
	}
	unsigned, err := parseComputePolicy(build.Document, DefaultAttestSettings())
	if err != nil {
		t.Fatal(err)
	}
	if points, ok := unsigned.BenchCacheUse("teetest", model.Model); ok || points != 0 {
		t.Fatalf("the same document without its signature gave rate %d", points)
	}
	broker := testInferCatalogAnswerModel("teetest", model.Model, protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1")
	broker.InputNanoUsdPerMillion = 1000
	broker.CachedInputNanoUsdPerMillion = 100
	settings := DefaultInferSettings()
	parsed, faults, err := InferCatalogAnswerEntries(&protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{broker}}, settings)
	if err != nil || len(faults) > 0 || len(parsed) != 1 {
		t.Fatalf("broker %v %v", faults, err)
	}
	joined := inferJoinCatalogEntry(parsed[0], policy, testAttestNow)
	if joined == nil || len(joined.BenchCache) != 2 {
		t.Fatal("signed rates missing")
	}
	catalog, err := NewInferCatalog([]*InferCatalogEntry{joined}, settings)
	if err != nil {
		t.Fatal(err)
	}
	task := &InferTaskEstimate{TaskType: "code", Strength: "strong", InputTokens: 1_000_000, Solved: 2}
	first, cost := catalog.PlaceForTask(task)
	if first == nil || math.Abs(cost-190) > 1e-8 {
		t.Fatalf("first placement %v %v", first, cost)
	}
	list := InferModelsListingOf(catalog, &InferModelsFilter{TaskEstimate: task}, policy, nil)
	if len(list.Entries) != 1 {
		t.Fatalf("picker returned %d entries", len(list.Entries))
	}
	if len(list.Entries[0].BenchCache) != 2 || list.Entries[0].BenchCache[0].CeilingTokens != 940 {
		t.Fatal("device catalog omitted the measured model's ceiling")
	}
	if list.TaskPlacement != list.Entries[0].Name || list.Entries[0].SolvedTaskNanoUsd == nil || math.Abs(*list.Entries[0].SolvedTaskNanoUsd-95) > 1e-8 {
		t.Fatal("model picker lacks placement or solved cost")
	}
	if stale := InferModelsListingOf(catalog, &InferModelsFilter{TaskEstimate: task}, nil, nil); stale.TaskPlacement != "" || stale.Entries[0].SolvedTaskNanoUsd != nil {
		t.Fatal("offered stale policy prices")
	}
	if each, ok := list.Entries[0].ProjectedSolvedTaskNanoUsd(task); !ok || math.Abs(each-95) > 1e-8 {
		t.Fatalf("picker %v %v", each, ok)
	}
	task.PreviousRun = &InferUsage{InputTokens: 100, CachedTokens: 50}
	if _, cost := catalog.PlaceForTask(task); cost != 550 {
		t.Fatalf("program history %v", cost)
	}
	task.Run = &InferUsage{InputTokens: 20}
	if _, cost := catalog.PlaceForTask(task); cost != 1000 {
		t.Fatalf("observed cold run %v", cost)
	}
	first.BenchCache[0].CachedTokens = 1000
	if first.matchesPolicyModel() || catalog.Entries()[0].BenchCache[0].CachedTokens != 900 {
		t.Fatal("mutating a copy changed the signed measurement")
	}
}

// Ambiguous, missing and impossible rates cannot be signed.
func TestBenchCacheRefusesMalformedRates(t *testing.T) {
	row := InferBenchCache{TaskType: "research", Strength: "weak", InputTokens: 10, CachedTokens: 5}
	for _, rows := range [][]InferBenchCache{{row, row},
		{{TaskType: "code", Strength: "strong", InputTokens: 10, CachedTokens: 7, CeilingTokens: 6}},
		{{TaskType: "code", Strength: "strong", InputTokens: 10, CachedTokens: 7, CeilingTokens: 11}},
		{{TaskType: "research", Strength: "weak"}}, {{TaskType: "code", Strength: "strong", InputTokens: 2, CachedTokens: 3}}} {
		builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
		changes := testAttestFirstChanges()
		changes.Providers[0].Models[0].BenchCache = rows
		if _, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes}); err == nil {
			t.Fatalf("signed invalid rate %+v", rows)
		}
	}
}
