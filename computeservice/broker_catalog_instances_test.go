package computeservice

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testCatalogOk           = protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED
	testCatalogFewInstances = protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_FEW_INSTANCES
)

// The seller's catalog as one hourly read counts it: the policy's model on instanceCount instances, one below zero for a
// catalog that gives no count, and another of its models on five.
func testCatalogCountedRead(t *testing.T, instanceCount int64) *computeProviderCatalogRead {
	t.Helper()
	counted := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1_000_000_000, 2_000_000_000, 100_000_000)
	counted.ServingCodeUnmeasured = true
	if 0 <= instanceCount {
		counted.Capacity, counted.CapacityKnown = instanceCount, true
	}
	other := testCatalogProviderModel("Other_Model", sidecar.ComputeLabelAp, 1_000_000_000, 2_000_000_000, 100_000_000)
	other.ServingCodeUnmeasured = true
	other.Capacity, other.CapacityKnown = 5, true
	return testCatalogCheckedRead(t, testCatalogTeeProvider, counted, other)
}

// E7 per model (§4.3): the hour a model's provider counts one instance of it, a version marks that model alone and the
// job's gauge pages. A read that gives no count, one that fails, and the day's rebuild keep the mark; two instances
// again take it away and close the page.
func TestCatalogModelShortOfInstancesTakesNoNewWork(t *testing.T) {
	policy := testCatalogVerifiedTeePolicy(t, sidecartest.DefaultClockStart(), func(policy *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		policy.NotAfterMs = sidecartest.DefaultClockStart().Add(72 * time.Hour).UnixMilli()
		provider.Profiles[0].ExpiresMs = policy.NotAfterMs
		provider.Models = append(provider.Models, &sidecar.ComputePolicyModel{Model: "other-model", ProviderModelId: "Other_Model"})
	})
	job := newTestCatalogTeeJob(t, policy, nil)
	require := func(at string, version uint64, want protocol.InferCatalogUnavailable) {
		t.Helper()
		newest := job.store.newest(t)
		counted := testCatalogModel(newest.Answer, string(testCatalogTeeProvider), testCatalogTeePart)
		other := testCatalogModel(newest.Answer, string(testCatalogTeeProvider), "other-model")
		if newest.Version != version || counted == nil || other == nil {
			t.Fatalf("%s: version %d lists %v", at, newest.Version, newest.Answer.GetModels())
		}
		if counted.GetUnavailable() != want || other.GetUnavailable() != testCatalogOk {
			t.Fatalf("%s: the model is marked %s, the provider's other %s", at, counted.GetUnavailable(), other.GetUnavailable())
		}
		paging := 0.0
		if want != testCatalogOk {
			paging = 1
		}
		if got := job.metrics.Value(computeCatalogUnavailableMetric, string(testCatalogTeeProvider)); got != paging {
			t.Fatalf("%s: the gauge the page reads is %v, wanted %v", at, got, paging)
		}
	}
	job.run(testCatalogCountedRead(t, 2))
	require("two instances", 1, testCatalogOk)

	job.clock.Advance(time.Hour)
	job.run(testCatalogCountedRead(t, 1))
	require("one instance", 2, testCatalogFewInstances)
	if text := job.log.text(); strings.Count(text, string(testCatalogTeeProvider)+"-"+testCatalogTeePart+" is listed unavailable: its provider runs too few instances of it (E7)") != 1 {
		t.Errorf("the job's log does not name the model once:\n%s", text)
	}

	job.clock.Advance(time.Hour)
	job.run(testCatalogCountedRead(t, -1))
	require("no count", 2, testCatalogFewInstances)
	job.clock.Advance(time.Hour)
	job.run(&computeProviderCatalogRead{Provider: testCatalogTeeProvider, Err: errors.New("planted: timed out")})
	require("a failed read", 2, testCatalogFewInstances)

	// the day's rebuild, which a mark's version does not put off
	job.clock.Advance(DefaultComputeBrokerSettings().CatalogRebuildInterval - 3*time.Hour)
	job.run(testCatalogCountedRead(t, -1))
	require("a rebuild without a count", 3, testCatalogFewInstances)

	job.clock.Advance(time.Hour)
	job.run(testCatalogCountedRead(t, 2))
	require("two instances again", 4, testCatalogOk)
}

// N1-N5 ask no count of a provider without a TEE, so its model takes new work on one instance.
func TestCatalogDirectModelNeedsNoInstanceCount(t *testing.T) {
	job := newTestCatalogJob(t, nil, nil)
	direct := testCatalogProviderModel("direct", sidecar.ComputeLabelNone, 1_000_000_000, 1_000_000_000, 0)
	direct.Capacity, direct.CapacityKnown = 1, true
	job.run(testCatalogRead(ComputeProviderIdEngy, 1_000_000_000, direct))
	if model := testCatalogModel(job.store.newest(t).Answer, "engy", "direct"); model == nil || model.GetUnavailable() != testCatalogOk {
		t.Fatalf("the direct model on one instance: %v", model)
	}
}

// A policy that stops being confirmed while a run reads its sellers takes nothing out: the run fails, and the published
// catalog stands until a run knows the policy again (§5.4). One that ended is known, and its models go.
func TestCatalogRunStopsWhereThePolicyIsNoLongerConfirmed(t *testing.T) {
	policy := testCatalogVerifiedTeePolicy(t, sidecartest.DefaultClockStart(), func(policy *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		policy.NotAfterMs = sidecartest.DefaultClockStart().Add(72 * time.Hour).UnixMilli()
		provider.Profiles[0].ExpiresMs = policy.NotAfterMs
		provider.Models = append(provider.Models, &sidecar.ComputePolicyModel{Model: "other-model", ProviderModelId: "Other_Model"})
	})
	job := newTestCatalogTeeJob(t, policy, nil)
	// refuses from the read numbered from on
	var refusal error
	readCount, from := 0, 0
	job.job.args.CurrentPolicy = func() (*sidecar.ComputePolicy, error) {
		readCount += 1
		if refusal != nil && from <= readCount {
			return nil, refusal
		}
		return policy, nil
	}
	job.run(testCatalogCountedRead(t, 2))
	runReads := readCount
	if newest := job.store.newest(t); newest.Version != 1 || len(newest.Answer.GetModels()) != 2 || runReads < 2 {
		t.Fatalf("version %d lists %v after %d reads", newest.Version, newest.Answer.GetModels(), runReads)
	}
	// at the day's rebuild, at each of the run's reads in turn
	refusal = fmt.Errorf("%w: planted", sidecar.ErrComputePolicyUnconfirmed)
	job.clock.Advance(DefaultComputeBrokerSettings().CatalogRebuildInterval)
	for from = 1; from <= runReads; from += 1 {
		readCount = 0
		if err := job.job.Run(t.Context()); !errors.Is(err, sidecar.ErrComputePolicyUnconfirmed) {
			t.Fatalf("unconfirmed at read %d of %d: %v", from, runReads, err)
		}
		if newest := job.store.newest(t); newest.Version != 1 {
			t.Fatalf("unconfirmed at read %d of %d: version %d was published", from, runReads, newest.Version)
		}
	}
	// and at an hour's prune
	refusal = nil
	job.run(testCatalogCountedRead(t, 2))
	standing := job.store.newest(t).Version
	job.clock.Advance(time.Hour)
	refusal, readCount, from = fmt.Errorf("%w: planted", sidecar.ErrComputePolicyUnconfirmed), 0, 1
	if err := job.job.Run(t.Context()); !errors.Is(err, sidecar.ErrComputePolicyUnconfirmed) || job.store.newest(t).Version != standing {
		t.Fatalf("unconfirmed at the prune: %v, version %d, wanted %d", err, job.store.newest(t).Version, standing)
	}
	refusal = fmt.Errorf("%w: planted", sidecar.ErrComputePolicyNotCurrent)
	if err := job.job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if newest := job.store.newest(t); newest.Version != standing+1 || len(newest.Answer.GetModels()) != 0 {
		t.Fatalf("a policy that ended still lists %v in version %d", newest.Answer.GetModels(), newest.Version)
	}
}

// The mark is the newest version's: a request that still names the version before it, as it may for its price, takes no
// new hold, and takes one again once a version lists the model with its instances.
func TestTeeHoldReadsTheNewestMark(t *testing.T) {
	name, err := sidecar.InferParseModelName("chutes-harbor-27b-high", sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	store := &fakeComputeCatalogStore{}
	engine := &ComputeEngine{settings: &ComputeEngineSettings{}, deps: &ComputeEngineDeps{testCatalogStore: store}, clock: clock}
	engine.catalog = newComputeCatalogCache(engine)
	publish := func(version uint64, unavailable protocol.InferCatalogUnavailable) {
		t.Helper()
		// past what the broker keeps of the versions it read
		clock.Advance(DefaultComputeBrokerSettings().CatalogCacheMaxAge)
		if err := store.Publish(t.Context(), &ComputeCatalogVersion{Version: version, PublishedTime: clock.Now(), Answer: &protocol.InferCatalogAnswer{
			Version: version, Models: []*protocol.InferCatalogModel{{
				Provider: "chutes", Model: "harbor-27b", Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
				Efforts: []string{"high"}, ProviderModelId: "chute-harbor", Unavailable: unavailable,
			}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	grants := func(catalogVersion uint64) bool {
		version, entry := engine.teeCatalogModel(t.Context(), catalogVersion, name, "chute-harbor")
		if (version == nil) != (entry == nil) || version != nil && version.Version != catalogVersion {
			t.Fatalf("version %d answered %v and %v", catalogVersion, version, entry)
		}
		return entry != nil
	}
	publish(1, testCatalogOk)
	if !grants(1) {
		t.Fatal("a model with its instances takes no hold")
	}
	publish(2, testCatalogFewInstances)
	if grants(2) || grants(1) {
		t.Fatalf("a marked model takes a hold: under its version %t, under the one before %t", grants(2), grants(1))
	}
	publish(3, testCatalogOk)
	if !grants(3) || grants(2) || grants(1) {
		t.Fatalf("after the mark: %t under version 3, %t under 2, %t under 1", grants(3), grants(2), grants(1))
	}
}

// The broker grants no hold for a model its catalog marks, whatever the device asks.
func TestTeeCatalogModelTakesNewWorkOnly(t *testing.T) {
	name, err := sidecar.InferParseModelName("chutes-harbor-27b-high", sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	row := &protocol.InferCatalogModel{
		Provider: "chutes", Model: "harbor-27b", Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
		Efforts: []string{"high"}, ProviderModelId: "chute-harbor",
	}
	version := &ComputeCatalogVersion{Version: 1, Answer: &protocol.InferCatalogAnswer{Models: []*protocol.InferCatalogModel{row}}}
	if computeTeeCatalogModel(version, name, "chute-harbor") != row {
		t.Fatal("a model with its instances is refused")
	}
	if computeTeeCatalogModel(version, name, "chute-other") != nil {
		t.Fatal("a row of another model of the provider's is taken")
	}
	row.Unavailable = testCatalogFewInstances
	if computeTeeCatalogModel(version, name, "chute-harbor") != nil {
		t.Fatal("a model short of instances takes new work")
	}
}
