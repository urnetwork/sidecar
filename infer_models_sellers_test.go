//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// One seller of the synthetic model: what the signed policy says of it, and what the broker's catalog lists it at.
type testModelsSeller struct {
	provider string
	weights  string
	tasks    string
	score    int32
	// Without a list of its own, its price can't be checked at the seller.
	unlisted bool
	input    int64
	output   int64
	region   string
	// Left out of the broker's catalog.
	unsold bool
}

// The signed policy of sellers, and the catalog joined to it at the policy's own time.
func testModelsSellerWorld(t *testing.T, sellers []testModelsSeller) (*InferCatalog, *ComputePolicy) {
	t.Helper()
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	builder.settings.SellerPolicySignable = true
	changes := testAttestFirstChanges()
	changes.Providers, changes.Disclosures = nil, changes.Disclosures[1:]
	changes.Direct.LimitedUse = []string{sellers[0].provider + "-test-model-27b"}
	answer := &protocol.InferCatalogAnswer{Version: 1}
	for _, seller := range sellers {
		score := seller.score
		provider := testAttestFirstChanges().Providers[0]
		provider.Id = seller.provider
		provider.Holder = inferTeeAnonymous
		if !seller.unlisted {
			provider.PriceList = &ComputePolicyTeeEndpoint{Host: "prices." + seller.provider + ".example", Path: "/models"}
		}
		pinned := &ComputePolicyModel{Model: "test-model-27b", ProviderModelId: seller.provider + "-0001", Weights: seller.weights}
		if seller.tasks != "" {
			pinned.BenchTasks, pinned.BenchScore = seller.tasks, &score
		}
		provider.Models = []*ComputePolicyModel{pinned}
		provider.Profiles = []*ComputePolicyProfile{testAttestBuildProfile(seller.provider+"-2026.12.1", ComputePolicyReviewReproduced, "")}
		changes.Providers = append(changes.Providers, provider)
		changes.Disclosures = append(changes.Disclosures, &ComputePolicyDisclosureChange{
			Change: ComputePolicyDisclosureFact, Disclosure: testAttestBuildDisclosure("inference:"+seller.provider, 1, 0, 14, seller.provider+" one"),
		})
		if seller.unsold {
			continue
		}
		model := testInferCatalogAnswerModel(seller.provider, "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "AP")
		model.InputNanoUsdPerMillion, model.OutputNanoUsdPerMillion, model.CachedInputNanoUsdPerMillion = seller.input, seller.output, 0
		model.Region, model.ProviderModelId, model.Weights = seller.region, seller.provider+"-0001", seller.weights
		model.Tiers = []*protocol.InferCatalogTier{{Name: inferTierInteractive, InputNanoUsdPerMillion: seller.input, OutputNanoUsdPerMillion: seller.output}}
		answer.Models = append(answer.Models, model)
	}
	build, err := builder.Build(&ComputePolicyBuildArgs{Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := keys.verifier(false).Verify(build.Document, testAttestSign(t, keys.release, ComputePolicyNamespace, build.Document), testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	parsed, skipped, err := InferCatalogAnswerEntries(answer, DefaultInferSettings())
	if err != nil || len(skipped) != 0 {
		t.Fatalf("the catalog did not parse: %v, %v", skipped, err)
	}
	entries := []*InferCatalogEntry{}
	for _, read := range parsed {
		entry := inferJoinCatalogEntry(read, policy, testAttestNow)
		if entry == nil {
			t.Fatal("the policy pins no such seller")
		}
		entries = append(entries, entry)
	}
	catalog, err := NewInferCatalog(entries, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	return catalog, policy
}

// The sellers the listing gives each provider's row.
func testModelsSellersOf(catalog *InferCatalog, policy *ComputePolicy, filter *InferModelsFilter) map[string]*InferModelsSellers {
	listing := InferModelsListingOf(catalog, filter, policy, nil)
	listing.addSellers(catalog, policy, nil, testAttestNow)
	sellers := map[string]*InferModelsSellers{}
	for _, row := range listing.Entries {
		sellers[row.Provider] = row.Sellers
	}
	return sellers
}

// INTEGRATION's TEE-7: a picked seller, one of the same weights that asks less, one in another precision and one that
// the bench scores too low. Two sellers stand beside the switch, and neither of the others is counted or priced.
func TestInferModelsSellersCountsWhatARunCouldTake(t *testing.T) {
	picked := testModelsSeller{provider: "ptest", weights: "q-fp8", tasks: "tasks-1", score: 90, input: 100_000_000, output: 900_000_000}
	other := testModelsSeller{provider: "qtest", weights: "q-fp8", tasks: "tasks-1", score: 88, input: 30_000_000, output: 1_250_000_000}
	sellers := []testModelsSeller{
		picked, other,
		{provider: "rtest", weights: "q-fp4", tasks: "tasks-1", score: 90, input: 1_000_000, output: 1_000_000},
		{provider: "stest", weights: "q-fp8", tasks: "tasks-1", score: 85, input: 2_000_000, output: 2_000_000},
	}
	catalog, policy := testModelsSellerWorld(t, sellers)
	want := InferModelsSellers{
		Count:   2,
		Lowest:  InferModelsSellerPrice{Name: "qtest-test-model-27b-off", Provider: "qtest", InputNanoUsdPerMillion: 30_000_000, OutputNanoUsdPerMillion: 1_250_000_000},
		Highest: InferModelsSellerPrice{Name: "ptest-test-model-27b-off", Provider: "ptest", InputNanoUsdPerMillion: 100_000_000, OutputNanoUsdPerMillion: 900_000_000},
	}
	for _, filter := range []*InferModelsFilter{nil, {Tee: true}, {Provider: "ptest"}} {
		got := testModelsSellersOf(catalog, policy, filter)
		if got["ptest"] == nil || *got["ptest"] != want {
			t.Fatalf("the picked model's sellers are %+v, want %+v", got["ptest"], want)
		}
		if got["rtest"] != nil {
			t.Fatalf("a model that one seller serves has sellers: %+v", got["rtest"])
		}
	}
}

// What a run could not start at has no price to show: with one seller left there is no choice, and nothing is said.
func TestInferModelsSellersLeavesOutWhatNoRunCouldTake(t *testing.T) {
	picked := testModelsSeller{provider: "ptest", weights: "q-fp8", tasks: "tasks-1", score: 90, input: 100, output: 900}
	other := testModelsSeller{provider: "qtest", weights: "q-fp8", tasks: "tasks-1", score: 90, input: 30, output: 500}
	for name, change := range map[string]func(*testModelsSeller){
		"other bench tasks":          func(seller *testModelsSeller) { seller.tasks = "tasks-2" },
		"a score out of the margin":  func(seller *testModelsSeller) { seller.score = 86 },
		"no price list of its own":   func(seller *testModelsSeller) { seller.unlisted = true },
		"no input price":             func(seller *testModelsSeller) { seller.input = 0 },
		"no output price":            func(seller *testModelsSeller) { seller.output = 0 },
		"a place never paid for":     func(seller *testModelsSeller) { seller.region = "Russia" },
		"nothing in today's catalog": func(seller *testModelsSeller) { seller.unsold = true },
	} {
		changed := other
		change(&changed)
		catalog, policy := testModelsSellerWorld(t, []testModelsSeller{picked, changed})
		if got := testModelsSellersOf(catalog, policy, nil)["ptest"]; got != nil {
			t.Errorf("%s: the sellers are %+v, want none", name, got)
		}
	}

	catalog, policy := testModelsSellerWorld(t, []testModelsSeller{picked, other})
	if got := testModelsSellersOf(catalog, policy, nil)["ptest"]; got == nil || got.Count != 2 {
		t.Fatalf("two sellers a run could take are %+v", got)
	}
	refused := catalog.Refuse(func(entry *InferCatalogEntry) string {
		if entry.Provider == "qtest" {
			return "not in the network's providers"
		}
		return ""
	}, "")
	if got := testModelsSellersOf(refused, policy, nil)["ptest"]; got != nil {
		t.Errorf("a seller the network refuses is counted: %+v", got)
	}
	listing := InferModelsListingOf(catalog, nil, policy, nil)
	listing.addSellers(catalog, policy, nil, testAttestNow.AddDate(1, 0, 0))
	for _, row := range listing.Entries {
		if data, err := json.Marshal(row); err != nil || row.Sellers != nil || strings.Contains(string(data), `"sellers"`) {
			t.Errorf("a price stands past its seller's profile: %s, %v", data, err)
		}
	}
}

// Between equal input prices the output price decides, whatever order the catalog lists them in.
func TestInferModelsSellersPricesArePairs(t *testing.T) {
	seller := func(provider string, input int64, output int64) testModelsSeller {
		return testModelsSeller{provider: provider, weights: "q-fp8", tasks: "tasks-1", score: 90, input: input, output: output}
	}
	for _, sellers := range [][]testModelsSeller{
		{seller("ptest", 30, 900), seller("qtest", 30, 500), seller("rtest", 60, 100)},
		{seller("rtest", 60, 100), seller("qtest", 30, 500), seller("ptest", 30, 900)},
	} {
		catalog, policy := testModelsSellerWorld(t, sellers)
		got := testModelsSellersOf(catalog, policy, nil)["ptest"]
		if got == nil || got.Count != 3 || got.Lowest.Provider != "qtest" || got.Lowest.OutputNanoUsdPerMillion != 500 ||
			got.Highest.Provider != "rtest" || got.Highest.OutputNanoUsdPerMillion != 100 {
			t.Fatalf("the sellers are %+v", got)
		}
	}
}

// No price stands beside the switch while no run could change its seller.
func TestInferModelsSellersNeedASellersOwnPrice(t *testing.T) {
	catalog, policy := testModelsSellerWorld(t, []testModelsSeller{
		{provider: "ptest", weights: "q-fp8", tasks: "tasks-1", score: 90, input: 100, output: 900},
		{provider: "qtest", weights: "q-fp8", tasks: "tasks-1", score: 90, input: 30, output: 500},
	})
	read := func(ctx context.Context, offer inferTeeOffer) (InferOfferTier, error) { return offer.tier, nil }
	for _, infer := range []*sidecarInfer{{router: &inferRouter{}}, {router: &inferRouter{sellers: newInferTeeSellers(DefaultInferTeeSettings(), clockOrReal(nil), read, nil)}}} {
		listing := InferModelsListingOf(catalog, nil, policy, nil)
		infer.addSellers(listing, catalog, policy, nil, testAttestNow)
		for _, row := range listing.Entries {
			if !row.SellerEligible || (row.Sellers != nil) != (infer.router.sellers != nil) {
				t.Errorf("%s: the sellers are %+v with a price source %t", row.Name, row.Sellers, infer.router.sellers != nil)
			}
		}
	}
}
