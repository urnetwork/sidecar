// Chutes' catalog read (provider_chutes_catalog.go) against a list in the members of Chutes' published answer of
// 2026-06-18, its models and chutes synthetic, and what the catalog build makes of it.
package computeservice

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testChutesFirstChute  = "0f6f1c52-0000-5000-8000-000000000001"
	testChutesSecondChute = "0f6f1c52-0000-5000-8000-000000000002"
	testChutesOtherChute  = "0f6f1c52-0000-5000-8000-000000000003"
)

// One whole entry of the list.
func testChutesListed(id string, chuteId string) string {
	return `{"chute_id":"` + chuteId + `","confidential_compute":true,"context_length":131072,"created":1781779332,"id":"` + id + `",` +
		`"input_modalities":["text","image","video"],"max_model_len":262144,"max_output_length":65536,"object":"model",` +
		`"output_modalities":["text"],"owned_by":"sglang","parent":null,` +
		`"price":{"input":{"tao":0.00043,"usd":0.104},"input_cache_read":{"tao":0.00021,"usd":0.052},"output":{"tao":0.0017,"usd":0.416}},` +
		`"pricing":{"completion":0.416,"input_cache_read":0.052,"prompt":0.104},"quantization":"fp8","root":"Test/Root",` +
		`"supported_features":["json_mode","tools","structured_outputs","reasoning"],"supported_sampling_parameters":["temperature"]}`
}

func testChutesList(entries ...string) string {
	return `{"object":"list","data":[` + strings.Join(entries, ",") + `]}`
}

// The provider over the relay world, its Chutes line pinning models, and its API answering answer.
func newTestChutesCatalog(t *testing.T, answer *string, models ...*sidecar.ComputePolicyModel) (*chutesProvider, *testChutesTeeApi) {
	t.Helper()
	w := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, w)
	api.models = func(writer http.ResponseWriter) { io.WriteString(writer, *answer) }
	w.policy.Provider(string(ComputeProviderIdChutes)).Models = models
	return newTestChutesProvider(t, w, api, testChutesProviderCredentials), api
}

// The read asks the public list once with no key, and offers the confidential models whose chutes the policy pins
// alone, under their chute ids, at the prices and limits listed.
func TestComputeChutesCatalogOffersThePinnedChutes(t *testing.T) {
	first := testChutesListed("Test/First-27B-TEE", strings.ToUpper(testChutesFirstChute))
	plain := strings.Replace(testChutesListed("Test/Second-9B", testChutesSecondChute), `"confidential_compute":true`, `"confidential_compute":false`, 1)
	answer := testChutesList(plain, first, testChutesListed("Test/Other-9B-TEE", testChutesOtherChute))
	provider, api := newTestChutesCatalog(t, &answer,
		&sidecar.ComputePolicyModel{Model: "first-27b-tee", ProviderModelId: testChutesFirstChute},
		&sidecar.ComputePolicyModel{Model: "second-9b", ProviderModelId: testChutesSecondChute})
	catalog, err := provider.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := computeProviderCheckCatalog(ComputeProviderIdChutes, catalog, DefaultComputeProviderSettings()); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Models) != 1 || catalog.GammaNanoUsd != 1_000_000_000 {
		t.Fatalf("the catalog offers %d models in a gamma of %d", len(catalog.Models), catalog.GammaNanoUsd)
	}
	offer := catalog.Models[0]
	if offer.ModelId != testChutesFirstChute || offer.Name != "Test/First-27B-TEE" || offer.Label != sidecar.ComputeLabelAp || !offer.ServingCodeUnmeasured ||
		offer.InputNanoGammaPerMillion != 104_000_000 || offer.OutputNanoGammaPerMillion != 416_000_000 || offer.CachedInputNanoGammaPerMillion != 52_000_000 ||
		offer.ContextWindow != 131072 || offer.MaxOutput != 65536 || !offer.Tools || !offer.StructuredOutput ||
		!slices.Equal(offer.Efforts, []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortLow, sidecar.InferEffortMedium, sidecar.InferEffortHigh}) ||
		!slices.Equal(offer.Modalities, []sidecar.InferModality{sidecar.InferModalityText, sidecar.InferModalityImage}) {
		t.Fatalf("the offer reads %+v", offer)
	}
	received := api.requests()
	if len(received) != 1 || received[0].host != "llm.chutes.ai" || received[0].path != "/v1/models" || received[0].header.Get("Authorization") != "" {
		t.Fatalf("the read sent %+v", received)
	}
}

// A pinned entry without what a sale needs is left out alone; one without a cache price or an output limit is offered
// at its input price and its window; one without the reasoning feature takes off alone.
func TestComputeChutesCatalogLeavesOutWhatItCannotSell(t *testing.T) {
	whole := testChutesListed("Test/Second-9B-TEE", testChutesSecondChute)
	answer := ""
	provider, _ := newTestChutesCatalog(t, &answer,
		&sidecar.ComputePolicyModel{Model: "first-27b-tee", ProviderModelId: testChutesFirstChute},
		&sidecar.ComputePolicyModel{Model: "second-9b-tee", ProviderModelId: testChutesSecondChute})
	read := func(old string, new string) []*ComputeProviderModel {
		t.Helper()
		first := testChutesListed("Test/First-27B-TEE", testChutesFirstChute)
		if !strings.Contains(first, old) {
			t.Fatalf("the entry holds no %s", old)
		}
		answer = testChutesList(strings.Replace(first, old, new, 1), whole)
		catalog, err := provider.Catalog(context.Background())
		if err != nil {
			t.Fatalf("%s for %s: %v", new, old, err)
		}
		return catalog.Models
	}
	for _, change := range [][2]string{
		{`"context_length":131072,`, ``},
		{`"id":"Test/First-27B-TEE"`, `"id":""`},
		{`"pricing"`, `"old_pricing"`},
		{`"prompt":0.104`, `"other":0.104`},
		{`"completion":0.416,`, ``},
		{`"prompt":0.104`, `"prompt":0`},
		{`"prompt":0.104`, `"prompt":-0.104`},
		{`"prompt":0.104`, `"prompt":1.04e-07`},
		// a price per token beside one per million
		{`"prompt":0.104`, `"prompt":0.000000104`},
		{`"tao":0.0017,"usd":0.416`, `"usd":0.417`},
		{`"tao":0.00021,"usd":0.052`, `"usd":0.0052`},
	} {
		if models := read(change[0], change[1]); len(models) != 1 || models[0].ModelId != testChutesSecondChute {
			t.Errorf("%s for %s: the catalog offers %d models", change[1], change[0], len(models))
		}
	}
	if models := read(`"input_cache_read":0.052,`, ``); len(models) != 2 || models[0].CachedInputNanoGammaPerMillion != models[0].InputNanoGammaPerMillion {
		t.Error("a cache without a price isn't billed as input")
	}
	if models := read(`"max_output_length":65536,`, ``); len(models) != 2 || models[0].MaxOutput != models[0].ContextWindow {
		t.Error("an answer without a limit isn't bounded by the window")
	}
	if models := read(`,"reasoning"]`, `]`); len(models) != 2 || !slices.Equal(models[0].Efforts, []sidecar.InferEffort{sidecar.InferEffortOff}) {
		t.Error("a model without reasoning takes an effort")
	}
}

// An answer that isn't the list is refused whole, so the last read stands, and without a Chutes line nothing is asked.
func TestComputeChutesCatalogRefusesWhatIsNotTheList(t *testing.T) {
	ctx := context.Background()
	entry := testChutesListed("Test/First-27B-TEE", testChutesFirstChute)
	answer := ""
	provider, api := newTestChutesCatalog(t, &answer, &sidecar.ComputePolicyModel{Model: "first-27b-tee", ProviderModelId: testChutesFirstChute})
	for name, refused := range map[string]string{
		"nothing":           "",
		"a page":            "<html></html>",
		"no data":           `{"object":"list"}`,
		"an empty list":     testChutesList(),
		"a chute twice":     testChutesList(entry, entry),
		"a cut-off answer":  testChutesList(entry)[:200],
		"past its bound":    testChutesList(entry) + strings.Repeat(" ", DefaultComputeChutesProviderSettings().CatalogMaxByteCount),
		"a limit of a word": testChutesList(strings.Replace(entry, `"context_length":131072`, `"context_length":"long"`, 1)),
	} {
		answer = refused
		if catalog, err := provider.Catalog(ctx); catalog != nil || !errors.Is(err, errComputeChutesProvider) {
			t.Errorf("%s: answered %v, %v", name, catalog, err)
		}
	}
	for name, write := range map[string]func(writer http.ResponseWriter){
		"a fault": func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusInternalServerError) },
		"a redirect": func(writer http.ResponseWriter) {
			writer.Header().Set("Location", "https://elsewhere.example/v1/models")
			writer.WriteHeader(http.StatusFound)
		},
	} {
		api.models = write
		before := len(api.requests())
		if catalog, err := provider.Catalog(ctx); catalog != nil || !errors.Is(err, errComputeChutesProvider) || len(api.requests()) != before+1 {
			t.Errorf("%s: answered %v, %v", name, catalog, err)
		}
	}
	before := len(api.requests())
	provider.args.Policy = func() *sidecar.ComputePolicy { return nil }
	if catalog, err := provider.Catalog(ctx); catalog != nil || !errors.Is(err, errComputeChutesProvider) || len(api.requests()) != before {
		t.Errorf("without a policy: answered %v, %v", catalog, err)
	}
}

// The build lists a pinned chute under the model's name at our prices, and never one whose name isn't the one the
// policy pairs with the chute.
func TestComputeChutesCatalogBuildsUnderTheModelsName(t *testing.T) {
	policy := testCatalogVerifiedTeePolicy(t, sidecartest.DefaultClockStart(), func(_ *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		provider.Id = string(ComputeProviderIdChutes)
		provider.Label = sidecar.ComputeLabelAp
		provider.Models = []*sidecar.ComputePolicyModel{
			{Model: "first-27b-tee", ProviderModelId: testChutesFirstChute},
			{Model: "second-9b-tee", ProviderModelId: testChutesSecondChute},
		}
	})
	answer := testChutesList(testChutesListed("Test/First-27B-TEE", testChutesFirstChute), testChutesListed("Test/Replaced-9B-TEE", testChutesSecondChute))
	provider, _ := newTestChutesCatalog(t, &answer)
	provider.args.Policy = func() *sidecar.ComputePolicy { return policy }
	catalog, err := provider.Catalog(context.Background())
	if err != nil || len(catalog.Models) != 2 {
		t.Fatalf("the read answered %+v, %v", catalog, err)
	}
	job := newTestCatalogTeeJob(t, policy, nil)
	job.run(testCatalogCheckedRead(t, ComputeProviderIdChutes, catalog.Models...))
	built := job.store.newest(t).Answer
	row := testCatalogModel(built, string(ComputeProviderIdChutes), "first-27b-tee")
	if len(built.GetModels()) != 1 || row == nil || row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE ||
		row.GetProviderModelId() != testChutesFirstChute || row.GetLabel() != string(sidecar.ComputeLabelAp) || !row.GetServingCodeUnmeasured() {
		t.Fatalf("the build lists %+v", built.GetModels())
	}
	// 1.20 times the listed price, rounded up to $0.001 a million
	if row.GetInputNanoUsdPerMillion() != 125_000_000 || row.GetOutputNanoUsdPerMillion() != 500_000_000 || row.GetCachedInputNanoUsdPerMillion() != 63_000_000 {
		t.Fatalf("the prices are %d, %d and %d", row.GetInputNanoUsdPerMillion(), row.GetOutputNanoUsdPerMillion(), row.GetCachedInputNanoUsdPerMillion())
	}
}
