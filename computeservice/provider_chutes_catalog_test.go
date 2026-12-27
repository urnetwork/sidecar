// Chutes' catalog read (provider_chutes_catalog.go) against a list in the members of Chutes' published answer of
// 2026-06-18, its models and chutes synthetic, and what the catalog build makes of it; and its count of instances over
// synthetic answers whose names are the test's own, so nothing here says what Chutes calls them.
package computeservice

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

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

// The names these tests confirm for their own count of instances.
func testChutesInstancesNames() ComputeChutesInstancesNames {
	return ComputeChutesInstancesNames{Chutes: "test_chutes", ChuteId: "test_chute", InstanceCount: "test_active"}
}

const (
	testChutesHarborChute = "chute-harbor"
	testChutesLeaseChute  = "chute-lease"
)

// Two confidential models and a standard one.
func testChutesCountedList() string {
	standard := strings.Replace(testChutesListed("zai-org/Lease-5-Fast", "chute-fast"), `"confidential_compute":true`, `"confidential_compute":false`, 1)
	return testChutesList(testChutesListed("Qwen/Harbor-27B-TEE", testChutesHarborChute), testChutesListed("zai-org/Lease-5-TEE", testChutesLeaseChute), standard)
}

// The two confidential models as a policy pins them.
func testChutesCountedModels() []*sidecar.ComputePolicyModel {
	return []*sidecar.ComputePolicyModel{
		{Model: "harbor-27b-tee", ProviderModelId: testChutesHarborChute}, {Model: "lease-5-tee", ProviderModelId: testChutesLeaseChute},
	}
}

// Chutes' two public addresses, answering what the test sets.
type testChutesPublic struct {
	models    string
	instances string
	// the status of either address, 200 where it has none
	statuses map[string]int
	requests []*http.Request
}

func (self *testChutesPublic) RoundTrip(request *http.Request) (*http.Response, error) {
	self.requests = append(self.requests, request)
	bodies := map[string]string{computeChutesModelsUrl: self.models, DefaultComputeChutesInstancesSettings().Url: self.instances}
	body, ok := bodies[request.URL.String()]
	if !ok {
		return nil, errors.New("no such address")
	}
	status := http.StatusOK
	if other, ok := self.statuses[request.URL.String()]; ok {
		status = other
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
}

// An adapter over public whose key nobody may read, under policy, or under one that pins both models for nil.
func newTestChutesCounted(t *testing.T, public *testChutesPublic, policy *sidecar.ComputePolicy, log sidecar.Logger, change func(settings *ComputeChutesProviderSettings)) *chutesProvider {
	t.Helper()
	if policy == nil {
		policy = &sidecar.ComputePolicy{Providers: []*sidecar.ComputePolicyProvider{{Id: string(ComputeProviderIdChutes), Models: testChutesCountedModels()}}}
	}
	settings := DefaultComputeChutesProviderSettings()
	settings.Tee = testChutesTeeSettings()
	settings.Instances.Names = testChutesInstancesNames()
	if change != nil {
		change(settings)
	}
	provider, err := newChutesProvider(&ComputeProviderArgs{
		Id: ComputeProviderIdChutes, Settings: DefaultComputeProviderSettings(),
		Policy: func() *sidecar.ComputePolicy { return policy },
		Credentials: func() ([]byte, error) {
			t.Error("the catalog read asked for a key")
			return nil, errors.New("no key")
		},
		HttpClient: &http.Client{Transport: public}, Clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), Log: log,
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

// Until a capture confirms every name of the count, none is asked for, and the models are priced with no count.
func TestComputeChutesCountWaitsForACapture(t *testing.T) {
	for _, clear := range []func(names *ComputeChutesInstancesNames){
		func(names *ComputeChutesInstancesNames) { *names = DefaultComputeChutesInstancesSettings().Names },
		func(names *ComputeChutesInstancesNames) { names.Chutes = "" },
		func(names *ComputeChutesInstancesNames) { names.ChuteId = "" },
		func(names *ComputeChutesInstancesNames) { names.InstanceCount = "" },
	} {
		public := &testChutesPublic{models: testChutesCountedList(), instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": 1}]}`}
		provider := newTestChutesCounted(t, public, nil, nil, func(settings *ComputeChutesProviderSettings) { clear(&settings.Instances.Names) })
		catalog, err := provider.Catalog(context.Background())
		if err != nil || len(catalog.Models) != 2 || catalog.Models[0].CapacityKnown || catalog.Models[1].CapacityKnown || len(public.requests) != 1 {
			t.Fatalf("an unconfirmed name read %+v over %d requests: %v", catalog, len(public.requests), err)
		}
	}
}

// The confidential models are listed by chute_id at the list's dollars, each with its count of active instances, and
// the standard one is not. Both answers are read with no key.
func TestComputeChutesCatalogCountsItsModelsInstances(t *testing.T) {
	public := &testChutesPublic{models: testChutesCountedList(), instances: `{"test_chutes": [
		{"test_chute": "CHUTE-harbor", "test_active": 65}, {"test_chute": "chute-lease", "test_active": 1}, {"test_chute": "chute-other", "test_active": 9}]}`}
	catalog, err := newTestChutesCounted(t, public, nil, nil, nil).Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := computeProviderCheckCatalog(ComputeProviderIdChutes, catalog, DefaultComputeProviderSettings()); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Models) != 2 || catalog.GammaNanoUsd != 1_000_000_000 {
		t.Fatalf("the list read %d models at %d", len(catalog.Models), catalog.GammaNanoUsd)
	}
	harbor, lease := catalog.Models[0], catalog.Models[1]
	if harbor.ModelId != testChutesHarborChute || harbor.InputNanoGammaPerMillion != 104_000_000 || !harbor.CapacityKnown || harbor.Capacity != 65 {
		t.Fatalf("the first model reads %+v", harbor)
	}
	if lease.ModelId != testChutesLeaseChute || !lease.CapacityKnown || lease.Capacity != 1 {
		t.Fatalf("the second model reads %+v", lease)
	}
	if len(public.requests) != 2 {
		t.Fatalf("the read made %d requests", len(public.requests))
	}
	for _, request := range public.requests {
		if request.Method != http.MethodGet || request.Header.Get("Authorization") != "" {
			t.Fatalf("%s %s carries %v", request.Method, request.URL, request.Header)
		}
	}
}

// A count that does not read leaves the prices standing and says nothing of any model's instances; one chute's bad
// count says nothing of that chute alone.
func TestComputeChutesCatalogCountsOnlyWhatReads(t *testing.T) {
	for _, tc := range []struct {
		name      string
		instances string
		status    int
		whole     bool
		harbor    int64
	}{
		{name: "refused", instances: `{"test_chutes": []}`, status: http.StatusTooManyRequests},
		{name: "no JSON", instances: `<html>`},
		{name: "no list", instances: `{"test_chutes": {}}`},
		{name: "a missing list", instances: `{}`},
		{name: "a chute it does not name", instances: `{"test_chutes": [{"test_chute": "chute-lease", "test_active": 2}]}`},
		{name: "a negative count", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": -1}]}`},
		{name: "a count in words", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": "two"}]}`},
		{name: "a null count", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": null}]}`},
		{name: "a chute named three times", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": 1},
			{"test_chute": "chute-harbor", "test_active": 2}, {"test_chute": "chute-harbor", "test_active": 3}]}`},
		{name: "none active", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": 0}]}`, whole: true},
	} {
		public := &testChutesPublic{models: testChutesCountedList(), instances: tc.instances}
		if tc.status != 0 {
			public.statuses = map[string]int{DefaultComputeChutesInstancesSettings().Url: tc.status}
		}
		catalog, err := newTestChutesCounted(t, public, nil, sidecar.NewNoopLogger(), nil).Catalog(context.Background())
		if err != nil || len(catalog.Models) != 2 {
			t.Fatalf("%s: the prices did not read: %v", tc.name, err)
		}
		if harbor := catalog.Models[0]; harbor.CapacityKnown != tc.whole || harbor.Capacity != tc.harbor {
			t.Fatalf("%s: the count reads %d, known %t", tc.name, harbor.Capacity, harbor.CapacityKnown)
		}
	}
	// the answer may be the list itself
	public := &testChutesPublic{models: testChutesCountedList(), instances: `[{"test_chute": "chute-harbor", "test_active": 3}]`}
	catalog, err := newTestChutesCounted(t, public, nil, nil, func(settings *ComputeChutesProviderSettings) {
		settings.Instances.Names.Chutes = computeChutesWholeAnswer
	}).Catalog(context.Background())
	if err != nil || !catalog.Models[0].CapacityKnown || catalog.Models[0].Capacity != 3 {
		t.Fatalf("a list alone does not count: %v", err)
	}
}

// A fault of the answer never sells a model at a price nobody stated: a list that does not read is refused whole, so the
// hour keeps the last one, and an entry that lacks what a sale needs leaves its own model out alone. A redirect is not
// followed.
func TestComputeChutesCatalogRefusesABrokenList(t *testing.T) {
	whole := testChutesCountedList()
	entry := func(change string, to string) string {
		changed := strings.Replace(whole, change, to, 1)
		if changed == whole {
			t.Fatalf("the list holds no %s", change)
		}
		return changed
	}
	for name, tc := range map[string]struct {
		models string
		// the list reads, and only the model with the fault is left out
		alone bool
	}{
		"no JSON":             {models: `<html>`},
		"no list":             {models: `{"object": "list"}`},
		"a chute not a word":  {models: entry(`"chute_id":"chute-harbor"`, `"chute_id":7`)},
		"past the byte bound": {models: whole + strings.Repeat(" ", 4096)},
		"a model with no id":  {models: entry(`"id":"Qwen/Harbor-27B-TEE",`, ``), alone: true},
		"no chute":            {models: entry(`"chute_id":"chute-harbor"`, `"chute_id":null`), alone: true},
		"no window":           {models: entry(`"context_length":131072`, `"context_length":0`), alone: true},
		"no input price":      {models: entry(`,"prompt":0.104`, ``), alone: true},
		"no output price":     {models: entry(`"completion":0.416,`, ``), alone: true},
		"a negative price":    {models: entry(`"prompt":0.104`, `"prompt":-0.104`), alone: true},
		"an exponent":         {models: entry(`"prompt":0.104`, `"prompt":1.04e-1`), alone: true},
		"a cached word":       {models: entry(`"input_cache_read":0.052,`, `"input_cache_read":"free",`), alone: true},
	} {
		public := &testChutesPublic{models: tc.models, instances: `{"test_chutes": []}`}
		catalog, err := newTestChutesCounted(t, public, nil, nil, func(settings *ComputeChutesProviderSettings) {
			settings.CatalogMaxByteCount = 4096
		}).Catalog(context.Background())
		switch {
		case tc.alone:
			if err != nil || len(catalog.Models) != 1 || catalog.Models[0].ModelId != testChutesLeaseChute {
				t.Errorf("%s: read %+v: %v", name, catalog, err)
			}
		case catalog != nil || !errors.Is(err, errComputeChutesProvider):
			t.Errorf("%s: read %+v: %v", name, catalog, err)
		}
	}
	public := &testChutesPublic{models: whole, statuses: map[string]int{computeChutesModelsUrl: http.StatusFound}}
	if catalog, err := newTestChutesCounted(t, public, nil, nil, nil).Catalog(context.Background()); catalog != nil || err == nil || len(public.requests) != 1 {
		t.Errorf("a redirect read %+v over %d requests: %v", catalog, len(public.requests), err)
	}
}

// The defaults validate; an address that is not https and a bound that is not positive do not.
func TestComputeChutesInstancesSettingsValidate(t *testing.T) {
	if err := DefaultComputeChutesInstancesSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	var none *ComputeChutesInstancesSettings
	if none.Validate() == nil {
		t.Error("no settings validate")
	}
	for i, change := range []func(settings *ComputeChutesInstancesSettings){
		func(settings *ComputeChutesInstancesSettings) { settings.Url = "http://api.chutes.test/" },
		func(settings *ComputeChutesInstancesSettings) { settings.Url = "" },
		func(settings *ComputeChutesInstancesSettings) { settings.Url = "https://key@api.chutes.test/" },
		func(settings *ComputeChutesInstancesSettings) { settings.AnswerMaxByteCount = 0 },
		func(settings *ComputeChutesInstancesSettings) { settings.ReadTimeout = 0 },
	} {
		settings := DefaultComputeChutesInstancesSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Errorf("change %d validates", i)
		}
	}
}

// E7 from Chutes' own answers (§4.3): the hour its count finds one active instance of a model, that model alone is
// marked and the page's gauge rises; an hour without a count keeps the mark, and two instances take it away.
func TestCatalogChutesReadMarksAModelShortOfInstances(t *testing.T) {
	policy := testCatalogPinnedPolicy(t, testChutesCountedModels()...)
	job := newTestCatalogTeeJob(t, policy, nil)
	public := &testChutesPublic{models: testChutesCountedList()}
	provider := newTestChutesCounted(t, public, policy, job.log, nil)
	for _, tc := range []struct {
		name      string
		instances string
		short     bool
	}{
		{name: "two instances", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": 2}, {"test_chute": "chute-lease", "test_active": 4}]}`},
		{name: "one instance", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": 1}, {"test_chute": "chute-lease", "test_active": 4}]}`, short: true},
		{name: "no count", instances: `not a count`, short: true},
		{name: "two instances again", instances: `{"test_chutes": [{"test_chute": "chute-harbor", "test_active": 2}, {"test_chute": "chute-lease", "test_active": 4}]}`},
	} {
		public.instances = tc.instances
		catalog, err := provider.Catalog(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		job.run(testCatalogCheckedRead(t, ComputeProviderIdChutes, catalog.Models...))
		answer := job.store.newest(t).Answer
		harbor := testCatalogModel(answer, string(ComputeProviderIdChutes), "harbor-27b-tee")
		lease := testCatalogModel(answer, string(ComputeProviderIdChutes), "lease-5-tee")
		if harbor == nil || lease == nil || harbor.GetProviderModelId() != "chute-harbor" {
			t.Fatalf("%s: the catalog lists %v", tc.name, answer.GetModels())
		}
		want, paging := testCatalogOk, 0.0
		if tc.short {
			want, paging = testCatalogFewInstances, 1
		}
		if harbor.GetUnavailable() != want || lease.GetUnavailable() != testCatalogOk {
			t.Fatalf("%s: the models are marked %s and %s", tc.name, harbor.GetUnavailable(), lease.GetUnavailable())
		}
		if got := job.metrics.Value(computeCatalogUnavailableMetric, string(ComputeProviderIdChutes)); got != paging {
			t.Fatalf("%s: the page's gauge reads %v", tc.name, got)
		}
		job.clock.Advance(time.Hour)
	}
}
