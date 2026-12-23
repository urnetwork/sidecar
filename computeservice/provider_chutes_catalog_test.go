// Chutes' catalog read (provider_chutes_catalog.go) over synthetic answers in the members the reading of 2026-11-23
// records. The names it does not record are the test's own, so nothing here says what Chutes calls them.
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
	"github.com/urnetwork/sidecar/sidecartest"
)

// The names these tests confirm for their own answers.
func testChutesCatalogNames() ComputeChutesCatalogNames {
	return ComputeChutesCatalogNames{
		ChuteId: "test_chute", InputPrice: "test_price.in", OutputPrice: "test_price.out", CachedInputPrice: "test_price.cached",
		Chutes: "test_chutes", CountChuteId: "test_chute", InstanceCount: "test_active",
	}
}

// Two confidential models and a standard one.
const testChutesModelList = `{"object": "list", "data": [
	{"id": "Qwen/Harbor-27B-TEE", "confidential_compute": true, "context_length": 262144, "max_output_length": 65536,
		"supported_features": ["json_mode", "tools", "structured_outputs", "reasoning"], "test_chute": "chute-harbor",
		"test_price": {"in": 0.039, "out": 1.25, "cached": "0.0039"}},
	{"id": "zai-org/Lease-5-TEE", "confidential_compute": true, "context_length": 202752, "max_output_length": 999999,
		"supported_features": ["json_mode"], "test_chute": "chute-lease", "test_price": {"in": 0.9, "out": 2.9}},
	{"id": "zai-org/Lease-5-Fast", "confidential_compute": false, "test_price": null}
]}`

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
	defaults := DefaultComputeChutesCatalogSettings()
	bodies := map[string]string{defaults.ModelsUrl: self.models, defaults.InstancesUrl: self.instances}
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

// An adapter over public whose key nobody may read.
func newTestChutesCatalog(t *testing.T, public *testChutesPublic, log sidecar.Logger, change func(settings *ComputeChutesCatalogSettings)) *chutesProvider {
	t.Helper()
	settings := DefaultComputeChutesProviderSettings()
	settings.Tee = testChutesTeeSettings()
	settings.Catalog.Names = testChutesCatalogNames()
	if change != nil {
		change(settings.Catalog)
	}
	provider, err := newChutesProvider(&ComputeProviderArgs{
		Id: ComputeProviderIdChutes, Settings: DefaultComputeProviderSettings(),
		Policy: func() *sidecar.ComputePolicy { return nil },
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

// Until a capture confirms every name, the read refuses, says which name is missing and asks Chutes for nothing.
func TestComputeChutesCatalogWaitsForACapture(t *testing.T) {
	for _, clear := range []func(names *ComputeChutesCatalogNames){
		func(names *ComputeChutesCatalogNames) { *names = DefaultComputeChutesCatalogSettings().Names },
		func(names *ComputeChutesCatalogNames) { names.ChuteId = "" },
		func(names *ComputeChutesCatalogNames) { names.InputPrice = "" },
		func(names *ComputeChutesCatalogNames) { names.OutputPrice = "" },
		func(names *ComputeChutesCatalogNames) { names.CachedInputPrice = "" },
		func(names *ComputeChutesCatalogNames) { names.Chutes = "" },
		func(names *ComputeChutesCatalogNames) { names.CountChuteId = "" },
		func(names *ComputeChutesCatalogNames) { names.InstanceCount = "" },
	} {
		public := &testChutesPublic{models: testChutesModelList, instances: `{"test_chutes": []}`}
		provider := newTestChutesCatalog(t, public, nil, func(settings *ComputeChutesCatalogSettings) { clear(&settings.Names) })
		catalog, err := provider.Catalog(context.Background())
		if catalog != nil || !errors.Is(err, errComputeChutesProvider) || !errors.Is(err, errComputeChutesCatalogUnconfirmed) || len(public.requests) != 0 {
			t.Fatalf("an unconfirmed name read %+v over %d requests: %v", catalog, len(public.requests), err)
		}
	}
}

// The confidential models are listed by chute_id at the list's dollars, each with its count of active instances, and
// the standard one is not. Both answers are read with no key.
func TestComputeChutesCatalogListsConfidentialModels(t *testing.T) {
	public := &testChutesPublic{models: testChutesModelList, instances: `{"test_chutes": [
		{"test_chute": "chute-harbor", "test_active": 65}, {"test_chute": "chute-lease", "test_active": 1}, {"test_chute": "chute-other", "test_active": 9}]}`}
	provider := newTestChutesCatalog(t, public, nil, func(settings *ComputeChutesCatalogSettings) {
		settings.ReasoningEfforts = []sidecar.InferEffort{sidecar.InferEffortHigh, sidecar.InferEffortLow}
	})
	catalog, err := provider.Catalog(context.Background())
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
	if harbor.ModelId != "chute-harbor" || harbor.Name != "Qwen/Harbor-27B-TEE" || harbor.Label != sidecar.ComputeLabelAp || !harbor.ServingCodeUnmeasured ||
		harbor.ContextWindow != 262144 || harbor.MaxOutput != 65536 || !harbor.Tools || !harbor.StructuredOutput ||
		!slices.Equal(harbor.Efforts, []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortLow, sidecar.InferEffortHigh}) ||
		harbor.InputNanoGammaPerMillion != 39_000_000 || harbor.OutputNanoGammaPerMillion != 1_250_000_000 || harbor.CachedInputNanoGammaPerMillion != 3_900_000 ||
		!harbor.CapacityKnown || harbor.Capacity != 65 {
		t.Fatalf("the first model reads %+v", harbor)
	}
	// no cached price is input's, no stated bound is the window's, and no reasoning is off alone
	if lease.ModelId != "chute-lease" || lease.CachedInputNanoGammaPerMillion != 900_000_000 || lease.MaxOutput != 202752 ||
		lease.Tools || lease.StructuredOutput || !slices.Equal(lease.Efforts, []sidecar.InferEffort{sidecar.InferEffortOff}) ||
		!lease.CapacityKnown || lease.Capacity != 1 {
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
	defaults := DefaultComputeChutesCatalogSettings()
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
		public := &testChutesPublic{models: testChutesModelList, instances: tc.instances}
		if tc.status != 0 {
			public.statuses = map[string]int{defaults.InstancesUrl: tc.status}
		}
		catalog, err := newTestChutesCatalog(t, public, sidecar.NewNoopLogger(), nil).Catalog(context.Background())
		if err != nil || len(catalog.Models) != 2 {
			t.Fatalf("%s: the prices did not read: %v", tc.name, err)
		}
		if harbor := catalog.Models[0]; harbor.CapacityKnown != tc.whole || harbor.Capacity != tc.harbor {
			t.Fatalf("%s: the count reads %d, known %t", tc.name, harbor.Capacity, harbor.CapacityKnown)
		}
	}
	// the answer may be the list itself
	public := &testChutesPublic{models: testChutesModelList, instances: `[{"test_chute": "chute-harbor", "test_active": 3}]`}
	catalog, err := newTestChutesCatalog(t, public, nil, func(settings *ComputeChutesCatalogSettings) { settings.Names.Chutes = computeChutesWholeAnswer }).Catalog(context.Background())
	if err != nil || !catalog.Models[0].CapacityKnown || catalog.Models[0].Capacity != 3 {
		t.Fatalf("a list alone does not count: %v", err)
	}
}

// A list that is not whole is refused whole, so the hour keeps the last one: a model never leaves the catalog, or
// changes its price, for a fault of the answer.
func TestComputeChutesCatalogRefusesABrokenList(t *testing.T) {
	entry := func(change string, to string) string {
		changed := strings.Replace(testChutesModelList, change, to, 1)
		if changed == testChutesModelList {
			t.Fatalf("the list holds no %s", change)
		}
		return changed
	}
	defaults := DefaultComputeChutesCatalogSettings()
	for name, models := range map[string]string{
		"no JSON":             `<html>`,
		"no list":             `{"object": "list"}`,
		"a model with no id":  entry(`"id": "Qwen/Harbor-27B-TEE", `, ``),
		"no chute":            entry(`"test_chute": "chute-harbor"`, `"test_chute": null`),
		"a chute not a word":  entry(`"test_chute": "chute-harbor"`, `"test_chute": 7`),
		"no window":           entry(`"context_length": 262144`, `"context_length": 0`),
		"no input price":      entry(`"in": 0.039, `, ``),
		"no output price":     entry(`"out": 1.25, `, ``),
		"a negative price":    entry(`0.039`, `-0.039`),
		"an exponent":         entry(`0.039`, `3.9e-2`),
		"a cached word":       entry(`"0.0039"`, `"free"`),
		"past the byte bound": testChutesModelList + strings.Repeat(" ", 4096),
	} {
		public := &testChutesPublic{models: models, instances: `{"test_chutes": []}`}
		catalog, err := newTestChutesCatalog(t, public, nil, func(settings *ComputeChutesCatalogSettings) {
			settings.AnswerMaxByteCount = 4096
		}).Catalog(context.Background())
		if catalog != nil || !errors.Is(err, errComputeChutesProvider) {
			t.Errorf("%s: read %+v: %v", name, catalog, err)
		}
	}
	public := &testChutesPublic{models: testChutesModelList, statuses: map[string]int{defaults.ModelsUrl: http.StatusFound}}
	if catalog, err := newTestChutesCatalog(t, public, nil, nil).Catalog(context.Background()); catalog != nil || err == nil || len(public.requests) != 1 {
		t.Errorf("a redirect read %+v over %d requests: %v", catalog, len(public.requests), err)
	}
}

// The defaults validate; an address that is not https, a bound that is not positive and an effort none of §6.3's do not.
func TestComputeChutesCatalogSettingsValidate(t *testing.T) {
	if err := DefaultComputeChutesCatalogSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	var none *ComputeChutesCatalogSettings
	if none.Validate() == nil {
		t.Error("no settings validate")
	}
	for i, change := range []func(settings *ComputeChutesCatalogSettings){
		func(settings *ComputeChutesCatalogSettings) { settings.ModelsUrl = "http://llm.chutes.test/v1/models" },
		func(settings *ComputeChutesCatalogSettings) { settings.InstancesUrl = "" },
		func(settings *ComputeChutesCatalogSettings) { settings.InstancesUrl = "https://key@api.chutes.test/" },
		func(settings *ComputeChutesCatalogSettings) { settings.GammaNanoUsd = 0 },
		func(settings *ComputeChutesCatalogSettings) { settings.AnswerMaxByteCount = 0 },
		func(settings *ComputeChutesCatalogSettings) { settings.ReadTimeout = 0 },
		func(settings *ComputeChutesCatalogSettings) {
			settings.ReasoningEfforts = []sidecar.InferEffort{"turbo"}
		},
	} {
		settings := DefaultComputeChutesCatalogSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Errorf("change %d validates", i)
		}
	}
}

// E7 from Chutes' own answers (§4.3): the hour its count finds one active instance of a model, that model alone is
// marked and the page's gauge rises; an hour without a count keeps the mark, and two instances take it away.
func TestCatalogChutesReadMarksAModelShortOfInstances(t *testing.T) {
	policy := testCatalogPinnedPolicy(t,
		&sidecar.ComputePolicyModel{Model: "harbor-27b-tee", ProviderModelId: "chute-harbor"},
		&sidecar.ComputePolicyModel{Model: "lease-5-tee", ProviderModelId: "chute-lease"})
	job := newTestCatalogTeeJob(t, policy, nil)
	public := &testChutesPublic{models: testChutesModelList}
	provider := newTestChutesCatalog(t, public, job.log, nil)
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
