package computeservice

// The price list read live (DESIGN-COMPUTE §48.12 as entry 23 amends it on 2026-12-16; D-TIER-24, D-TIER-34, D-TIER-35;
// TIER-20's catalog legs): the hourly job reads a test Chutes catalog holding §48.12's 16 private models of 2026-12-16
// and Cathedral's rooms, publishes a version, and the source lists it with the frontier comparison card drawn from it;
// a provider's raised price reaches the list within the day's rebuild, never below its cost meanwhile. §48.12's table
// is this file's fixture, never the code's data.

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One of §48.12's private models: the test catalog's id for it, and its listed prices per 10 million tokens in dollars.
type testPriceListSourceRow struct {
	id        string
	input     float64
	cached    float64
	blended   float64
	output    float64
	community bool
}

// §48.12's 16 models in the table's order, by blended input. The ids are the test catalog's: the design names models,
// not ids.
func testPriceListSourceRows() []*testPriceListSourceRow {
	return []*testPriceListSourceRow{
		{id: "Qwen/Qwen4-35B-A3B-TEE", input: 0.35, cached: 0.02, blended: 0.06, output: 2.10},
		{id: "google/gemma-4-26B-A4B-TEE", input: 0.39, cached: 0.11, blended: 0.14, output: 1.41},
		{id: "inkling/Inkling-2-Mini-TEE", input: 0.29, cached: 0.14, blended: 0.16, output: 1.16},
		{id: "Qwen/Qwen3.8-27B-TEE", input: 0.72, cached: 0.20, blended: 0.26, output: 15.00},
		{id: "orcarouter/Qwen3.8-27B-Uncensored", input: 0.72, cached: 0.36, blended: 0.40, output: 18.00, community: true},
		{id: "Qwen/Qwen3.5-27B-TEE", input: 2.16, cached: 0.54, blended: 0.71, output: 18.00},
		{id: "google/gemma-4-31B-turbo-TEE", input: 1.44, cached: 0.85, blended: 0.91, output: 4.44},
		{id: "deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE", input: 4.20, cached: 0.59, blended: 0.96, output: 16.80},
		{id: "dealignai/DeepSeek-V4.1-Flash-1017-UNCENSORED", input: 4.20, cached: 0.59, blended: 0.96, output: 16.80, community: true},
		{id: "dealignai/GLM-5.3-Flash-UNCENSORED", input: 1.98, cached: 0.92, blended: 1.03, output: 6.60, community: true},
		{id: "Qwen/Qwen3.6-27B-TEE", input: 2.99, cached: 1.14, blended: 1.33, output: 29.16},
		{id: "amazon/Ergo-TEE", input: 10.20, cached: 0.35, blended: 1.34, output: 31.80},
		{id: "coder3101/gemma-4-31B-it-heretic", input: 4.80, cached: 2.40, blended: 2.64, output: 14.40, community: true},
		{id: "zai-org/GLM-5.2-TEE", input: 15.00, cached: 1.50, blended: 2.85, output: 47.40},
		{id: "zai-org/GLM-5.1-TEE", input: 11.28, cached: 2.05, blended: 2.98, output: 35.40},
		{id: "moonshotai/Kimi-K3-TEE", input: 22.20, cached: 1.69, blended: 3.75, output: 114.00},
	}
}

// Dollars in nano-USD.
func testPriceListSourceUsd(dollars float64) int64 {
	return int64(math.Round(dollars * 1e9))
}

// The provider's price a million that the markup and its rounding make the listed price per 10 million: the largest
// whose 1.20 rounds up to it.
func testPriceListSourceProviderPrice(listedPer10m float64) int64 {
	retailPerMillion := testPriceListSourceUsd(listedPer10m) / 10
	return retailPerMillion * 5 / 6
}

// Chutes' test catalog of rows, each a TEE model offered under AP with its serving code unmeasured, at the provider
// prices that list at the table's; changed by change, where given, before it is checked.
func testPriceListSourceChutesRead(t *testing.T, rows []*testPriceListSourceRow, change func(*ComputeProviderModel)) *computeProviderCatalogRead {
	t.Helper()
	models := []*ComputeProviderModel{}
	for _, row := range rows {
		providerModel := testCatalogProviderModel(row.id, sidecar.ComputeLabelAp, testPriceListSourceProviderPrice(row.input),
			testPriceListSourceProviderPrice(row.output), testPriceListSourceProviderPrice(row.cached))
		providerModel.ServingCodeUnmeasured = true
		if change != nil {
			change(providerModel)
		}
		models = append(models, providerModel)
	}
	return testCatalogCheckedRead(t, ComputeProviderIdChutes, models...)
}

// The model parts §6.3's normalization gives rows' ids, by id, which the test policy pins.
func testPriceListSourceParts(t *testing.T, rows []*testPriceListSourceRow) map[string]string {
	t.Helper()
	ids := []*sidecar.InferProviderModel{}
	for _, row := range rows {
		ids = append(ids, &sidecar.InferProviderModel{Id: row.id, Label: sidecar.ComputeLabelAp})
	}
	normalized, err := sidecar.InferNormalizeModelId(string(ComputeProviderIdChutes), ids, sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string]string{}
	for i, result := range normalized {
		if result.Refused != "" || result.Collides {
			t.Fatalf("%s does not name a model: %+v", rows[i].id, result)
		}
		parts[rows[i].id] = result.Model
	}
	return parts
}

// A verified policy pinning the rows under Chutes, with optional signed measurements for the first model.
func testPriceListSourcePolicy(t *testing.T, at time.Time, rows []*testPriceListSourceRow, parts map[string]string, bench ...sidecar.InferBenchCache) *sidecar.ComputePolicy {
	t.Helper()
	return testCatalogVerifiedTeePolicy(t, at, func(_ *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		provider.Id = string(ComputeProviderIdChutes)
		provider.Models = []*sidecar.ComputePolicyModel{}
		for _, row := range rows {
			provider.Models = append(provider.Models, &sidecar.ComputePolicyModel{Model: parts[row.id], ProviderModelId: row.id, CommunityBuild: row.community})
		}
		if len(bench) > 0 {
			provider.Models[0].BenchCache = bench
		}
	})
}

// Cathedral's rooms as its adapter offers them at its guide's prices, and a dearer seller of cpu-2 and a GPU machine.
func testPriceListSourceEnclaveReads(t *testing.T) []*computeProviderCatalogRead {
	t.Helper()
	cathedral := &CathedralEnclaveProvider{settings: DefaultCathedralEnclaveProviderSettings()}
	cathedralCatalog, err := cathedral.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := computeProviderCheckCatalog(ComputeProviderIdCathedral, cathedralCatalog, DefaultComputeProviderSettings()); err != nil {
		t.Fatal(err)
	}
	gib := int64(1024 * 1024 * 1024)
	reference := &ComputeProviderCatalog{Provider: ComputeProviderIdReference, GammaNanoUsd: 1_000_000_000, Shapes: []*ComputeProviderShape{
		{ShapeId: "cpu-2", Label: sidecar.ComputeLabelAp, VcpuCount: 2, MemoryByteCount: 8 * gib, DiskByteCount: 64 * gib, HourNanoGamma: 90_000_000},
		{ShapeId: "gpu-1", Label: sidecar.ComputeLabelAp, VcpuCount: 32, MemoryByteCount: 256 * gib, DiskByteCount: 512 * gib,
			GpuModel: "H200", GpuCount: 1, HourNanoGamma: 3_000_000_000},
	}}
	if err := computeProviderCheckCatalog(ComputeProviderIdReference, reference, DefaultComputeProviderSettings()); err != nil {
		t.Fatal(err)
	}
	return []*computeProviderCatalogRead{
		{Provider: ComputeProviderIdCathedral, Catalog: cathedralCatalog},
		{Provider: ComputeProviderIdReference, Catalog: reference},
	}
}

// A source over job's store, whose shapes are the job's current reads as the hourly read stores them.
func testPriceListSourceOver(t *testing.T, job *testCatalogJob, policy func() *sidecar.ComputePolicy) *ComputePriceListSource {
	t.Helper()
	maxAge := DefaultComputePriceListSourceSettings().ShapeReadMaxAge
	source, err := NewComputePriceListSource(&ComputePriceListSourceArgs{
		Policy:         policy,
		TeeEligibility: testCatalogTeeGatesPass,
		Clock:          job.clock,
		testStore:      job.store,
		testShapes: func(ctx context.Context, now time.Time) ([]*model.ComputePriceListShapeOffer, error) {
			job.readsLock.Lock()
			defer job.readsLock.Unlock()
			offers := []*model.ComputePriceListShapeOffer{}
			for _, read := range job.reads {
				if kind, _ := ComputeProviderKindOf(read.Provider); kind != ComputeProviderKindEnclave || read.Catalog == nil {
					continue
				}
				offers = append(offers, computePriceListReadOffers(computeProviderPriceReads(read.Catalog, now), now.Add(-maxAge))...)
			}
			return offers, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

// The listed model whose provider id is id, or nil.
func testPriceListSourceModel(list *model.ComputePriceList, id string) *model.ComputePriceListModel {
	for _, listed := range list.Models {
		if listed.ProviderModelId == id {
			return listed
		}
	}
	return nil
}

// TIER-20's catalog legs: the list read from the published version holds all 16 private models by blended input in
// §48.12's order, the four community builds marked, each blended at 90% projected with its raw prices beside it;
// Cathedral's rooms at the cheapest offer per day and about a month, the dearer seller and the GPU machine left out and
// no shape invented; a web search at 0.012. Kimi K3's raised output price leaves the list at the next hour, since its
// cost passed its price, and returns at the raised price with the day's rebuild, while the version a call was admitted
// under keeps the earlier price.
func TestComputePriceListFollowsTheProvidersPrices(t *testing.T) {
	rows := testPriceListSourceRows()
	parts := testPriceListSourceParts(t, rows)
	at := sidecartest.DefaultClockStart()
	policy := testPriceListSourcePolicy(t, at, rows, parts)
	readPolicy := func() *sidecar.ComputePolicy { return policy }
	job := newTestCatalogTeeJob(t, policy, computeCatalogSections)
	job.job.args.Policy = func() *sidecar.ComputePolicy { return readPolicy() }
	source := testPriceListSourceOver(t, job, func() *sidecar.ComputePolicy { return readPolicy() })
	enclaveReads := testPriceListSourceEnclaveReads(t)

	job.run(append([]*computeProviderCatalogRead{testPriceListSourceChutesRead(t, rows, nil)}, enclaveReads...)...)
	list, err := source.PriceList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if list.CatalogVersion != 1 || list.TokenCount != 10_000_000 || list.SearchNanoUsd != 12_000_000 {
		t.Fatalf("the list's header: version %d, tokens %d, search %d", list.CatalogVersion, list.TokenCount, list.SearchNanoUsd)
	}
	if len(list.Models) != len(rows) {
		t.Fatalf("%d models listed, want all %d", len(list.Models), len(rows))
	}
	communityCount := 0
	for i, row := range rows {
		listed := list.Models[i]
		if listed.Provider != string(ComputeProviderIdChutes) || listed.ProviderModelId != row.id || listed.Model != parts[row.id] {
			t.Errorf("row %d is %s, want %s", i, listed.ProviderModelId, row.id)
			continue
		}
		if listed.InputNanoUsd != testPriceListSourceUsd(row.input) || listed.CachedNanoUsd != testPriceListSourceUsd(row.cached) ||
			listed.BlendedInputNanoUsd != testPriceListSourceUsd(row.blended) || listed.OutputNanoUsd != testPriceListSourceUsd(row.output) {
			t.Errorf("%s: %d %d %d %d, want %.2f %.2f %.2f %.2f", row.id, listed.InputNanoUsd, listed.CachedNanoUsd,
				listed.BlendedInputNanoUsd, listed.OutputNanoUsd, row.input, row.cached, row.blended, row.output)
		}
		if listed.CacheUseBasisPoints != 9_000 || listed.CacheUseMeasured || listed.CommunityBuild != row.community {
			t.Errorf("%s: cache use %d measured %t community %t", row.id, listed.CacheUseBasisPoints, listed.CacheUseMeasured, listed.CommunityBuild)
		}
		if listed.CommunityBuild {
			communityCount += 1
		}
	}
	if communityCount != 4 {
		t.Errorf("%d community builds marked, want 4", communityCount)
	}

	// the frontier comparison card rides in the list, drawn from the same published version and community marks with
	// the release's data file (D-TIER-36): Gemma 4 beside each lab's smallest, then §48.12's two rows at the listed prices
	card := list.FrontierComparison
	if card == nil || card.Local == nil || card.Local.Name != "Gemma 4" || len(card.Rows) != 2 ||
		card.CatalogReadDate != at.UTC().Format("2006-01-02") {
		t.Fatalf("the list's card: %+v", card)
	}
	for i, want := range []struct {
		model     string
		goodFor   string
		multiples []int64
	}{
		{parts["deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE"], "product_development,it_operations,document_processing", []int64{65, 16, 24, 66}},
		{parts["Qwen/Qwen4-35B-A3B-TEE"], "support_center_triage,data_tagging_routing,sales_operations", []int64{34, 34, 260, 1_090}},
	} {
		row := card.Rows[i]
		multiples := []int64{}
		for _, cell := range row.Cells {
			if cell.Direction != model.ComputeFrontierDirectionLess {
				t.Errorf("%s beside %s: %s", row.Name, cell.Model, cell.Direction)
			}
			multiples = append(multiples, cell.MultipleTenths)
		}
		if row.Provider != string(ComputeProviderIdChutes) || row.Model != want.model || strings.Join(row.GoodFor, ",") != want.goodFor ||
			!slices.Equal(multiples, want.multiples) {
			t.Errorf("card row %d: %s %s, good for %v, multiples %v", i, row.Provider, row.Model, row.GoodFor, multiples)
		}
	}
	if len(card.Caveats) != 3 {
		t.Errorf("%d caveats", len(card.Caveats))
	}

	// Cathedral's rooms, each at its guide's price times 1.20 rounded up to $0.001 an hour; nothing else
	templates := DefaultCathedralEnclaveProviderSettings().Templates
	if len(list.Enclaves) != len(templates) {
		t.Fatalf("%d enclave rows, want Cathedral's %d rooms alone: %+v", len(list.Enclaves), len(templates), list.Enclaves)
	}
	for _, template := range templates {
		index := slices.IndexFunc(list.Enclaves, func(enclave *model.ComputePriceListEnclave) bool { return enclave.ShapeId == template.ShapeId })
		if index < 0 {
			t.Errorf("%s is not listed", template.ShapeId)
			continue
		}
		hour, err := model.ComputeRetailPrice(model.DefaultComputeLedgerSettings(), model.ComputePriceClassHour, template.HourNanoUsd)
		if err != nil {
			t.Fatal(err)
		}
		enclave := list.Enclaves[index]
		if enclave.Provider != string(ComputeProviderIdCathedral) || enclave.HourNanoUsd != hour || enclave.DayNanoUsd != 24*hour ||
			enclave.MonthNanoUsd != 730*hour {
			t.Errorf("%s: %+v at an hour of %d", template.ShapeId, enclave, hour)
		}
	}
	// cpu-2 on Cathedral's 4/8 room: 0.576 a day, 17.52 about a month
	if index := slices.IndexFunc(list.Enclaves, func(enclave *model.ComputePriceListEnclave) bool { return enclave.ShapeId == "cpu-2" }); index < 0 ||
		list.Enclaves[index].DayNanoUsd != 576_000_000 || list.Enclaves[index].MonthNanoUsd != 17_520_000_000 {
		t.Errorf("cpu-2's row: %+v", list.Enclaves)
	}

	// the provider raises Kimi K3's output price: its cost passes its price, so the next hour's prune takes it out
	raised := func(providerModel *ComputeProviderModel) {
		if providerModel.ModelId == "moonshotai/Kimi-K3-TEE" {
			providerModel.OutputNanoGammaPerMillion *= 2
		}
	}
	job.clock.Advance(time.Hour)
	job.run(append([]*computeProviderCatalogRead{testPriceListSourceChutesRead(t, rows, raised)}, enclaveReads...)...)
	list, err = source.PriceList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if list.CatalogVersion != 2 || len(list.Models) != len(rows)-1 || testPriceListSourceModel(list, "moonshotai/Kimi-K3-TEE") != nil {
		t.Fatalf("version %d lists %d models, Kimi K3 among them: below its raised cost", list.CatalogVersion, len(list.Models))
	}
	versions, err := job.store.Newest(context.Background(), 2)
	if err != nil || len(versions) != 2 {
		t.Fatal(err)
	}
	if admitted := testCatalogModel(versions[1].Answer, string(ComputeProviderIdChutes), parts["moonshotai/Kimi-K3-TEE"]); admitted == nil ||
		admitted.GetOutputNanoUsdPerMillion() != testPriceListSourceUsd(114.00)/10 {
		t.Errorf("the version a call was admitted under lost Kimi K3's earlier price")
	}

	// a day after the pruned version, the rebuild lists it at the raised price, under the then current policy
	job.clock.Advance(24 * time.Hour)
	policy = testPriceListSourcePolicy(t, job.clock.Now(), rows, parts)
	job.run(append([]*computeProviderCatalogRead{testPriceListSourceChutesRead(t, rows, raised)}, enclaveReads...)...)
	list, err = source.PriceList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	kimi := testPriceListSourceModel(list, "moonshotai/Kimi-K3-TEE")
	if list.CatalogVersion != 3 || len(list.Models) != len(rows) || kimi == nil {
		t.Fatalf("version %d lists %d models after the day's rebuild", list.CatalogVersion, len(list.Models))
	}
	if kimi.OutputNanoUsd != testPriceListSourceUsd(228.00) || kimi.BlendedInputNanoUsd != testPriceListSourceUsd(3.75) ||
		list.Models[len(list.Models)-1] != kimi {
		t.Errorf("Kimi K3 after the rebuild: %+v", kimi)
	}
}

// Without a verified policy the list names no private model, as the catalog route serves none, while the enclaves and
// search still read; with no version published it refuses.
func TestComputePriceListFailsClosedWithoutPolicyOrVersion(t *testing.T) {
	rows := testPriceListSourceRows()
	parts := testPriceListSourceParts(t, rows)
	at := sidecartest.DefaultClockStart()
	job := newTestCatalogTeeJob(t, testPriceListSourcePolicy(t, at, rows, parts), computeCatalogSections)

	empty := testPriceListSourceOver(t, job, nil)
	if _, err := empty.PriceList(context.Background()); !errors.Is(err, model.ErrComputePriceList) {
		t.Fatalf("no version: %v", err)
	}

	job.run(append([]*computeProviderCatalogRead{testPriceListSourceChutesRead(t, rows, nil)}, testPriceListSourceEnclaveReads(t)...)...)
	list, err := empty.PriceList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Models) != 0 || len(list.Enclaves) == 0 || list.SearchNanoUsd != 12_000_000 {
		t.Errorf("with no policy: %d models, %d enclaves, search %d", len(list.Models), len(list.Enclaves), list.SearchNanoUsd)
	}
}

// A stored provider's offers: each shape's newest read at or after the window's start, its gamma turned into nano-USD,
// a GPU machine marked, models and older reads left out.
func TestComputePriceListReadOffersTakeTheNewestRead(t *testing.T) {
	now := sidecartest.DefaultClockStart()
	since := now.Add(-25 * time.Hour)
	read := func(item ComputeProviderPriceItem, id string, at time.Time, hourNanoGamma int64) *ComputeProviderPriceRead {
		return &ComputeProviderPriceRead{Provider: ComputeProviderIdHippius, Item: item, ItemId: id, ReadTime: at,
			GammaNanoUsd: 1_050_000_000, HourNanoGamma: hourNanoGamma}
	}
	offers := computePriceListReadOffers([]*ComputeProviderPriceRead{
		read(ComputeProviderPriceItemShape, "cpu-2", now.Add(-2*time.Hour), 20_000_000),
		read(ComputeProviderPriceItemShape, "cpu-2", now.Add(-time.Hour), 30_000_000),
		read(ComputeProviderPriceItemShape, "cpu-4", now.Add(-26*time.Hour), 40_000_000),
		read(ComputeProviderPriceItemShape, "gpu-1", now.Add(-time.Hour), 2_000_000_000),
		read(ComputeProviderPriceItemModel, "a-model", now.Add(-time.Hour), 0),
		nil,
	}, since)
	if len(offers) != 2 {
		t.Fatalf("%d offers: %+v", len(offers), offers)
	}
	// 30,000,000 nano-gamma at $1.05 a gamma is 31,500,000 nano-USD
	if offers[0].ShapeId != "cpu-2" || offers[0].Provider != string(ComputeProviderIdHippius) || offers[0].HourNanoUsd != 31_500_000 || offers[0].Gpu {
		t.Errorf("cpu-2: %+v", offers[0])
	}
	if offers[1].ShapeId != "gpu-1" || !offers[1].Gpu {
		t.Errorf("gpu-1: %+v", offers[1])
	}
}

// A list offers no machine whose newest read says that its seller has none left, and offers it again once a read has some.
func TestComputePriceListLeavesOutSoldOutMachines(t *testing.T) {
	now := sidecartest.DefaultClockStart()
	read := func(id string, age time.Duration, known bool, capacity int64) *ComputeProviderPriceRead {
		return &ComputeProviderPriceRead{Provider: ComputeProviderIdCathedral, Item: ComputeProviderPriceItemShape, ItemId: id, ReadTime: now.Add(-age),
			GammaNanoUsd: 1_000_000_000, HourNanoGamma: 1_000_000, Capacity: capacity, CapacityKnown: known}
	}
	reads := []*ComputeProviderPriceRead{
		read("sold-out", 2*time.Hour, true, 3), read("sold-out", time.Hour, true, 0),
		read("again", 2*time.Hour, true, 0), read("again", time.Hour, true, 1),
		read("unknown", time.Hour, false, 0),
		{Provider: ComputeProviderIdCathedral, Item: ComputeProviderPriceItemModel, ItemId: "sold-out", ReadTime: now, CapacityKnown: true},
		nil,
	}
	listed := map[string]bool{}
	for _, offer := range computePriceListReadOffers(computePriceListWithRoom(reads), now.Add(-25*time.Hour)) {
		listed[offer.ShapeId] = true
	}
	if len(listed) != 2 || !listed["again"] || !listed["unknown"] {
		t.Errorf("listed %v", listed)
	}
	if len(computePriceListWithRoom(reads)) != len(reads)-2 {
		t.Error("a model's read or an unreadable one went with the machine's")
	}
	if renewal := computePriceListReadOffers(reads, now.Add(-25*time.Hour)); len(renewal) != 3 {
		t.Errorf("a renewal reads %d machines", len(renewal))
	}
}

// The plans, credits, pay as you go and storage the source lists are the broker settings' ledger's, the one the
// charges and grants use: §48.12's $14.99, $29.99 and $99.99 with 5, 15 and 70 credits and storage at 0.05 by default,
// and a deployment's changed figures where its ledger changes them; a ledger whose plans cannot be shown refuses the
// list rather than show a plan wrong.
func TestComputePriceListPlansFollowTheBrokersLedger(t *testing.T) {
	store := &fakeComputeCatalogStore{versions: []*ComputeCatalogVersion{
		{Version: 1, PublishedTime: sidecartest.DefaultClockStart(), Answer: &protocol.InferCatalogAnswer{Version: 1}},
	}}
	shapes := func(ctx context.Context, now time.Time) ([]*model.ComputePriceListShapeOffer, error) { return nil, nil }
	listOver := func(settings *ComputeBrokerSettings) (*model.ComputePriceList, error) {
		source, err := NewComputePriceListSource(&ComputePriceListSourceArgs{Settings: settings, testStore: store, testShapes: shapes})
		if err != nil {
			t.Fatal(err)
		}
		return source.PriceList(context.Background())
	}

	list, err := listOver(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Plans) != 3 || list.Plans[0].Tier != "mini" || list.Plans[0].MonthNanoUsd != testPriceListSourceUsd(14.99) ||
		list.Plans[1].Tier != "pro" || list.Plans[1].ComputeCredits != 15 || list.Plans[2].Tier != "ultra" ||
		list.Plans[2].MonthNanoUsd != testPriceListSourceUsd(99.99) || list.Plans[2].ComputeCredits != 70 {
		t.Errorf("the default plans: %+v %+v %+v", list.Plans[0], list.Plans[1], list.Plans[2])
	}
	if list.StorageGbMonthNanoUsd != testPriceListSourceUsd(0.05) || list.Credits == nil ||
		list.Credits.CardMaxNanoUsd != testPriceListSourceUsd(500) || list.Paygo == nil || list.Paygo.CapNanoUsd != testPriceListSourceUsd(200) {
		t.Errorf("storage %d, credits %+v, pay as you go %+v", list.StorageGbMonthNanoUsd, list.Credits, list.Paygo)
	}

	settings := DefaultComputeBrokerSettings()
	settings.Ledger.TierPlans[1].PriceNanoUsd = testPriceListSourceUsd(34.99)
	settings.Ledger.TierPlans[1].ComputeCredits = 20
	settings.Ledger.StorageGbMonthNanoUsd = testPriceListSourceUsd(0.06)
	list, err = listOver(settings)
	if err != nil {
		t.Fatal(err)
	}
	if list.Plans[1].Tier != "pro" || list.Plans[1].MonthNanoUsd != testPriceListSourceUsd(34.99) || list.Plans[1].ComputeCredits != 20 ||
		list.StorageGbMonthNanoUsd != testPriceListSourceUsd(0.06) {
		t.Errorf("a deployment's ledger: %+v, storage %d", list.Plans[1], list.StorageGbMonthNanoUsd)
	}

	settings = DefaultComputeBrokerSettings()
	settings.Ledger.TierPlans = nil
	if _, err := listOver(settings); !errors.Is(err, model.ErrComputePriceList) {
		t.Errorf("a ledger with no tier: %v", err)
	}
}

// A source refuses settings that cannot read and a missing database where it reads one.
func TestComputePriceListSourceRefusals(t *testing.T) {
	store := &fakeComputeCatalogStore{}
	shapes := func(ctx context.Context, now time.Time) ([]*model.ComputePriceListShapeOffer, error) { return nil, nil }
	for label, args := range map[string]*ComputePriceListSourceArgs{
		"no args":       nil,
		"no database":   {},
		"no registry":   {testStore: store},
		"no shape age":  {testStore: store, testShapes: shapes, SourceSettings: &ComputePriceListSourceSettings{}},
		"a broken list": {testStore: store, testShapes: shapes, SourceSettings: &ComputePriceListSourceSettings{ShapeReadMaxAge: time.Hour, List: &model.ComputePriceListSettings{}}},
	} {
		if source, err := NewComputePriceListSource(args); err == nil || source != nil {
			t.Errorf("%s: a source", label)
		}
	}
}

// A renewal prices the same cheapest verified CPU shape as the catalog,
// even before there is an inference version. No cached quote survives a
// seller change or a failed read.
func TestComputePriceListRenewalFollowsTheCheapestCpu1(t *testing.T) {
	ctx := context.Background()
	offers := []*model.ComputePriceListShapeOffer{
		{Provider: "large", ShapeId: "cpu-2", HourNanoUsd: 1},
		{Provider: "gpu", ShapeId: "cpu-1", Gpu: true, HourNanoUsd: 2},
		{Provider: "first", ShapeId: "cpu-1", HourNanoUsd: 6_000_000},
		{Provider: "second", ShapeId: "cpu-1", HourNanoUsd: 4_000_000},
	}
	var readErr error
	source, err := NewComputePriceListSource(&ComputePriceListSourceArgs{
		testStore: &fakeComputeCatalogStore{},
		testShapes: func(ctx context.Context, now time.Time) ([]*model.ComputePriceListShapeOffer, error) {
			return offers, readErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int64) {
		t.Helper()
		price, ok, err := source.EnclaveHourNanoUsd(ctx, "cpu-1")
		if err != nil || !ok || price != want {
			t.Fatalf("renewal hour %d, offered %v, error %v, want %d", price, ok, err, want)
		}
	}
	first, err := model.ComputeRetailPrice(model.DefaultComputeLedgerSettings(), model.ComputePriceClassHour, 4_000_000)
	if err != nil {
		t.Fatal(err)
	}
	check(first)
	offers = offers[:3]
	second, err := model.ComputeRetailPrice(model.DefaultComputeLedgerSettings(), model.ComputePriceClassHour, 6_000_000)
	if err != nil {
		t.Fatal(err)
	}
	check(second)
	offers = offers[:2]
	if _, ok, err := source.EnclaveHourNanoUsd(ctx, "cpu-1"); err != nil || ok {
		t.Fatalf("missing CPU offer gave %v, %v", ok, err)
	}
	readErr = errors.New("price read unavailable")
	if _, ok, err := source.EnclaveHourNanoUsd(ctx, "cpu-1"); !errors.Is(err, readErr) || ok {
		t.Fatalf("failed read gave %v, %v", ok, err)
	}
}

// Publishing a tier price list keeps the verified model's token-weighted
// cache rate and the projected fallback for a model with no measurement.
// A missing seller may be omitted from a public list. Renewals require the
// complete live read, even under the same signed policy.
func TestComputePriceListVerifiedBenchAndLiveShapeReads(t *testing.T) {
	ctx := context.Background()
	rows := testPriceListSourceRows()
	policy := testPriceListSourcePolicy(t, sidecartest.DefaultClockStart(), rows, testPriceListSourceParts(t, rows),
		sidecar.InferBenchCache{TaskType: "code", Strength: "strong", InputTokens: 1000, CachedTokens: 900},
		sidecar.InferBenchCache{TaskType: "research", Strength: "weak", InputTokens: 3000, CachedTokens: 1500})
	job := newTestCatalogTeeJob(t, policy, computeCatalogSections)
	source := testPriceListSourceOver(t, job, func() *sidecar.ComputePolicy { return policy })
	job.run(append([]*computeProviderCatalogRead{testPriceListSourceChutesRead(t, rows, nil)}, testPriceListSourceEnclaveReads(t)...)...)
	read := source.shapes
	unavailable := errors.New("a seller is unavailable")
	source.shapes = func(ctx context.Context, now time.Time, renewal bool) ([]*model.ComputePriceListShapeOffer, error) {
		if renewal {
			return nil, unavailable
		}
		return read(ctx, now, false)
	}
	list, err := source.PriceList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if measured := testPriceListSourceModel(list, rows[0].id); measured == nil || !measured.CacheUseMeasured || measured.CacheUseBasisPoints != 6000 {
		t.Errorf("weighted signed rate: %+v", measured)
	}
	if projected := testPriceListSourceModel(list, rows[1].id); projected == nil || projected.CacheUseMeasured || projected.CacheUseBasisPoints != 9000 {
		t.Errorf("unmeasured fallback: %+v", projected)
	}
	if _, found, err := source.EnclaveHourNanoUsd(ctx, "cpu-1"); found || !errors.Is(err, unavailable) {
		t.Errorf("a renewal with a missing seller: found %t, error %v", found, err)
	}
}
