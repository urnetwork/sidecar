package computeservice

// Cache writes in the catalog and in charges (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-16, Q-CACHE-12, CACHE-12's
// broker half): the hourly read checks a model's cache; the build lists it, each lifetime's write price at the markup,
// rounded up; the prune takes out a model whose write cost passed what it charges a write; a kind 1 charge prices the
// writes by lifetime, a write with no price at its lifetime as plain input, as on Chutes, and its units count them by
// lifetime (QD-1884); a dispute carries them; and the direct hold counts a write priced above input.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// A marked cache of two lifetimes, in nano-gamma: a 5-minute write at writeShort and an hour's at writeLong.
func testCacheWriteProviderCache(writeShort int64, writeLong int64) *ComputeProviderCache {
	return &ComputeProviderCache{
		Mode:            sidecar.InferCacheModeMarked,
		MinPrefixTokens: 1024,
		StepTokens:      128,
		Lifetimes: []*ComputeProviderCacheLifetime{
			{Seconds: 300, WriteNanoGammaPerMillion: writeShort},
			{Seconds: 3600, WriteNanoGammaPerMillion: writeLong},
		},
		RoutingKey: sidecar.InferCacheRoutingKeyPromptCacheKey,
	}
}

// The build lists each model's cache as its provider documents it, a write's price at each lifetime the provider's at
// the read's gamma value times 1.20 rounded up, as BAL's function prices the other three; the device reads the same
// prices back; a write the provider prices at nothing stays 0; and a model with no cache lists none.
func TestCatalogListsEachModelsCacheWithWritePricesAtMarkup(t *testing.T) {
	job := newTestCatalogJob(t, nil, nil)
	gamma := int64(1_050_000_000)
	// $1.00 a million in, a 5-minute write at 1.25 times and an hour's at twice, in gamma
	marked := testCatalogProviderModel("marked-model", sidecar.ComputeLabelNone, 1_000_000_000, 4_000_000_000, 100_000_000)
	marked.Cache = testCacheWriteProviderCache(1_250_000_000, 2_000_000_007)
	marked.Cache.ReadRenews = true
	automatic := testCatalogProviderModel("automatic-model", sidecar.ComputeLabelNone, 1_000_000_000, 4_000_000_000, 500_000_000)
	automatic.Cache = &ComputeProviderCache{Mode: sidecar.InferCacheModeAutomatic, Lifetimes: []*ComputeProviderCacheLifetime{{Seconds: 600}}}
	plain := testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1_000_000_000, 4_000_000_000, 1_000_000_000)
	job.run(testCatalogRead(ComputeProviderIdEngy, gamma, marked, automatic, plain))
	answer := job.store.newest(t).Answer
	ledger := model.DefaultComputeLedgerSettings()
	retail := func(nanoGamma int64) int64 {
		cost, err := computeNanoGammaToNanoUsd(nanoGamma, gamma)
		if err != nil {
			t.Fatal(err)
		}
		price, err := model.ComputeRetailPrice(ledger, model.ComputePriceClassTokens, cost)
		if err != nil {
			t.Fatal(err)
		}
		return price
	}
	listed := testCatalogModel(answer, "engy", "marked-model")
	if listed == nil || listed.GetCache() == nil {
		t.Fatalf("the marked model: %v", listed)
	}
	cache := listed.GetCache()
	if cache.GetMode() != protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_MARKED || cache.GetMinPrefixTokens() != 1024 ||
		cache.GetStepTokens() != 128 || !cache.GetReadRenews() ||
		cache.GetRoutingKey() != protocol.InferCatalogCacheRoutingKey_INFER_CATALOG_CACHE_ROUTING_KEY_PROMPT_CACHE_KEY ||
		len(cache.GetLifetimes()) != 2 || cache.GetLifetimes()[0].GetSeconds() != 300 || cache.GetLifetimes()[1].GetSeconds() != 3600 {
		t.Fatalf("the cache: %v", cache)
	}
	// $1.3125 a million at the read, $1.575 at 1.20; and 2,000,000,007 nano-gamma, $2.521 as the output test's
	if short := cache.GetLifetimes()[0].GetWriteNanoUsdPerMillion(); short != 1_575_000_000 || short != retail(1_250_000_000) {
		t.Errorf("the 5-minute write lists at %d", short)
	}
	if long := cache.GetLifetimes()[1].GetWriteNanoUsdPerMillion(); long != 2_521_000_000 || long != retail(2_000_000_007) {
		t.Errorf("the hour's write lists at %d", long)
	}
	if listed.GetInputNanoUsdPerMillion() != retail(1_000_000_000) || listed.GetCachedInputNanoUsdPerMillion() != retail(100_000_000) {
		t.Errorf("the input %d and read %d prices", listed.GetInputNanoUsdPerMillion(), listed.GetCachedInputNanoUsdPerMillion())
	}
	entries, faults, err := sidecar.InferCatalogAnswerEntries(answer, sidecar.DefaultInferSettings())
	if err != nil || len(faults) != 0 {
		t.Fatalf("the device's read: %v %v", faults, err)
	}
	for _, entry := range entries {
		if entry.Entry.Model != "marked-model" {
			continue
		}
		if short, long := entry.Entry.Remote.Cache.WritePrices(); short != 1_575_000_000 || long != 2_521_000_000 {
			t.Errorf("the device reads %d and %d", short, long)
		}
	}
	if automatic := testCatalogModel(answer, "engy", "automatic-model").GetCache(); automatic.GetMode() != protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_AUTOMATIC ||
		len(automatic.GetLifetimes()) != 1 || automatic.GetLifetimes()[0].GetWriteNanoUsdPerMillion() != 0 {
		t.Errorf("the automatic cache: %v", automatic)
	}
	if plain := testCatalogModel(answer, "engy", "plain-model"); plain == nil || plain.GetCache() != nil {
		t.Errorf("a model with no cache: %v", plain)
	}
}

// The hourly prune takes out at once a model whose write cost passed what it charges a write: a listed write price
// passed, or a write it lists none for, charged as input, now priced above input; a write repriced at no more than its
// listed price, or at the input where the model lists none, keeps the model.
func TestCatalogPruneTakesOutAModelWhoseWriteCostPassedItsPrice(t *testing.T) {
	job := newTestCatalogJob(t, nil, nil)
	gamma := int64(1_000_000_000)
	model := func(id string, cache *ComputeProviderCache) *ComputeProviderModel {
		providerModel := testCatalogProviderModel(id, sidecar.ComputeLabelNone, 1_000_000_000, 4_000_000_000, 100_000_000)
		providerModel.Cache = cache
		return providerModel
	}
	job.run(testCatalogRead(ComputeProviderIdEngy, gamma,
		model("write-risen", testCacheWriteProviderCache(1_250_000_000, 2_000_000_000)),
		model("long-risen", testCacheWriteProviderCache(1_250_000_000, 2_000_000_000)),
		model("write-steady", testCacheWriteProviderCache(1_250_000_000, 2_000_000_000)),
		model("newly-priced", nil),
		model("priced-at-input", nil)))
	if version := job.store.newest(t); version.Version != 1 || len(version.Answer.GetModels()) != 5 {
		t.Fatalf("the first version: %d with %d models", version.Version, len(version.Answer.GetModels()))
	}
	job.clock.Advance(time.Hour)
	// the 5-minute write lists at $1.50; it now costs $1.60. The hour's lists at $2.40 and now costs $2.50. A model that
	// listed no cache charges writes at $1.20; one now prices its writes at $1.25, another at its input's $1.00
	job.run(testCatalogRead(ComputeProviderIdEngy, gamma,
		model("write-risen", testCacheWriteProviderCache(1_600_000_000, 2_000_000_000)),
		model("long-risen", testCacheWriteProviderCache(1_250_000_000, 2_500_000_000)),
		model("write-steady", testCacheWriteProviderCache(1_250_000_000, 2_000_000_000)),
		model("newly-priced", testCacheWriteProviderCache(1_250_000_000, 0)),
		model("priced-at-input", testCacheWriteProviderCache(1_000_000_000, 0))))
	version := job.store.newest(t)
	if version.Version != 2 {
		t.Fatalf("no version for the prune: %d", version.Version)
	}
	for part, want := range map[string]bool{"write-risen": false, "long-risen": false, "write-steady": true, "newly-priced": false, "priced-at-input": true} {
		if (testCatalogModel(version.Answer, "engy", part) != nil) != want {
			t.Errorf("engy-%s listed %t", part, !want)
		}
	}
}

// The hourly read refuses a provider's catalog whose model's cache does not read, its last read standing: a count or a
// write price below zero, a lifetime missing or of no length, or lifetimes not shortest first.
func TestProviderCatalogReadRefusesACacheThatDoesNotRead(t *testing.T) {
	settings := DefaultComputeProviderSettings()
	read := func(change func(cache *ComputeProviderCache)) error {
		providerModel := testCatalogProviderModel("cache-model", sidecar.ComputeLabelNone, 1, 2, 1)
		providerModel.Cache = testCacheWriteProviderCache(1, 2)
		if change != nil {
			change(providerModel.Cache)
		}
		catalog := &ComputeProviderCatalog{Provider: ComputeProviderIdEngy, GammaNanoUsd: 1_000_000_000, Models: []*ComputeProviderModel{providerModel}}
		return computeProviderCheckCatalog(ComputeProviderIdEngy, catalog, settings)
	}
	if err := read(nil); err != nil {
		t.Fatalf("a whole cache refused: %v", err)
	}
	for name, change := range map[string]func(cache *ComputeProviderCache){
		"a negative minimum":        func(cache *ComputeProviderCache) { cache.MinPrefixTokens = -1 },
		"a negative step":           func(cache *ComputeProviderCache) { cache.StepTokens = -1 },
		"a negative write price":    func(cache *ComputeProviderCache) { cache.Lifetimes[0].WriteNanoGammaPerMillion = -1 },
		"a missing lifetime":        func(cache *ComputeProviderCache) { cache.Lifetimes[1] = nil },
		"a lifetime of no length":   func(cache *ComputeProviderCache) { cache.Lifetimes[0].Seconds = 0 },
		"lifetimes longest first":   func(cache *ComputeProviderCache) { cache.Lifetimes[0].Seconds = 7200 },
		"two lifetimes of a length": func(cache *ComputeProviderCache) { cache.Lifetimes[1].Seconds = 300 },
	} {
		if err := read(change); !errors.Is(err, errComputeProviderCatalog) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A direct model at $1.20 a million in, $0.12 read and $4.80 out, whose 5-minute write costs $1.50 and hour's $2.40.
func testCacheWriteEntry() *protocol.InferCatalogModel {
	return &protocol.InferCatalogModel{
		InputNanoUsdPerMillion:       1_200_000_000,
		CachedInputNanoUsdPerMillion: 120_000_000,
		OutputNanoUsdPerMillion:      4_800_000_000,
		Cache: &protocol.InferCatalogCache{Lifetimes: []*protocol.InferCatalogCacheLifetime{
			{Seconds: 300, WriteNanoUsdPerMillion: 1_500_000_000},
			{Seconds: 3600, WriteNanoUsdPerMillion: 2_400_000_000},
		}},
	}
}

// CACHE-12's charge, on the broker: a kind 1 charge counts fresh input, cache reads and cache writes by lifetime, each
// at its catalog price, so ten calls' charges add up to the provider's bill for them times the markup; on a model with
// no write price, as Chutes, a write is plain input; a longer-lived write where the model lists one lifetime is plain
// input too; and reads and writes are held within the input that holds them.
func TestDirectUsageChargeCountsCacheWritesByLifetime(t *testing.T) {
	charge := func(usage *ComputeUsage, entry *protocol.InferCatalogModel) int64 {
		t.Helper()
		charged, err := computeDirectUsageCharge(usage, entry)
		if err != nil {
			t.Fatal(err)
		}
		return charged
	}
	usage := &ComputeUsage{InputTokens: 100_000, CachedInputTokens: 40_000, CacheWriteTokens: 30_000, CacheWriteLongTokens: 10_000, OutputTokens: 2_000}
	// 30,000 fresh at $1.20, 40,000 read at $0.12, 20,000 written for 5 minutes at $1.50, 10,000 for the hour at $2.40,
	// 2,000 out at $4.80
	if got := charge(usage, testCacheWriteEntry()); got != 36_000_000+4_800_000+30_000_000+24_000_000+9_600_000 {
		t.Errorf("charged %d", got)
	}
	// Chutes: no write price, so every write is input: 60,000 at $1.20
	chutes := testCacheWriteEntry()
	chutes.Cache = nil
	if got := charge(usage, chutes); got != 72_000_000+4_800_000+9_600_000 {
		t.Errorf("a seller with no write price charged %d", got)
	}
	chutes.Cache = &protocol.InferCatalogCache{Lifetimes: []*protocol.InferCatalogCacheLifetime{{Seconds: 600}}}
	if got := charge(usage, chutes); got != 72_000_000+4_800_000+9_600_000 {
		t.Errorf("a lifetime priced at nothing charged %d", got)
	}
	// one lifetime: its writes at its price, the longer-lived ones as input
	single := testCacheWriteEntry()
	single.Cache.Lifetimes = single.Cache.Lifetimes[:1]
	if got := charge(usage, single); got != 36_000_000+4_800_000+30_000_000+12_000_000+9_600_000 {
		t.Errorf("one lifetime charged %d", got)
	}
	// writes past what the reads leave of the input count only to it; longer-lived writes past all writes, to all
	over := &ComputeUsage{InputTokens: 1_000, CachedInputTokens: 600, CacheWriteTokens: 900, CacheWriteLongTokens: 5_000}
	if got := charge(over, testCacheWriteEntry()); got != (600*120_000_000+400*2_400_000_000+999_999)/1_000_000 {
		t.Errorf("writes past the input charged %d", got)
	}
	// ten calls, writing at both lifetimes: the charges add up to the provider's own bill, which prices its writes the
	// same way at its list prices ($1.00 in, $0.10 read, $1.25 and $2.00 written, $4.00 out), times the markup
	var charged, billed int64
	for call := range 10 {
		each := &ComputeUsage{
			InputTokens:          uint64(10_000 + 5_000*call),
			CachedInputTokens:    uint64(4_000 * call),
			CacheWriteTokens:     uint64(5_000 + 1_000*(call%3)),
			CacheWriteLongTokens: uint64(1_000 * (call % 2)),
			OutputTokens:         uint64(500 + 100*call),
		}
		charged += charge(each, testCacheWriteEntry())
		fresh := int64(each.InputTokens - each.CachedInputTokens - each.CacheWriteTokens)
		short := int64(each.CacheWriteTokens - each.CacheWriteLongTokens)
		billed += fresh*1_000 + int64(each.CachedInputTokens)*100 + short*1_250 + int64(each.CacheWriteLongTokens)*2_000 +
			int64(each.OutputTokens)*4_000
	}
	if charged*5 != billed*6 {
		t.Errorf("ten calls charged %d nano-USD against a bill of %d", charged, billed)
	}
}

// A direct provider's usage record (engy's receipt and lookup) carries the cache writes it reports into the call's
// usage, none of them the longer lifetime's since Chat Completions names one, so the charge prices them at the first
// lifetime's write price; a record that reports no write leaves both 0, its writes then in the fresh input.
func TestDirectUsageCountsCarryTheProvidersCacheWrites(t *testing.T) {
	usage := &ComputeUsage{}
	computeDirectUsageCounts(&sidecar.InferOpenAiUsage{
		PromptTokens:            100_000,
		CompletionTokens:        2_000,
		PromptTokensDetails:     &sidecar.InferOpenAiPromptDetails{CachedTokens: 40_000, CacheWriteTokens: 30_000},
		CompletionTokensDetails: &sidecar.InferOpenAiCompletionDetails{ReasoningTokens: 300},
	}, usage)
	if usage.InputTokens != 100_000 || usage.CachedInputTokens != 40_000 || usage.CacheWriteTokens != 30_000 ||
		usage.CacheWriteLongTokens != 0 || usage.OutputTokens != 2_000 || usage.ReasoningTokens != 300 {
		t.Fatalf("usage %+v", usage)
	}
	// 30,000 fresh at $1.20, 40,000 read at $0.12, 30,000 written for 5 minutes at $1.50, 2,000 out at $4.80
	if charged, err := computeDirectUsageCharge(usage, testCacheWriteEntry()); err != nil || charged != 36_000_000+4_800_000+45_000_000+9_600_000 {
		t.Errorf("charged %d, %v", charged, err)
	}
	none := &ComputeUsage{CacheWriteTokens: 7, CacheWriteLongTokens: 7}
	computeDirectUsageCounts(&sidecar.InferOpenAiUsage{PromptTokens: 1_000, PromptTokensDetails: &sidecar.InferOpenAiPromptDetails{CachedTokens: 600}}, none)
	if none.CacheWriteTokens != 0 || none.CacheWriteLongTokens != 0 || none.CachedInputTokens != 600 {
		t.Errorf("a record with no write: %+v", none)
	}
}

// The direct hold and the provider's exposure count a call's whole context at a write's price where that passes the
// input's, since a call may write it all to the cache; a model with no write price holds at its input price.
func TestDirectHoldCountsAWritePricedAboveInput(t *testing.T) {
	if worst := computeCatalogWorstInputPrice(testCacheWriteEntry()); worst != 2_400_000_000 {
		t.Errorf("the worst input price %d", worst)
	}
	plain := testCacheWriteEntry()
	plain.Cache = nil
	if worst := computeCatalogWorstInputPrice(plain); worst != 1_200_000_000 {
		t.Errorf("no write price: %d", worst)
	}
	cheap := testCacheWriteEntry()
	cheap.Cache.Lifetimes = []*protocol.InferCatalogCacheLifetime{{Seconds: 300, WriteNanoUsdPerMillion: 1_000_000_000}}
	if worst := computeCatalogWorstInputPrice(cheap); worst != 1_200_000_000 {
		t.Errorf("a write below input: %d", worst)
	}
	// the hour's write at twice input: 128 KiB at $2.40 and 16 KiB out at $4.80
	gamma := int64(1_000_000_000)
	priced := testCatalogProviderModel("priced", sidecar.ComputeLabelNone, 1_000_000_000, 4_000_000_000, 100_000_000)
	priced.Cache = testCacheWriteProviderCache(1_250_000_000, 2_000_000_000)
	exposures := computeDirectExposures([]*computeProviderCatalogRead{testCatalogRead(ComputeProviderIdEngy, gamma, priced)}, model.DefaultComputeLedgerSettings())
	want, err := model.ComputeWorstCase(priced.ContextWindow, priced.MaxOutput, 2_400_000_000, 4_800_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(exposures) != 1 || exposures[0].WorstCaseNanoUsd != want {
		t.Errorf("exposures %+v, want %d", exposures, want)
	}
}

// Through POST compute/v1/infer/authorize and settle: a call to a model whose hour's write costs twice its input is
// held at that write's worst case, and settled at its catalog prices by lifetime, the answer carrying its cache writes
// beside its other counts.
func TestSettleChargesCacheWritesByLifetime(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	now := world.fixture.clock.Now()
	// glm-5.2 at $0.60 in and $2.40 out, $0.06 read, its writes $0.75 for 5 minutes and $1.20 for the hour
	entry := testDirectCatalogModel()
	entry.CachedInputNanoUsdPerMillion = 60_000_000
	entry.Cache = &protocol.InferCatalogCache{
		Mode: protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_MARKED,
		Lifetimes: []*protocol.InferCatalogCacheLifetime{
			{Seconds: 300, WriteNanoUsdPerMillion: 750_000_000},
			{Seconds: 3600, WriteNanoUsdPerMillion: 1_200_000_000},
		},
	}
	err := world.catalog.Publish(context.Background(), &ComputeCatalogVersion{
		Version:       2,
		PublishedTime: now,
		Answer:        &protocol.InferCatalogAnswer{Version: 2, PublishedMs: now.UnixMilli(), Models: []*protocol.InferCatalogModel{entry, testSettleCostlierModel()}},
		Exposures:     []*ComputeDirectExposure{{Provider: testDirectProvider, ModelId: "glm-5.2-max", WorstCaseNanoUsd: testDirectCostliestNanoUsd}},
		ExposureTime:  now,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, authorized := world.admit(testComputeId("request-1"), `{"model":"glm-5.2"}`, 2)
	// 200,000 in at the hour's $1.20 and 32,000 out at $2.40
	holds, _, _ := world.ledger.state()
	if len(holds) != 1 || holds[0].HoldNanoUsd != 240_000_000+76_800_000 {
		t.Fatalf("holds %+v", holds)
	}
	usage := &ComputeUsage{ModelId: testDirectModel, InputTokens: 100_000, CachedInputTokens: 40_000, CacheWriteTokens: 30_000,
		CacheWriteLongTokens: 10_000, OutputTokens: 2_000}
	receipt := world.adapter.issue(request.GetBodySha256(), usage)
	answer := world.settleAnswer(world.settle(testSettleRequestOf(request, authorized, receipt)))
	// 30,000 fresh at $0.60, 40,000 read at $0.06, 20,000 written at $0.75, 10,000 at $1.20, 2,000 out at $2.40
	const want = 18_000_000 + 2_400_000 + 15_000_000 + 12_000_000 + 4_800_000
	if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED || answer.GetProviderChargeNanoUsd() != want ||
		answer.GetChargeNanoUsd() != want {
		t.Fatalf("answer %v", answer)
	}
	if counts := answer.GetUsage(); counts.GetInputTokens() != 100_000 || counts.GetCachedTokens() != 40_000 ||
		counts.GetCacheWriteTokens() != 30_000 || counts.GetCacheWriteLongTokens() != 10_000 || counts.GetOutputTokens() != 2_000 {
		t.Fatalf("usage %v", counts)
	}
	// the kind 1 charge's units count the writes by lifetime, every write and the hour's part (QD-1884), which the
	// rollups' cache_write_tokens takes whole
	settled, _ := world.settled(authorized.GetOpKey())
	if settled == nil || settled.ChargeNanoUsd != want {
		t.Fatalf("the ledger settled %+v", settled)
	}
	if units := settled.Units; units.InputTokens != 100_000 || units.CachedTokens != 40_000 || units.CacheWriteTokens != 30_000 ||
		units.CacheWriteLongTokens != 10_000 || units.OutputTokens != 2_000 || !units.Valid() || units.Rolled().CacheWriteTokens != 30_000 {
		t.Fatalf("units %+v", units)
	}
}

// A charge's units hold its counts as the charge priced them: reads within the input, writes within what the reads
// leave, and the longer-lived writes within the writes, so a provider's impossible usage books no invalid units.
func TestDirectUnitsHoldTheWritesTheChargePriced(t *testing.T) {
	units := computeDirectUnits(&ComputeUsage{InputTokens: 1_000, CachedInputTokens: 600, CacheWriteTokens: 900, CacheWriteLongTokens: 5_000, OutputTokens: 7})
	if units.InputTokens != 1_000 || units.CachedTokens != 600 || units.CacheWriteTokens != 400 || units.CacheWriteLongTokens != 400 ||
		units.OutputTokens != 7 || !units.Valid() {
		t.Errorf("units %+v", units)
	}
	if units := computeDirectUnits(&ComputeUsage{InputTokens: 10, CachedInputTokens: 50}); units.CachedTokens != 10 || units.CacheWriteTokens != 0 {
		t.Errorf("reads past the input: %+v", units)
	}
}

// A dispute carries each side's cache writes by lifetime into the ledger's units (compute-8; QD-1884), and one whose
// longer-lived writes pass its writes is refused invalid before the ledger.
func TestDisputeCarriesCacheWritesByLifetime(t *testing.T) {
	world := newTestDisputeWorld(t)
	token := world.networkToken("")
	dispute := testDisputeOf(testComputeId("request-1"))
	dispute.DeviceUsage.CacheWriteTokens, dispute.DeviceUsage.CacheWriteLongTokens = 40, 10
	dispute.ProviderUsage.CacheWriteTokens, dispute.ProviderUsage.CacheWriteLongTokens = 90, 30
	if !world.recorded(world.dispute(token, dispute)) {
		t.Fatal("the dispute was not recorded")
	}
	world.ledger.stateLock.Lock()
	recorded := world.ledger.requestDisputes[testComputeId("request-1")]
	world.ledger.stateLock.Unlock()
	if recorded == nil || recorded.DeviceUnits.CacheWriteTokens != 40 || recorded.DeviceUnits.CacheWriteLongTokens != 10 ||
		recorded.ProviderUnits.CacheWriteTokens != 90 || recorded.ProviderUnits.CacheWriteLongTokens != 30 {
		t.Fatalf("recorded %+v", recorded)
	}
	bad := testDisputeOf(testComputeId("request-2"))
	bad.ProviderUsage.CacheWriteTokens, bad.ProviderUsage.CacheWriteLongTokens = 5, 6
	if code, reason := testDirectRefusal(t, world.dispute(token, bad)); code != ComputeRefusalInvalid || reason != ComputeDirectInvalidRequest {
		t.Errorf("longer-lived writes past the writes: %s %q", code, reason)
	}
}
