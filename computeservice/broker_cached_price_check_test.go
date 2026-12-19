// D-CACHE-25's cached-price check (DESIGN-SECOND-PASS.md entry 25 §50.11; CACHE-20's holds at the broker): the hourly
// job reads a closed month's bill once, against the month's served sums, the catalog takes each confirmed billed price
// at once, and the price list's cached price and blended input follow it at its next read, its row marked with the
// month; a confirmation carries across rebuilds and lapses when the seller's listed price moves; a bill that disagrees
// with the served count, a billed price above input or a bill that does not read moves no price.
package computeservice

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/work"
)

// A seller's bill a test writes month by month, each read recorded; an unwritten month has not closed.
type testCachedBill struct {
	stateLock  sync.Mutex
	months     map[time.Time][]*ComputeSellerBillLine
	notOffered bool
	reads      []time.Time
}

// Start with no closed months.
func newTestCachedBill() *testCachedBill {
	return &testCachedBill{months: map[time.Time][]*ComputeSellerBillLine{}}
}

// Replace a single month's exported lines.
func (self *testCachedBill) set(month time.Time, lines ...*ComputeSellerBillLine) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.months[month] = lines
}

// Simulate a seller that does not offer cached billing.
func (self *testCachedBill) setNotOffered(notOffered bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.notOffered = notOffered
}

// Record every attempt, including an unavailable bill or an open month.
func (self *testCachedBill) CachedBill(ctx context.Context, month time.Time) ([]*ComputeSellerBillLine, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads = append(self.reads, month)
	if self.notOffered {
		return nil, ErrComputeNotOffered
	}
	lines, found := self.months[month]
	if !found {
		return nil, errors.New("the month's bill has not closed")
	}
	return lines, nil
}

// Return the read order without sharing the backing slice.
func (self *testCachedBill) readMonths() []time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reads)
}

// Served sums a test writes month by month; a month it did not write served nothing.
type testCachedServed struct {
	stateLock sync.Mutex
	months    map[time.Time][]*model.ComputeServedCachedTokens
	reads     int
}

// Count each request and reject ranges other than one calendar month.
func (self *testCachedServed) read(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeServedCachedTokens, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads += 1
	if !end.Equal(start.AddDate(0, 1, 0)) {
		return nil, errors.New("not a month")
	}
	return self.months[start], nil
}

// The served sums of provider's catalog ids, by id, for a month.
func testCachedServedSums(provider ComputeProviderId, tokens map[string]int64) []*model.ComputeServedCachedTokens {
	code, _ := ComputeProviderCodeOf(provider)
	sums := []*model.ComputeServedCachedTokens{}
	for catalogId, cached := range tokens {
		sums = append(sums, &model.ComputeServedCachedTokens{Provider: int16(code), CatalogId: catalogId, CachedTokens: cached, Count: 1})
	}
	return sums
}

// The rows CACHE-20 bills: GLM-5.2, whose catalog lists cached input at a tenth of input, and Qwen3.5 27B, at a
// quarter, from §48.12's table.
func testCachedPriceRows() []*testPriceListSourceRow {
	rows := []*testPriceListSourceRow{}
	for _, row := range testPriceListSourceRows() {
		if row.id == "zai-org/GLM-5.2-TEE" || row.id == "Qwen/Qwen3.5-27B-TEE" {
			rows = append(rows, row)
		}
	}
	return rows
}

// The job, its policy refreshed at each run's clock, the check over bill and served, and the list's source.
type testCachedPriceWorld struct {
	t      *testing.T
	rows   []*testPriceListSourceRow
	parts  map[string]string
	job    *testCatalogJob
	source *ComputePriceListSource
	bill   *testCachedBill
	served *testCachedServed
	policy *sidecar.ComputePolicy
}

// Drive catalog publication and price reads from the same bill, policy and clock.
func newTestCachedPriceWorld(t *testing.T) *testCachedPriceWorld {
	t.Helper()
	rows := testCachedPriceRows()
	self := &testCachedPriceWorld{
		t:      t,
		rows:   rows,
		parts:  testPriceListSourceParts(t, rows),
		bill:   newTestCachedBill(),
		served: &testCachedServed{months: map[time.Time][]*model.ComputeServedCachedTokens{}},
	}
	self.policy = testPriceListSourcePolicy(t, sidecartest.DefaultClockStart(), rows, self.parts)
	readPolicy := func() *sidecar.ComputePolicy { return self.policy }
	self.job = newTestCatalogTeeJob(t, self.policy, nil)
	args := self.job.job.args
	args.Policy = readPolicy
	args.CachedPriceCheck = &ComputeCachedPriceCheckArgs{
		Bills:  map[ComputeProviderId]ComputeSellerBill{ComputeProviderIdChutes: self.bill},
		Served: self.served.read,
	}
	job, err := NewComputeProviderPricesJob(args)
	if err != nil {
		t.Fatal(err)
	}
	self.job.job = job
	self.source = testPriceListSourceOver(t, self.job, readPolicy, rows)
	return self
}

// Moves the clock by step, refreshes the policy, and runs the job over Chutes' read, changed by change where given.
func (self *testCachedPriceWorld) runAfter(step time.Duration, change func(*ComputeProviderModel)) {
	self.t.Helper()
	self.job.clock.Advance(step)
	self.policy = testPriceListSourcePolicy(self.t, self.job.clock.Now(), self.rows, self.parts)
	self.job.run(testPriceListSourceChutesRead(self.t, self.rows, change))
}

// Read through the live price source so a stale catalog becomes visible.
func (self *testCachedPriceWorld) list() *model.ComputePriceList {
	self.t.Helper()
	list, err := self.source.PriceList(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	return list
}

// The newest version's entry of id.
func (self *testCachedPriceWorld) entry(id string) *protocol.InferCatalogModel {
	self.t.Helper()
	return testCatalogModel(self.job.store.newest(self.t).Answer, string(ComputeProviderIdChutes), self.parts[id])
}

// CACHE-20 at the broker: a month of charges on GLM-5.2 and Qwen3.5 27B and a bill that prices the first's cached input
// at a tenth of input and the second's at half. The month closes, the job reads its bill once, and publishes at once,
// before the day's rebuild: Qwen3.5 27B's cached price becomes half of input, $1.08 per 10 million, and its blended
// input $1.19 at 90% projected; GLM-5.2 keeps a tenth, now confirmed. The list marks both rows with the month and no
// line names a tenth. The next day's rebuild carries both; when the seller moves Qwen3.5 27B's listed cached price,
// its confirmation lapses and the row shows the listed price again, unmarked.
func TestComputeCachedPriceCheckMovesTheListToTheBill(t *testing.T) {
	world := newTestCachedPriceWorld(t)
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	december := january.AddDate(0, -1, 0)

	// 2026-01-02: the first version, at the listed prices; no version stood to check against
	world.job.run(testPriceListSourceChutesRead(t, world.rows, nil))
	list := world.list()
	qwen := testPriceListSourceModel(list, "Qwen/Qwen3.5-27B-TEE")
	if qwen == nil || qwen.CachedNanoUsd != testPriceListSourceUsd(0.54) || qwen.BlendedInputNanoUsd != testPriceListSourceUsd(0.71) ||
		qwen.CachedBilled || len(world.bill.readMonths()) != 0 {
		t.Fatalf("the listed price: %+v, bills read %v", qwen, world.bill.readMonths())
	}

	// January's charges and bill: GLM-5.2's input costs $1.25 a million, Qwen3.5 27B's $0.18
	world.served.months[january] = testCachedServedSums(ComputeProviderIdChutes, map[string]int64{
		"chutes-" + world.parts["zai-org/GLM-5.2-TEE"]:  3_000_000,
		"chutes-" + world.parts["Qwen/Qwen3.5-27B-TEE"]: 2_000_000,
	})
	world.bill.set(december)
	world.bill.set(january,
		&ComputeSellerBillLine{ModelId: "zai-org/GLM-5.2-TEE", CachedTokens: 3_000_000, CachedNanoUsd: 375_000_000},
		&ComputeSellerBillLine{ModelId: "Qwen/Qwen3.5-27B-TEE", CachedTokens: 1_990_000, CachedNanoUsd: 179_100_000},
	)

	// 2026-02-02 03:04: the day's rebuild; December is the newest month due, and it billed nothing
	world.runAfter(31*24*time.Hour, nil)
	if reads := world.bill.readMonths(); !slices.Equal(reads, []time.Time{december}) {
		t.Fatalf("bills read %v, want December's", reads)
	}
	if world.entry("Qwen/Qwen3.5-27B-TEE").GetCachedPriceCheck() != nil {
		t.Fatal("a check from a month that billed nothing")
	}

	// At the next due hour taskworker dispatches the registered job over the same catalog. January closed
	// over 48 hours ago and the daily rebuild is still an hour away.
	world.job.clock.Advance(23 * time.Hour)
	world.policy = testPriceListSourcePolicy(t, world.job.clock.Now(), world.rows, world.parts)
	remove := work.InstallComputeProviderPrices(world.job.job.Run)
	defer remove()
	registered := work.RegisteredJob(work.ComputeJobProviderPrices)
	if registered == nil {
		t.Fatal("provider prices job is missing")
	}
	if next, err := registered.Run(t.Context(), nil); err != nil || next != nil {
		t.Fatalf("provider prices job returned %v and %v", next, err)
	}
	if reads := world.bill.readMonths(); !slices.Equal(reads, []time.Time{december, january}) {
		t.Fatalf("bills read %v, want December's then January's", reads)
	}
	version := world.job.store.newest(t)
	if version.Version != 3 {
		t.Fatalf("version %d after the check, want 3", version.Version)
	}
	qwenEntry := world.entry("Qwen/Qwen3.5-27B-TEE")
	glmEntry := world.entry("zai-org/GLM-5.2-TEE")
	if qwenEntry.GetCachedInputNanoUsdPerMillion() != 108_000_000 || qwenEntry.GetCachedPriceCheck().GetMonthMs() != january.UnixMilli() ||
		qwenEntry.GetCachedPriceCheck().GetListedNanoUsdPerMillion() != 54_000_000 {
		t.Errorf("Qwen3.5 27B's entry: %v", qwenEntry)
	}
	if glmEntry.GetCachedInputNanoUsdPerMillion() != 150_000_000 || glmEntry.GetCachedPriceCheck().GetMonthMs() != january.UnixMilli() {
		t.Errorf("GLM-5.2's entry: %v", glmEntry)
	}
	list = world.list()
	qwen = testPriceListSourceModel(list, "Qwen/Qwen3.5-27B-TEE")
	glm := testPriceListSourceModel(list, "zai-org/GLM-5.2-TEE")
	if qwen == nil || qwen.CachedNanoUsd != testPriceListSourceUsd(1.08) || qwen.BlendedInputNanoUsd != testPriceListSourceUsd(1.19) ||
		qwen.InputNanoUsd != testPriceListSourceUsd(2.16) || !qwen.CachedBilled || qwen.CachedBilledMonthMs != january.UnixMilli() {
		t.Errorf("Qwen3.5 27B on the list: %+v", qwen)
	}
	if glm == nil || glm.CachedNanoUsd != testPriceListSourceUsd(1.50) || glm.BlendedInputNanoUsd != testPriceListSourceUsd(2.85) ||
		!glm.CachedBilled || glm.CachedBilledMonthMs != january.UnixMilli() {
		t.Errorf("GLM-5.2 on the list: %+v", glm)
	}
	if text := world.job.log.text(); strings.Contains(strings.ToLower(text), "a tenth") || !strings.Contains(text, "confirms Qwen/Qwen3.5-27B-TEE") {
		t.Errorf("the job's log: %s", text)
	}

	// the next hour and the next day: the bill is not read again, and the day's rebuild carries both confirmations
	world.runAfter(time.Hour, nil)
	world.runAfter(24*time.Hour, nil)
	if reads := world.bill.readMonths(); len(reads) != 2 {
		t.Fatalf("bills read %v after January's check", reads)
	}
	if entry := world.entry("Qwen/Qwen3.5-27B-TEE"); entry.GetCachedInputNanoUsdPerMillion() != 108_000_000 || entry.GetCachedPriceCheck() == nil {
		t.Fatalf("the day's rebuild lost Qwen3.5 27B's confirmation: %v", entry)
	}

	// the seller lists Qwen3.5 27B's cached input dearer: the confirmation lapses at the next rebuild, the listed
	// price showing again, unmarked, while GLM-5.2's stands
	dearer := func(providerModel *ComputeProviderModel) {
		if providerModel.ModelId == "Qwen/Qwen3.5-27B-TEE" {
			providerModel.CachedInputNanoGammaPerMillion = testPriceListSourceProviderPrice(0.72)
		}
	}
	world.runAfter(24*time.Hour, dearer)
	list = world.list()
	qwen = testPriceListSourceModel(list, "Qwen/Qwen3.5-27B-TEE")
	glm = testPriceListSourceModel(list, "zai-org/GLM-5.2-TEE")
	if qwen == nil || qwen.CachedBilled || qwen.CachedNanoUsd != testPriceListSourceUsd(0.72) {
		t.Errorf("Qwen3.5 27B after its seller's change: %+v", qwen)
	}
	if glm == nil || !glm.CachedBilled {
		t.Errorf("GLM-5.2 after Qwen3.5 27B's change: %+v", glm)
	}
}

// A bill whose cached tokens stand more than 1% from the served count confirms nothing and is logged for review; a
// gap within 1% confirms; tokens billed against none served, or none billed against tokens served, are gaps; a billed
// price above input, a line the catalog does not list, and served charges it does not list are reported apart.
func TestComputeCachedPriceCheckDisagreeingBillConfirmsNothing(t *testing.T) {
	month := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	asOf := month.AddDate(0, 1, 2)
	answer := &protocol.InferCatalogAnswer{Models: []*protocol.InferCatalogModel{}}
	for _, part := range []string{"a", "b", "c", "d", "e", "f"} {
		answer.Models = append(answer.Models, &protocol.InferCatalogModel{
			Provider: string(ComputeProviderIdChutes), Model: part, ProviderModelId: "seller/" + part,
			Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, InputNanoUsdPerMillion: 1_200_000_000,
			CachedInputNanoUsdPerMillion: 120_000_000,
		})
	}
	// a direct model of the same provider slug is no TEE model and is never checked
	answer.Models = append(answer.Models, &protocol.InferCatalogModel{
		Provider: string(ComputeProviderIdChutes), Model: "g", ProviderModelId: "seller/g",
		Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, InputNanoUsdPerMillion: 1_200_000_000,
	})
	served := testCachedServedSums(ComputeProviderIdChutes, map[string]int64{
		"chutes-a": 1_000_000, "chutes-b": 1_000_000, "chutes-d": 1_000_000, "chutes-e": 1_000_000, "chutes-g": 5, "chutes-gone": 7,
	})
	bill := newTestCachedBill()
	bill.set(month,
		// a: 1.01% over the served count
		&ComputeSellerBillLine{ModelId: "seller/a", CachedTokens: 1_010_001, CachedNanoUsd: 101_000_100},
		// b: exactly 1% under, in two lines
		&ComputeSellerBillLine{ModelId: "seller/b", CachedTokens: 500_000, CachedNanoUsd: 50_000_000},
		&ComputeSellerBillLine{ModelId: "seller/b", CachedTokens: 490_000, CachedNanoUsd: 49_000_000},
		// c: billed, never served
		&ComputeSellerBillLine{ModelId: "seller/c", CachedTokens: 10, CachedNanoUsd: 1},
		// e: billed above its input price
		&ComputeSellerBillLine{ModelId: "seller/e", CachedTokens: 1_000_000, CachedNanoUsd: 1_100_000_000},
		// a model the catalog does not list
		&ComputeSellerBillLine{ModelId: "seller/gone", CachedTokens: 3, CachedNanoUsd: 3},
	)
	check, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{
		Bills: map[ComputeProviderId]ComputeSellerBill{ComputeProviderIdChutes: bill},
		Served: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeServedCachedTokens, error) {
			return served, nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := check.Check(context.Background(), month, asOf, answer, nil)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]ComputeCachedPriceOutcome{}
	reviews := map[string]bool{}
	for _, checked := range report.Models {
		key := checked.ProviderModelId
		if key == "" {
			key = "served:" + checked.Model
		}
		outcomes[key], reviews[key] = checked.Outcome, checked.NeedsReview
	}
	want := map[string]ComputeCachedPriceOutcome{
		"seller/a": ComputeCachedPriceCountGap, "seller/b": ComputeCachedPriceConfirmed, "seller/c": ComputeCachedPriceCountGap,
		"seller/d": ComputeCachedPriceCountGap, "seller/e": ComputeCachedPriceAboveInput, "seller/f": ComputeCachedPriceUnused,
		"seller/gone": ComputeCachedPriceUnlisted, "served:g": ComputeCachedPriceUnlisted, "served:gone": ComputeCachedPriceUnlisted,
	}
	for key, outcome := range want {
		if outcomes[key] != outcome {
			t.Errorf("%s: %s, want %s", key, outcomes[key], outcome)
		}
	}
	if len(outcomes) != len(want) {
		t.Errorf("outcomes %v", outcomes)
	}
	for _, key := range []string{"seller/a", "seller/c", "seller/d", "seller/e"} {
		if !reviews[key] {
			t.Errorf("%s needs no review", key)
		}
	}
	if b := report.Confirmed(ComputeProviderIdChutes, "seller/b"); b == nil || b.BilledCachedTokens != 990_000 ||
		b.BilledNanoUsdPerMillion != 100_000_000 || b.BilledRetailNanoUsdPerMillion != 120_000_000 {
		t.Errorf("b: %+v", b)
	}
	confirmed := computeCatalogCachedChecksConfirmed(report, answer)
	if len(confirmed) != 1 || confirmed[computeCatalogCachedKey{provider: ComputeProviderIdChutes, providerModelId: "seller/b"}] == nil {
		t.Errorf("confirmations %v", confirmed)
	}
}

// At the job, a month whose bill disagrees moves no price and publishes no version before the day's rebuild; a bill
// that does not read is read again next hour, and confirms once it reads; a seller that sends no bill is never asked
// again for that month.
func TestComputeCachedPriceCheckJobReadsAgainOnlyWhatDidNotRead(t *testing.T) {
	world := newTestCachedPriceWorld(t)
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	world.job.run(testPriceListSourceChutesRead(t, world.rows, nil))
	world.bill.set(january.AddDate(0, -1, 0))
	world.runAfter(31*24*time.Hour, nil)

	qwenId := "chutes-" + world.parts["Qwen/Qwen3.5-27B-TEE"]
	world.served.months[january] = testCachedServedSums(ComputeProviderIdChutes, map[string]int64{qwenId: 2_000_000})
	// January's bill has not closed at the first due hour
	world.runAfter(23*time.Hour, nil)
	if reads := world.bill.readMonths(); len(reads) != 2 || world.job.store.newest(t).Version != 2 {
		t.Fatalf("bills read %v, version %d", reads, world.job.store.newest(t).Version)
	}
	if !strings.Contains(world.job.log.text(), "did not read") {
		t.Errorf("an unread bill is not logged: %s", world.job.log.text())
	}
	// it closes disagreeing with the served count: no price moves, no version, a review logged
	world.bill.set(january, &ComputeSellerBillLine{ModelId: "Qwen/Qwen3.5-27B-TEE", CachedTokens: 1_500_000, CachedNanoUsd: 135_000_000})
	world.runAfter(10*time.Minute, nil)
	if reads := world.bill.readMonths(); len(reads) != 3 || world.job.store.newest(t).Version != 2 {
		t.Fatalf("bills read %v, version %d", reads, world.job.store.newest(t).Version)
	}
	if entry := world.entry("Qwen/Qwen3.5-27B-TEE"); entry.GetCachedPriceCheck() != nil || entry.GetCachedInputNanoUsdPerMillion() != 54_000_000 {
		t.Errorf("a disagreeing bill moved the price: %v", entry)
	}
	if !strings.Contains(world.job.log.text(), "needs review for Qwen/Qwen3.5-27B-TEE (count_gap)") {
		t.Errorf("the review is not logged: %s", world.job.log.text())
	}
	// the month was read, so the corrected bill waits for no re-read this process; the next month's is read when due
	world.runAfter(time.Hour, nil)
	if reads := world.bill.readMonths(); len(reads) != 3 {
		t.Errorf("January's bill read again: %v", reads)
	}

	// a seller that sends no bill is asked once a month
	world.bill.setNotOffered(true)
	world.runAfter(29*24*time.Hour, nil)
	world.runAfter(time.Hour, nil)
	if reads := world.bill.readMonths(); len(reads) != 4 || !reads[3].Equal(january.AddDate(0, 1, 0)) {
		t.Errorf("bills read %v", reads)
	}
}

// A billed price below the seller's listed one stands at the hourly prune, which holds a confirmed model's cached price
// to the bill while the listed price is the one confirmed against; once the seller lists it dearer than the billed
// price, the prune holds it to the listed cost again and takes it out until the day's rebuild lists it, unconfirmed.
func TestComputeCachedPriceCheckPruneHoldsTheBill(t *testing.T) {
	world := newTestCachedPriceWorld(t)
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	world.job.run(testPriceListSourceChutesRead(t, world.rows, nil))
	world.bill.set(january.AddDate(0, -1, 0))
	world.runAfter(31*24*time.Hour, nil)
	// Qwen3.5 27B lists cached input at $0.045 a million and bills it at $0.02
	world.served.months[january] = testCachedServedSums(ComputeProviderIdChutes, map[string]int64{
		"chutes-" + world.parts["Qwen/Qwen3.5-27B-TEE"]: 1_000_000,
	})
	world.bill.set(january, &ComputeSellerBillLine{ModelId: "Qwen/Qwen3.5-27B-TEE", CachedTokens: 1_000_000, CachedNanoUsd: 20_000_000})
	world.runAfter(23*time.Hour, nil)
	if entry := world.entry("Qwen/Qwen3.5-27B-TEE"); entry.GetCachedInputNanoUsdPerMillion() != 24_000_000 || entry.GetCachedPriceCheck() == nil {
		t.Fatalf("the billed price: %v", entry)
	}
	before := world.job.store.newest(t).Version
	world.runAfter(time.Hour, nil)
	if world.job.store.newest(t).Version != before || world.entry("Qwen/Qwen3.5-27B-TEE") == nil {
		t.Fatalf("the hourly prune took out a model whose bill confirmed its price")
	}
	dearer := func(providerModel *ComputeProviderModel) {
		if providerModel.ModelId == "Qwen/Qwen3.5-27B-TEE" {
			providerModel.CachedInputNanoGammaPerMillion = testPriceListSourceProviderPrice(0.60)
		}
	}
	world.runAfter(time.Hour, dearer)
	if world.entry("Qwen/Qwen3.5-27B-TEE") != nil {
		t.Fatalf("the prune kept a model whose listed cost passed its billed price after the seller's change")
	}
	world.runAfter(24*time.Hour, dearer)
	if entry := world.entry("Qwen/Qwen3.5-27B-TEE"); entry == nil || entry.GetCachedPriceCheck() != nil || entry.GetCachedInputNanoUsdPerMillion() != 60_000_000 {
		t.Fatalf("the day's rebuild: %v", entry)
	}
}

// The settings refuse a gap outside 0 to 10,000 basis points and a delay of no length; a check refuses no served
// reader, a bill of no inference seller, and a month that is not a UTC month closed its delay ago; the due month is
// the one before the month now less the delay falls in.
func TestComputeCachedPriceCheckRefusals(t *testing.T) {
	served := func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeServedCachedTokens, error) {
		return nil, nil
	}
	for label, settings := range map[string]*ComputeCachedPriceCheckSettings{
		"a negative gap":  {CountGapBasisPoints: -1, Delay: time.Hour},
		"a gap past all":  {CountGapBasisPoints: 10_001, Delay: time.Hour},
		"no delay":        {CountGapBasisPoints: 100},
		"a delay below 0": {CountGapBasisPoints: 100, Delay: -time.Hour},
	} {
		if _, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{Served: served, Settings: settings}, nil); !errors.Is(err, ErrComputeCachedPriceCheck) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if _, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{}, nil); !errors.Is(err, ErrComputeCachedPriceCheck) {
		t.Errorf("no served reader: %v", err)
	}
	if _, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{Served: served,
		Bills: map[ComputeProviderId]ComputeSellerBill{ComputeProviderIdCathedral: newTestCachedBill()}}, nil); !errors.Is(err, ErrComputeCachedPriceCheck) {
		t.Errorf("an enclave seller's bill: %v", err)
	}
	if _, err := NewComputeProviderPricesJob(&ComputeProviderPricesJobArgs{CachedPriceCheck: &ComputeCachedPriceCheckArgs{},
		testReadPrices: func(ctx context.Context, now time.Time) ([]*computeProviderCatalogRead, error) { return nil, nil },
		testStore:      &fakeComputeCatalogStore{}}); !errors.Is(err, ErrComputeCachedPriceCheck) {
		t.Errorf("a job whose check cannot run: %v", err)
	}
	check, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{Served: served}, nil)
	if err != nil {
		t.Fatal(err)
	}
	month := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	for label, at := range map[string]time.Time{
		"mid-month":        month.Add(time.Hour),
		"before its delay": month.AddDate(0, 1, 0).Add(47 * time.Hour),
	} {
		monthAt := month
		if label == "mid-month" {
			monthAt, at = at, month.AddDate(0, 2, 0)
		}
		if _, err := check.Check(context.Background(), monthAt, at, &protocol.InferCatalogAnswer{}, nil); !errors.Is(err, ErrComputeCachedPriceCheck) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if due := check.DueMonth(month.AddDate(0, 1, 0).Add(47 * time.Hour)); !due.Equal(month.AddDate(0, -1, 0)) {
		t.Errorf("due before the delay: %v", due)
	}
	if due := check.DueMonth(month.AddDate(0, 1, 0).Add(48 * time.Hour)); !due.Equal(month) {
		t.Errorf("due at the delay: %v", due)
	}
}

// If the seller's catalog fails to read just when its bill closes, the hourly prune keeps its eligible models.
// The first successful read publishes the confirmation without asking for the same bill again.
func TestComputeCachedPriceCheckWaitsForTheCatalogRead(t *testing.T) {
	world := newTestCachedPriceWorld(t)
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	id := "Qwen/Qwen3.5-27B-TEE"
	world.runAfter(0, nil)
	world.bill.set(january.AddDate(0, -1, 0))
	world.runAfter(31*24*time.Hour, nil)
	world.served.months[january] = testCachedServedSums(ComputeProviderIdChutes, map[string]int64{
		"chutes-" + world.parts[id]: 1_000_000,
	})
	world.bill.set(january, &ComputeSellerBillLine{ModelId: id, CachedTokens: 1_000_000, CachedNanoUsd: 90_000_000})
	world.job.clock.Advance(22 * time.Hour)
	world.policy = testPriceListSourcePolicy(t, world.job.clock.Now(), world.rows, world.parts)
	world.job.run(&computeProviderCatalogRead{Provider: ComputeProviderIdChutes, Err: errors.New("synthetic catalog outage")})
	if entry := world.entry(id); entry == nil || entry.GetCachedPriceCheck() != nil || entry.GetCachedInputNanoUsdPerMillion() != 54_000_000 {
		t.Errorf("the failed catalog read changed the listed price: %v", entry)
	}
	world.runAfter(time.Hour, nil)
	if entry := world.entry(id); entry.GetCachedPriceCheck().GetMonthMs() != january.UnixMilli() || entry.GetCachedInputNanoUsdPerMillion() != 108_000_000 {
		t.Errorf("the recovered read lost the billed price: %v", entry)
	}
	if reads := world.bill.readMonths(); !slices.Equal(reads, []time.Time{january.AddDate(0, -1, 0), january}) {
		t.Errorf("bills read %v", reads)
	}
}

// The seller's cached cost can exceed the billed price only while both prices the bill was checked against stand.
// If input alone changes, the hourly prune must hold the model to its listed cached cost again.
func TestComputeCachedPriceCheckPruneRechecksInput(t *testing.T) {
	world := newTestCachedPriceWorld(t)
	january := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	id := "Qwen/Qwen3.5-27B-TEE"
	world.runAfter(0, nil)
	world.bill.set(january.AddDate(0, -1, 0))
	world.runAfter(31*24*time.Hour, nil)
	world.served.months[january] = testCachedServedSums(ComputeProviderIdChutes, map[string]int64{
		"chutes-" + world.parts[id]: 1_000_000,
	})
	world.bill.set(january, &ComputeSellerBillLine{ModelId: id, CachedTokens: 1_000_000, CachedNanoUsd: 20_000_000})
	world.runAfter(23*time.Hour, nil)
	if entry := world.entry(id); entry.GetCachedInputNanoUsdPerMillion() != 24_000_000 {
		t.Fatalf("expected a confirmed discount: %v", entry)
	}
	world.runAfter(time.Hour, func(providerModel *ComputeProviderModel) {
		if providerModel.ModelId == id {
			providerModel.InputNanoGammaPerMillion = testPriceListSourceProviderPrice(2.28)
		}
	})
	if world.entry(id) != nil {
		t.Fatal("the prune kept a discount after the seller changed its input price")
	}
}

// January 31 in a western time zone can already be February 1 UTC. Adding a calendar month in that zone
// would scan into March and postpone the check past the bill's actual due date.
func TestComputeCachedPriceCheckUsesUtcBoundaries(t *testing.T) {
	month := time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC)
	end := month.AddDate(0, 1, 0)
	bill := newTestCachedBill()
	bill.set(month)
	check, err := NewComputeCachedPriceCheck(&ComputeCachedPriceCheckArgs{
		Bills: map[ComputeProviderId]ComputeSellerBill{ComputeProviderIdChutes: bill},
		Served: func(ctx context.Context, start time.Time, until time.Time) ([]*model.ComputeServedCachedTokens, error) {
			if start != month || until != end {
				t.Fatalf("served window [%s,%s), want [%s,%s)", start, until, month, end)
			}
			return nil, nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	local := month.In(time.FixedZone("west", -6*60*60))
	report, err := check.Check(context.Background(), local, end.Add(check.Settings().Delay), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Month != month || !slices.Equal(report.Read, []ComputeProviderId{ComputeProviderIdChutes}) {
		t.Errorf("check read %+v", report)
	}
}
