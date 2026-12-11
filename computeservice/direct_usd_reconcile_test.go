package computeservice

// compute_reconcile's step for the provider paid directly (TEEP-6 steps 2 and 3), over the calls the stand-in route of
// direct_usd_balance_test.go admitted and settled, their charges as the broker booked them and the provider's bill.

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// The broker's booked charges and the reviews opened, in memory.
type testDirectUsdCharges struct {
	stateLock  sync.Mutex
	chargeList []*ComputeDirectUsdCharge
	dayReviews map[time.Time]*model.ComputeProviderLedgerEntry
	failing    bool
}

func newTestDirectUsdCharges() *testDirectUsdCharges {
	return &testDirectUsdCharges{dayReviews: map[time.Time]*model.ComputeProviderLedgerEntry{}}
}

func (self *testDirectUsdCharges) add(charge *ComputeDirectUsdCharge) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.chargeList = append(self.chargeList, charge)
}

func (self *testDirectUsdCharges) charges(ctx context.Context, provider int16, start time.Time, end time.Time,
	maxCount int) ([]*ComputeDirectUsdCharge, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return nil, errTestDirectUsd
	}
	code, _ := ComputeProviderCodeOf(ComputeProviderIdReference)
	if provider != int16(code) {
		return nil, nil
	}
	charges := []*ComputeDirectUsdCharge{}
	for _, charge := range self.chargeList {
		if !charge.StartTime.Before(start) && charge.StartTime.Before(end) {
			charges = append(charges, charge)
		}
	}
	if maxCount < len(charges) {
		return nil, errTestDirectUsd
	}
	return charges, nil
}

func (self *testDirectUsdCharges) openReview(ctx context.Context, entry *model.ComputeProviderLedgerEntry) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failing {
		return false, errTestDirectUsd
	}
	if entry.Kind != model.ComputeProviderLedgerReview || entry.Day == nil || entry.Note == nil {
		return false, errTestDirectUsd
	}
	day := model.ComputeUtcDay(*entry.Day)
	if _, exists := self.dayReviews[day]; exists {
		return false, nil
	}
	self.dayReviews[day] = entry
	return true, nil
}

// The review opened for day, nil where none was.
func (self *testDirectUsdCharges) review(day time.Time) *model.ComputeProviderLedgerEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dayReviews[model.ComputeUtcDay(day)]
}

// The day's reconciliation over the world's charges and provider.
func (self *testDirectUsdWorld) reconciliation() *ComputeDirectUsdReconcileDay {
	self.t.Helper()
	reconcile, err := NewComputeDirectUsdReconcileDay(&ComputeDirectUsdReconcileArgs{
		Usage:       self.provider,
		Settings:    self.settings,
		Clock:       self.fixture.clock,
		Metrics:     self.metrics,
		testCharges: self.charges,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return reconcile
}

// A world at 01:00 UTC with a fresh balance, whose calls of the day the reconciliation reads.
func newTestDirectUsdReconcileWorld(t *testing.T) (*testDirectUsdWorld, time.Time) {
	world := newTestDirectUsdWorld(t, nil)
	now := world.fixture.clock.Now()
	day := model.ComputeUtcDay(now).AddDate(0, 0, 1)
	world.fixture.clock.AdvanceTo(day.Add(time.Hour))
	world.readBalance(1500 * testDirectUsdDollar)
	return world, day
}

// Each call of the day, by request id.
func (self *testDirectUsdWorld) callDay(label string, count int) []operator.Id {
	self.t.Helper()
	requestIds := []operator.Id{}
	for index := range count {
		requestId := testComputeId(label + "-" + strconv.Itoa(index))
		self.requireAdmitted(requestId)
		requestIds = append(requestIds, requestId)
	}
	return requestIds
}

// TEEP-6 step 2: each charge's request matches one of the provider's usage records and the day balances: no review,
// no page, and the run reads the day a day after it ended.
func TestComputeDirectUsdReconcileBalancedDay(t *testing.T) {
	world, day := newTestDirectUsdReconcileWorld(t)
	world.callDay("balanced", 5)
	reconcile := world.reconciliation()

	world.fixture.clock.AdvanceTo(day.Add(24*time.Hour + 4*time.Hour))
	if _, err := reconcile.Run(world.fixture.ctx, day); !errors.Is(err, ErrComputeDirectUsdReconcileEarly) {
		t.Fatalf("a day whose records may be late: %v", err)
	}
	world.fixture.clock.AdvanceTo(day.Add(48*time.Hour + 4*time.Hour))
	if err := reconcile.Step()(world.fixture.ctx, day.AddDate(0, 0, 1)); err != nil {
		t.Fatalf("compute_reconcile's step for the day after: %v", err)
	}
	result, err := reconcile.Run(world.fixture.ctx, day)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Configured || result.ChargeCount != 5 || result.MatchedCount != 5 || result.BilledCount != 5 || !result.Balanced ||
		result.GapNanoUsd != 0 || result.Review || result.ChargedCostNanoUsd != 2*testDirectUsdDollar {
		t.Fatalf("a balanced day: %+v", result)
	}
	if world.charges.review(day) != nil || world.pages(ComputeAlarmDirectUsdReview) != 0 || world.pages(ComputeAlarmDirectUsdUsageMissing) != 0 {
		t.Fatal("a balanced day opened a review or paged")
	}
}

// TEEP-6 step 3, and duplicate or mismatched usage: a charged call the provider has no record of a day later pages; a
// request it bills that URnetwork never charged, one it bills twice and one whose tokens differ each open the day's
// review, once.
func TestComputeDirectUsdReconcileMissingDuplicateAndMismatchedUsage(t *testing.T) {
	world, day := newTestDirectUsdReconcileWorld(t)
	matched := world.callDay("matched", 3)
	world.unbilled = true
	missing := world.callDay("missing", 1)
	world.unbilled = false
	world.billedTwice = true
	duplicate := world.callDay("duplicate", 1)
	world.billedTwice = false
	world.billedUnits = &model.ComputeUnits{InputTokens: 1000, OutputTokens: 260}
	mismatched := world.callDay("mismatched", 1)
	world.billedUnits = nil
	uncharged := testComputeId("never-charged")
	world.provider.serve(&ComputeDirectUsdUsage{RequestId: uncharged, ProviderRequestId: "test-provider-uncharged", State: ComputeUsageFinished,
		Units: world.units, ChargeNanoUsd: world.servedNanoUsd}, day.Add(2*time.Hour), 1)

	world.fixture.clock.AdvanceTo(day.Add(48 * time.Hour))
	reconcile := world.reconciliation()
	result, err := reconcile.Run(world.fixture.ctx, day)
	if err != nil {
		t.Fatal(err)
	}
	if result.MatchedCount != len(matched) || !slices.Equal(result.MissingRequestIds, missing) ||
		!slices.Equal(result.DuplicateRequestIds, duplicate) || !slices.Equal(result.MismatchedRequestIds, mismatched) ||
		!slices.Equal(result.UnchargedRequestIds, []operator.Id{uncharged}) {
		t.Fatalf("the requests by outcome: %+v", result)
	}
	if !slices.Contains(world.provider.lookups, missing[0]) {
		t.Fatal("the missing request was not looked up by its request id")
	}
	if world.pages(ComputeAlarmDirectUsdUsageMissing) != 1 || world.pages(ComputeAlarmDirectUsdReview) != 1 || !result.ReviewOpened {
		t.Fatalf("pages: %d missing, %d review; %+v", world.pages(ComputeAlarmDirectUsdUsageMissing), world.pages(ComputeAlarmDirectUsdReview), result)
	}
	review := world.charges.review(day)
	code, _ := ComputeProviderCodeOf(ComputeProviderIdReference)
	if review == nil || review.Provider != int16(code) || review.AmountNanoUsd != result.GapNanoUsd || review.Note == nil {
		t.Fatalf("the review %+v", review)
	}

	// running the day again opens no second review and pages no second review
	again, err := reconcile.Run(world.fixture.ctx, day)
	if err != nil || again.ReviewOpened || !again.Review || world.pages(ComputeAlarmDirectUsdReview) != 1 {
		t.Fatalf("the day again: %+v, %v", again, err)
	}
}

// A gap within 1% of the charges' cost balances the day.
func TestComputeDirectUsdReconcileDayGapWithinTolerance(t *testing.T) {
	checkComputeDirectUsdReconcileDayGap(t, 403_000_000, true)
}

// A gap past 1% opens a review when the day's records otherwise match.
func TestComputeDirectUsdReconcileDayGapBeyondTolerance(t *testing.T) {
	checkComputeDirectUsdReconcileDayGap(t, 405_000_000, false)
}

// Checks the day's totals and review for a matched charge whose billed cost differs.
func checkComputeDirectUsdReconcileDayGap(t *testing.T, billedNanoUsd int64, wantBalanced bool) {
	t.Helper()
	world, day := newTestDirectUsdReconcileWorld(t)
	world.callDay("gap", 1)
	world.provider.stateLock.Lock()
	for _, record := range world.provider.billDayRecords[day] {
		record.ChargeNanoUsd = billedNanoUsd
	}
	world.provider.stateLock.Unlock()
	world.fixture.clock.AdvanceTo(day.Add(48 * time.Hour))
	result, err := world.reconciliation().Run(world.fixture.ctx, day)
	if err != nil {
		t.Fatal(err)
	}
	if result.Balanced != wantBalanced || result.Review == wantBalanced || result.MatchedCount != 1 ||
		result.GapNanoUsd != billedNanoUsd-world.servedNanoUsd || (world.charges.review(day) == nil) == !wantBalanced {
		t.Fatalf("%+v", result)
	}
}

// A call started just before midnight and billed on the next day matches by its lookup on its own day, and is not
// taken for a request never charged on the next.
func TestComputeDirectUsdReconcileCallAcrossMidnight(t *testing.T) {
	world, day := newTestDirectUsdReconcileWorld(t)
	world.fixture.clock.AdvanceTo(day.Add(24*time.Hour - 30*time.Second))
	world.readBalance(1500 * testDirectUsdDollar)
	world.running = true
	late := world.callDay("midnight", 1)
	world.running = false
	world.fixture.clock.AdvanceTo(day.Add(24*time.Hour + 30*time.Second))
	// the provider bills it on the day it ended; the broker books it at its start
	world.provider.serve(&ComputeDirectUsdUsage{RequestId: late[0], ProviderRequestId: "test-provider-midnight", State: ComputeUsageFinished,
		Units: world.units, ChargeNanoUsd: world.servedNanoUsd}, world.fixture.clock.Now(), 1)
	if err := world.account.settle(world.fixture.ctx, late[0], world.servedNanoUsd); err != nil {
		t.Fatal(err)
	}
	world.charges.add(&ComputeDirectUsdCharge{RequestId: late[0], Units: world.units, CostNanoUsd: world.servedNanoUsd,
		StartTime: day.Add(24*time.Hour - 30*time.Second)})

	world.fixture.clock.AdvanceTo(day.Add(72 * time.Hour))
	reconcile := world.reconciliation()
	first, err := reconcile.Run(world.fixture.ctx, day)
	if err != nil || first.MatchedCount != 1 || len(first.MissingRequestIds) != 0 {
		t.Fatalf("its own day: %+v, %v", first, err)
	}
	next, err := reconcile.Run(world.fixture.ctx, day.AddDate(0, 0, 1))
	if err != nil || len(next.UnchargedRequestIds) != 0 || next.ChargeCount != 0 || next.BilledCount != 1 {
		t.Fatalf("the next day: %+v, %v", next, err)
	}
}

// Provider ids must be unique across the day's bill and the records looked up for calls billed the next day.
func TestComputeDirectUsdReconcileDuplicateProviderIdsAcrossMidnight(t *testing.T) {
	world, day := newTestDirectUsdReconcileWorld(t)
	world.fixture.clock.AdvanceTo(day.Add(24*time.Hour - 30*time.Second))
	world.readBalance(1500 * testDirectUsdDollar)
	world.unbilled = true
	billed := world.callDay("same-day", 1)[0]
	lookedUp := world.callDay("next-day", 6)
	// The broker recorded an extra charge for a request whose usage is also needed to check another request's provider id.
	world.charges.add(&ComputeDirectUsdCharge{
		RequestId:   lookedUp[4],
		Units:       world.units,
		CostNanoUsd: world.servedNanoUsd,
		StartTime:   world.fixture.clock.Now(),
	})
	bill := func(requestId operator.Id, providerRequestId string) {
		world.provider.serve(&ComputeDirectUsdUsage{
			RequestId:         requestId,
			ProviderRequestId: providerRequestId,
			State:             ComputeUsageFinished,
			Units:             world.units,
			ChargeNanoUsd:     world.servedNanoUsd,
		}, world.fixture.clock.Now(), 1)
	}
	bill(billed, "test-provider-bill-and-lookup")
	world.fixture.clock.AdvanceTo(day.Add(24*time.Hour + 30*time.Second))
	bill(lookedUp[0], "test-provider-bill-and-lookup")
	bill(lookedUp[1], "test-provider-two-lookups")
	bill(lookedUp[2], "test-provider-two-lookups")
	bill(lookedUp[3], "test-provider-also-charged-twice")
	bill(lookedUp[4], "test-provider-also-charged-twice")
	bill(lookedUp[5], "test-provider-unique")

	world.fixture.clock.AdvanceTo(day.Add(48 * time.Hour))
	result, err := world.reconciliation().Run(world.fixture.ctx, day)
	if err != nil {
		t.Fatal(err)
	}
	wantDuplicates := append([]operator.Id{billed}, lookedUp[:5]...)
	if result.MatchedCount != 1 || !slices.Equal(result.DuplicateRequestIds, wantDuplicates) ||
		len(result.MissingRequestIds) != 0 || len(result.MismatchedRequestIds) != 0 || len(result.UnchargedRequestIds) != 0 {
		t.Fatalf("want duplicate requests %v and one match, got %+v", wantDuplicates, result)
	}
	if !slices.Equal(world.provider.lookups, lookedUp) {
		t.Fatalf("looked up %v, want %v", world.provider.lookups, lookedUp)
	}
	if result.ChargeCount != 8 || result.BilledCount != 1 || result.BilledNanoUsd != world.servedNanoUsd ||
		result.GapNanoUsd != -7*world.servedNanoUsd {
		t.Fatalf("the day's statement and charge totals: %+v", result)
	}
	if !result.ReviewOpened || world.pages(ComputeAlarmDirectUsdReview) != 1 {
		t.Fatalf("the day's review: %+v", result)
	}
}

// What the reconciliation cannot read refuses: no usage source, a charges store that does not answer, a bill past its
// bound; and the defaults configure nothing, so a run reads nothing.
func TestComputeDirectUsdReconcileRefusesWhatItCannotRead(t *testing.T) {
	world, day := newTestDirectUsdReconcileWorld(t)
	world.callDay("refused", 2)
	world.fixture.clock.AdvanceTo(day.Add(48 * time.Hour))

	noSource, err := NewComputeDirectUsdReconcileDay(&ComputeDirectUsdReconcileArgs{Settings: world.settings, Clock: world.fixture.clock,
		Metrics: world.metrics, testCharges: world.charges})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noSource.Run(world.fixture.ctx, day); err == nil {
		t.Fatal("a run with no usage source")
	}
	world.charges.failing = true
	if _, err := world.reconciliation().Run(world.fixture.ctx, day); err == nil {
		t.Fatal("a run whose charges did not answer")
	}
	world.charges.failing = false
	world.settings.ReconcileDayMaxCount = 1
	if _, err := world.reconciliation().Run(world.fixture.ctx, day); err == nil {
		t.Fatal("a run past its bound")
	}

	unconfigured, err := NewComputeDirectUsdReconcileDay(&ComputeDirectUsdReconcileArgs{Clock: world.fixture.clock})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := unconfigured.Run(world.fixture.ctx, day); err != nil || result.Configured || result.ChargeCount != 0 {
		t.Fatalf("the defaults ran: %+v, %v", result, err)
	}
}

// The day's bound, in exact arithmetic past int64.
func TestComputeDirectUsdWithin(t *testing.T) {
	for _, c := range []struct {
		gap, base, basisPoints int64
		within                 bool
	}{
		{gap: 0, base: 0, basisPoints: 100, within: true},
		{gap: 1, base: 0, basisPoints: 100, within: false},
		{gap: 100, base: 10_000, basisPoints: 100, within: true},
		{gap: -101, base: 10_000, basisPoints: 100, within: false},
		{gap: 1 << 62, base: 1 << 62, basisPoints: 10_000, within: true},
		{gap: -(1 << 62), base: 1 << 61, basisPoints: 10_000, within: false},
	} {
		if got := computeDirectUsdWithin(c.gap, c.base, c.basisPoints); got != c.within {
			t.Errorf("%d of %d at %d basis points: %v", c.gap, c.base, c.basisPoints, got)
		}
	}
}
