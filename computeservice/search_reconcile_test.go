package computeservice

// The day's reconciliation and the volume review (SRCH-M13-09; DESIGN-COMPUTE §21.8, §21.10): the signer's totals
// against the day's kind-6 charges, the unattributed expense and its page, a gap settled in the customer's favor, a
// month as its days add up, and the networks flagged for spending their cap day after day soon after a first purchase.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The signer's Day as a test sets it.
type fakeReconcileSigner struct {
	SearchSignerClient
	day *protocol.SearchSignerDay
	err error
}

func (self *fakeReconcileSigner) Day(ctx context.Context, request *protocol.SearchSignerDayRequest) (*protocol.SearchSignerDay, error) {
	if self.err != nil {
		return nil, self.err
	}
	copied := proto.Clone(self.day).(*protocol.SearchSignerDay)
	copied.DayS = request.GetDayS()
	return copied, nil
}

// The day's charges as a test sets them.
type fakeReconcileCharges struct {
	day *ComputeSearchChargeDay
}

func (self *fakeReconcileCharges) ChargeDay(ctx context.Context, dayStart time.Time) (*ComputeSearchChargeDay, error) {
	copied := *self.day
	return &copied, nil
}

// A reconciliation at 04:00 the day after day, over signer and charges.
func newTestReconcile(t testing.TB, day time.Time, signer *fakeReconcileSigner, charges *ComputeSearchChargeDay) (*ComputeSearchReconcileDay, *sidecartest.FakeMetrics) {
	t.Helper()
	metrics := sidecartest.NewFakeMetrics(nil)
	reconcile, err := NewComputeSearchReconcileDay(&ComputeSearchReconcileArgs{
		Signer:      signer,
		Clock:       sidecartest.NewFakeClock(day.Add(28 * time.Hour)),
		Metrics:     metrics,
		testCharges: &fakeReconcileCharges{day: charges},
	})
	if err != nil {
		t.Fatal(err)
	}
	return reconcile, metrics
}

// Three settlements, all attributed and charged at the markup: the day balances, its markup the charges' amount less
// their cost, its expense nothing, and the gauges read it.
func TestSearchReconcileBalances(t *testing.T) {
	day := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	signer := &fakeReconcileSigner{day: &protocol.SearchSignerDay{
		IssuedCount: 4, IssuedValue: 40_000, SettledCount: 3, SettledValue: 30_000, AttributedCount: 3, AttributedValue: 30_000,
	}}
	reconcile, metrics := newTestReconcile(t, day, signer, &ComputeSearchChargeDay{Count: 3, CostNanoUsd: 30_000_000, AmountNanoUsd: 36_000_000})
	result, err := reconcile.Run(context.Background(), day)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Balanced || !result.SignerBalanced || result.UnattributedPage || result.MarkupNanoUsd != 6_000_000 ||
		result.ExpenseNanoUsd != 0 || result.RefundNanoUsd != 0 || result.SettledNanoUsd != 30_000_000 {
		t.Fatalf("a balanced day: %+v", result)
	}
	if metrics.Value("urnetwork_compute_search_settled_nano_usd") != 30_000_000 || metrics.Value("urnetwork_compute_search_day_unbalanced") != 0 {
		t.Fatal("the gauges do not read the day")
	}
	// the day not ended, a day not at midnight, a day past its rows' purge, and a signer that cannot answer
	if _, err := reconcile.Run(context.Background(), day.Add(24*time.Hour)); err == nil {
		t.Fatal("reconciled a day that has not ended")
	}
	if _, err := reconcile.Run(context.Background(), day.Add(time.Hour)); err == nil {
		t.Fatal("reconciled a day not at midnight")
	}
	if _, err := reconcile.Run(context.Background(), day.Add(-3*24*time.Hour)); err == nil {
		t.Fatal("reconciled a day past its rows' purge")
	}
	signer.err = errors.New("the signer does not answer")
	if _, err := reconcile.Run(context.Background(), day); err == nil {
		t.Fatal("reconciled without the signer")
	}
}

// The unattributed value is URnetwork's expense, the day still balanced; above $10, or above 1% of the settled value,
// it pages.
func TestSearchReconcileUnattributedPages(t *testing.T) {
	day := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	// 1,000 settled, 2 unattributed: 0.2% and $0.02, no page
	signer := &fakeReconcileSigner{day: &protocol.SearchSignerDay{
		SettledCount: 1_000, SettledValue: 10_000_000, AttributedCount: 998, AttributedValue: 9_980_000, UnattributedCount: 2, UnattributedValue: 20_000,
	}}
	reconcile, metrics := newTestReconcile(t, day, signer, &ComputeSearchChargeDay{Count: 998, CostNanoUsd: 9_980_000_000, AmountNanoUsd: 11_976_000_000})
	result, err := reconcile.Run(context.Background(), day)
	if err != nil || !result.Balanced || result.UnattributedPage || result.ExpenseNanoUsd != 20_000_000 {
		t.Fatalf("a small unattributed day: %+v %v", result, err)
	}
	// 1,001 unattributed of 100,000: $10.01, above $10
	signer.day = &protocol.SearchSignerDay{
		SettledCount: 100_000, SettledValue: 1_000_000_000, AttributedCount: 98_999, AttributedValue: 989_990_000, UnattributedCount: 1_001, UnattributedValue: 10_010_000,
	}
	reconcile, metrics = newTestReconcile(t, day, signer, &ComputeSearchChargeDay{Count: 98_999, CostNanoUsd: 989_990_000_000, AmountNanoUsd: 1_187_988_000_000})
	if result, err := reconcile.Run(context.Background(), day); err != nil || !result.UnattributedPage || !result.Balanced {
		t.Fatalf("$10.01 unattributed: %+v %v", result, err)
	}
	if metrics.Value("urnetwork_compute_alarms_total", ComputeAlarmSearchUnattributed) != 1 || metrics.Value("urnetwork_compute_search_unattributed_nano_usd") != 10_010_000_000 {
		t.Fatal("the unattributed page did not count or gauge")
	}
	// 2 unattributed of 100: 2% of the settled value, under $10
	signer.day = &protocol.SearchSignerDay{SettledCount: 100, SettledValue: 1_000_000, AttributedCount: 98, AttributedValue: 980_000, UnattributedCount: 2, UnattributedValue: 20_000}
	reconcile, _ = newTestReconcile(t, day, signer, &ComputeSearchChargeDay{Count: 98, CostNanoUsd: 980_000_000, AmountNanoUsd: 1_176_000_000})
	if result, err := reconcile.Run(context.Background(), day); err != nil || !result.UnattributedPage {
		t.Fatalf("2%% unattributed: %+v %v", result, err)
	}
}

// A gap pages and settles in the customer's favor: a charge with no settlement refunded at URnetwork's cost, a
// settlement with no charge booked as unattributed; a month balances as its days do.
func TestSearchReconcileGapInCustomersFavor(t *testing.T) {
	day := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	settled := &protocol.SearchSignerDay{SettledCount: 3, SettledValue: 30_000, AttributedCount: 3, AttributedValue: 30_000}
	reconcile, metrics := newTestReconcile(t, day, &fakeReconcileSigner{day: settled}, &ComputeSearchChargeDay{Count: 4, CostNanoUsd: 40_000_000, AmountNanoUsd: 48_000_000})
	extraCharge, err := reconcile.Run(context.Background(), day)
	if err != nil || extraCharge.Balanced || extraCharge.ChargeGapCount != 1 || extraCharge.RefundNanoUsd != 10_000_000 || extraCharge.ExpenseNanoUsd != 0 {
		t.Fatalf("a charge with no settlement: %+v %v", extraCharge, err)
	}
	if metrics.Value("urnetwork_compute_search_day_unbalanced") != 1 || metrics.Value("urnetwork_compute_alarms_total", ComputeAlarmSearchDayGap) != 1 {
		t.Fatal("a gap did not page")
	}
	reconcile, _ = newTestReconcile(t, day, &fakeReconcileSigner{day: settled}, &ComputeSearchChargeDay{Count: 2, CostNanoUsd: 20_000_000, AmountNanoUsd: 24_000_000})
	missingCharge, err := reconcile.Run(context.Background(), day)
	if err != nil || missingCharge.Balanced || missingCharge.ChargeGapCount != -1 || missingCharge.ExpenseNanoUsd != 10_000_000 || missingCharge.RefundNanoUsd != 0 {
		t.Fatalf("a settlement with no charge: %+v %v", missingCharge, err)
	}
	unbalancedSigner := &protocol.SearchSignerDay{SettledCount: 3, SettledValue: 30_000, AttributedCount: 2, AttributedValue: 20_000}
	reconcile, _ = newTestReconcile(t, day, &fakeReconcileSigner{day: unbalancedSigner}, &ComputeSearchChargeDay{Count: 2, CostNanoUsd: 20_000_000, AmountNanoUsd: 24_000_000})
	if result, err := reconcile.Run(context.Background(), day); err != nil || result.Balanced || result.SignerBalanced || result.ExpenseNanoUsd != 10_000_000 {
		t.Fatalf("a signer day that does not balance: %+v %v", result, err)
	}

	balanced := ComputeSearchReconcile(DefaultComputeSearchSettings(), day, settled, &ComputeSearchChargeDay{Count: 3, CostNanoUsd: 30_000_000, AmountNanoUsd: 36_000_000})
	month := ComputeSearchReconcileMonth([]*ComputeSearchReconcileResult{balanced, balanced})
	if !month.Balanced || month.SettledNanoUsd != 60_000_000 || month.ChargeCostNanoUsd != 60_000_000 || month.MarkupNanoUsd != 12_000_000 {
		t.Fatalf("a balanced month: %+v", month)
	}
	month = ComputeSearchReconcileMonth([]*ComputeSearchReconcileResult{balanced, missingCharge})
	if month.Balanced || month.SettledNanoUsd != month.ChargeCostNanoUsd-month.RefundNanoUsd+month.ExpenseNanoUsd {
		t.Fatalf("a month with a gap day: %+v", month)
	}
}

// The volume review's reads as a test sets them.
type fakeVolumeStore struct {
	networks []*ComputeSearchNewNetwork
	searches map[sidecar.Id]map[time.Time]int64
}

func (self *fakeVolumeStore) NewNetworks(ctx context.Context, since time.Time, limit int) ([]*ComputeSearchNewNetwork, error) {
	networks := []*ComputeSearchNewNetwork{}
	for _, network := range self.networks {
		if !network.FirstPaidTime.Before(since) && len(networks) < limit {
			networks = append(networks, network)
		}
	}
	return networks, nil
}

func (self *fakeVolumeStore) DaySearches(ctx context.Context, networkId sidecar.Id, from time.Time, to time.Time) (map[time.Time]int64, error) {
	days := map[time.Time]int64{}
	for day, count := range self.searches[networkId] {
		if !day.Before(from) && day.Before(to) {
			days[day] = count
		}
	}
	return days, nil
}

// A network at its cap on each of its last three days within 14 of its first paid lot is flagged; one a day short, one
// whose days begin before its first lot, and one first paid long ago are not; the cap rises at its seventh day.
func TestSearchVolumeReviewFlags(t *testing.T) {
	now := time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC)
	today := now.Truncate(24 * time.Hour)
	days := []time.Time{today.AddDate(0, 0, -3), today.AddDate(0, 0, -2), today.AddDate(0, 0, -1)}
	flagged, short, early, old, risen := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	store := &fakeVolumeStore{
		networks: []*ComputeSearchNewNetwork{
			{NetworkId: flagged, FirstPaidTime: today.AddDate(0, 0, -4)},
			{NetworkId: short, FirstPaidTime: today.AddDate(0, 0, -4)},
			{NetworkId: early, FirstPaidTime: today.AddDate(0, 0, -2).Add(time.Hour)},
			{NetworkId: old, FirstPaidTime: today.AddDate(0, 0, -30)},
			{NetworkId: risen, FirstPaidTime: today.AddDate(0, 0, -8)},
		},
		searches: map[sidecar.Id]map[time.Time]int64{
			flagged: {days[0]: 200, days[1]: 200, days[2]: 250},
			short:   {days[0]: 200, days[1]: 199, days[2]: 200},
			early:   {days[0]: 200, days[1]: 200, days[2]: 200},
			old:     {days[0]: 2_000, days[1]: 2_000, days[2]: 2_000},
			// first paid 8 days ago: its cap is 200 for its first 7 days, then 2,000
			risen: {days[0]: 200, days[1]: 200, days[2]: 200},
		},
	}
	metrics := sidecartest.NewFakeMetrics(nil)
	review, err := NewComputeSearchVolumeReview(&ComputeSearchVolumeReviewArgs{Clock: sidecartest.NewFakeClock(now), Metrics: metrics, testStore: store})
	if err != nil {
		t.Fatal(err)
	}
	flags, err := review.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(flags) != 1 || flags[0].NetworkId != flagged || len(flags[0].Days) != 3 || flags[0].Caps[0] != model.DefaultComputeLedgerSettings().SearchCapNew {
		t.Fatalf("flagged %+v", flags)
	}
	if metrics.Value("urnetwork_compute_alarms_total", ComputeAlarmSearchVolumeReview) != 1 {
		t.Fatal("the flag did not count")
	}
	// a review's override is the cap a day is held to
	override := int64(100)
	store.networks[1].CapOverride = &override
	flags, err = review.Run(context.Background())
	if err != nil || len(flags) != 2 {
		t.Fatalf("with an override of 100 flagged %d (%v)", len(flags), err)
	}
}

// The fixture's signer, with the totals of each day it is asked for.
type testDaySigner struct {
	*fakeSearchSigner
	day    *protocol.SearchSignerDay
	dayErr error
	// the days asked for, in order
	asked []time.Time
}

func (self *testDaySigner) Day(ctx context.Context, request *protocol.SearchSignerDayRequest) (*protocol.SearchSignerDay, error) {
	self.asked = append(self.asked, time.Unix(request.GetDayS(), 0).UTC())
	if self.dayErr != nil {
		return nil, self.dayErr
	}
	copied := proto.Clone(self.day).(*protocol.SearchSignerDay)
	copied.DayS = request.GetDayS()
	return copied, nil
}

// Each broker balances the day before by itself once 04:00 UTC has passed, after a pull that went through, and again
// every hour: an answer that an outage held up balances the day at the next one.
func TestSearchReportLoopBalancesTheDayBefore(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	admission := fixture.admission()
	signer := &testDaySigner{fakeSearchSigner: fixture.signer, day: &protocol.SearchSignerDay{SettledCount: 1, SettledValue: 10_000}}
	admission.signer = signer
	admission.engine.deps.testSearch.charges = &fakeReconcileCharges{day: &ComputeSearchChargeDay{Count: 1, CostNanoUsd: 10_000_000, AmountNanoUsd: 12_000_000}}
	loop := admission.Reports()
	day := fixture.clock.Now().UTC().Truncate(24 * time.Hour)
	check := func(when string, wantErr bool, want ...time.Time) {
		t.Helper()
		signer.asked = nil
		if err := loop.pass(t.Context()); (err != nil) != wantErr {
			t.Fatalf("%s: %v", when, err)
		}
		if !slices.EqualFunc(signer.asked, want, time.Time.Equal) {
			t.Fatalf("%s the broker asked for %v, want %v", when, signer.asked, want)
		}
	}
	unbalanced := func(when string, want float64) {
		t.Helper()
		if value := fixture.metrics.Value("urnetwork_compute_search_day_unbalanced"); value != want {
			t.Fatalf("%s the day's gauge reads %v, want %v", when, value, want)
		}
	}

	fixture.clock.AdvanceTo(day.Add(28*time.Hour - time.Second))
	check("a broker that starts before 04:00", false, day.Add(-24*time.Hour))
	fixture.clock.Advance(time.Second)
	fixture.signer.set(func(signer *fakeSearchSigner) { signer.failing = true })
	check("with its reports unread", true)
	fixture.signer.set(func(signer *fakeSearchSigner) { signer.failing = false })
	signer.dayErr = errors.New("the signer does not answer")
	check("with the day unread", true, day)
	signer.dayErr = nil
	check("at the next pull", false, day)
	unbalanced("before a second read", 0)
	check("within the minute", false)
	fixture.clock.Advance(admission.settings.ReconcileConfirmInterval)
	check("a minute later", false, day)
	unbalanced("with an answer that has yet to reach the signer", 1)
	fixture.clock.Advance(admission.settings.ReconcileConfirmInterval)
	check("within the hour", false)
	signer.day.AttributedCount, signer.day.AttributedValue = 1, 10_000
	fixture.clock.Advance(admission.settings.ReconcileRepeatInterval)
	check("an hour later", false, day)
	unbalanced("once the answer came", 0)

	fixture.clock.Advance(24 * time.Hour)
	admission.engine.deps.SearchRecoveryHeld = func(context.Context) bool { return true }
	check("while the reports wait for recovery", true)
	admission.engine.deps.SearchRecoveryHeld = func(context.Context) bool { return false }
	fixture.unlink(ComputeMigrationGroupC1)
	check("with no charges to read", false)
}

// The signer counts an answer the moment the broker sends it, and compute_settle writes its charge seconds later, so a
// day read in between, as the first read after an outage is, pages nobody; nor does one whose totals still move. A gap
// that two reads a minute apart find alike pages once, and a new day's first read confirms nothing of the day before's.
func TestSearchReportLoopTellsOfNoGapWhileChargesAreBooked(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	admission := fixture.admission()
	signer := &testDaySigner{fakeSearchSigner: fixture.signer, day: &protocol.SearchSignerDay{
		SettledCount: 3, SettledValue: 30_000, AttributedCount: 3, AttributedValue: 30_000,
	}}
	admission.signer = signer
	charges := &fakeReconcileCharges{}
	admission.engine.deps.testSearch.charges = charges
	loop := admission.Reports()
	fixture.clock.AdvanceTo(fixture.clock.Now().UTC().Truncate(24 * time.Hour).Add(28 * time.Hour))
	confirm := admission.settings.ReconcileConfirmInterval
	for _, step := range []struct {
		when string
		// what passes before the read, and the charges it finds
		wait    time.Duration
		charged int64
		// the read tells of the day, whose gauge then reads unbalanced and whose gaps so far are pages
		told       bool
		unbalanced float64
		pages      float64
	}{
		{when: "right after the outage's reports were answered", charged: 0},
		{when: "with one charge written", wait: confirm, charged: 1},
		{when: "with each charge written", wait: confirm, charged: 3, told: true},
		{when: "an hour later, with a charge gone", wait: admission.settings.ReconcileRepeatInterval, charged: 2},
		{when: "with the charge still gone", wait: confirm, charged: 2, told: true, unbalanced: 1, pages: 1},
		{when: "an hour later, with another gone", wait: admission.settings.ReconcileRepeatInterval, charged: 1, unbalanced: 1, pages: 1},
		{when: "at the next day's first read, with the same totals", wait: 24 * time.Hour, charged: 1, unbalanced: 1, pages: 1},
		{when: "at the next day's second", wait: confirm, charged: 1, told: true, unbalanced: 1, pages: 2},
	} {
		fixture.clock.Advance(step.wait)
		charges.day = &ComputeSearchChargeDay{Count: step.charged, CostNanoUsd: step.charged * 10_000_000, AmountNanoUsd: step.charged * 12_000_000}
		signer.asked = nil
		if err := loop.pass(t.Context()); err != nil {
			t.Fatalf("%s: %v", step.when, err)
		}
		if len(signer.asked) != 1 {
			t.Fatalf("%s the broker read %v", step.when, signer.asked)
		}
		if told := loop.balance.unconfirmed == nil; told != step.told {
			t.Errorf("%s the day was told %t, want %t", step.when, told, step.told)
		}
		if unbalanced := fixture.metrics.Value("urnetwork_compute_search_day_unbalanced"); unbalanced != step.unbalanced {
			t.Errorf("%s the day's gauge reads %v, want %v", step.when, unbalanced, step.unbalanced)
		}
		if pages := fixture.metrics.Value("urnetwork_compute_alarms_total", ComputeAlarmSearchDayGap); pages != step.pages {
			t.Errorf("%s %v gaps were paged, want %v", step.when, pages, step.pages)
		}
	}
}

// A day is balanced within the day after it, while its charges still live, and a gap confirmed before its next read.
func TestSearchReconcileSettingsRefuse(t *testing.T) {
	for _, change := range []func(settings *ComputeSearchSettings){
		func(settings *ComputeSearchSettings) { settings.ReconcileAfterDay = -time.Second },
		func(settings *ComputeSearchSettings) { settings.ReconcileAfterDay = 24 * time.Hour },
		func(settings *ComputeSearchSettings) { settings.ReconcileRepeatInterval = 0 },
		func(settings *ComputeSearchSettings) { settings.ReconcileConfirmInterval = 0 },
		func(settings *ComputeSearchSettings) {
			settings.ReconcileConfirmInterval = settings.ReconcileRepeatInterval + time.Second
		},
	} {
		settings := DefaultComputeSearchSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Fatalf("%s after the day, every %s and confirmed after %s validate", settings.ReconcileAfterDay, settings.ReconcileRepeatInterval, settings.ReconcileConfirmInterval)
		}
	}
}
