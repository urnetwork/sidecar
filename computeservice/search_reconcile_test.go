package computeservice

// The day's reconciliation and the volume review (SRCH-M13-09; DESIGN-COMPUTE §21.8, §21.10): the signer's totals
// against the day's kind-6 charges, the unattributed expense and its page, a gap settled in the customer's favor, a
// month as its days add up, and the networks flagged for spending their cap day after day soon after a first purchase.

import (
	"context"
	"errors"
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
