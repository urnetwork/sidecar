package computeservice_test

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/work"
)

type reconcileBillFunc func(ctx context.Context, day time.Time) (int64, error)

func (self reconcileBillFunc) BilledUsage(ctx context.Context, day time.Time) (int64, error) {
	return self(ctx, day)
}

func reconcileTestReader(costs []*model.ComputeProviderCostDay, payments []model.ComputeProviderPaymentDay) computeservice.ComputeReconcileReader {
	return computeservice.ComputeReconcileReader{
		ChargeDays: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeProviderCostDay, error) {
			return costs, nil
		},
		RecordedPaymentDays: func(ctx context.Context, start time.Time, end time.Time) ([]model.ComputeProviderPaymentDay, error) {
			return payments, nil
		},
	}
}

func TestReconcileFlagsAGapPastOnePercentForReview(t *testing.T) {
	day := time.Date(2026, time.November, 24, 0, 0, 0, 0, time.UTC)
	provider := computeservice.ComputeProviderCodeEngy
	for _, c := range []struct {
		cost   int64
		bill   int64
		review bool
	}{
		{cost: 10_000, bill: 10_100},
		{cost: 10_000, bill: 10_101, review: true},
		{cost: 10_000, bill: 9_900},
		{cost: 10_000, bill: 9_899, review: true},
		{cost: 0, bill: 0},
		{cost: 0, bill: 1, review: true},
		{cost: -10_000, bill: -9_900},
		{cost: math.MinInt64, bill: math.MaxInt64, review: true},
		{cost: math.MaxInt64, bill: math.MaxInt64},
	} {
		reader := reconcileTestReader([]*model.ComputeProviderCostDay{
			{Provider: int16(provider), Day: day, CostNanoUsd: c.cost},
		}, nil)
		billing := map[computeservice.ComputeProviderCode]computeservice.ComputeProviderBilling{
			provider: reconcileBillFunc(func(ctx context.Context, gotDay time.Time) (int64, error) {
				if !gotDay.Equal(day) || gotDay.Location() != time.UTC {
					t.Fatalf("bill for %v, want %v", gotDay, day)
				}
				return c.bill, nil
			}),
		}
		reconciler, err := computeservice.NewGammaReconciler(reader, billing, nil)
		if err != nil {
			t.Fatal(err)
		}
		report, err := reconciler.Reconcile(context.Background(), day, day.AddDate(0, 0, 1))
		if err != nil || report == nil || len(report.Providers) != 1 || report.WeekStart != nil {
			t.Fatalf("cost %d bill %d: report %+v, error %v", c.cost, c.bill, report, err)
		}
		entry := report.Providers[0]
		if entry.NeedsReview != c.review || entry.BillBasis != computeservice.ComputeReconcileBillExport ||
			entry.BilledNanoUsd == nil || *entry.BilledNanoUsd != c.bill {
			t.Errorf("cost %d bill %d: entry %+v, want review %v", c.cost, c.bill, entry, c.review)
		}
	}
}

func TestReconcileFlagsWeeklyMarginUnderFivePercent(t *testing.T) {
	day := time.Date(2026, time.November, 22, 0, 0, 0, 0, time.UTC)
	start, end := day.AddDate(0, 0, -6), day.AddDate(0, 0, 1)
	first, second := computeservice.ComputeProviderCodeChutes, computeservice.ComputeProviderCodeEngy
	paidOnly, refunded := computeservice.ComputeProviderCodeSaygm, computeservice.ComputeProviderCodeHippius
	reader := reconcileTestReader([]*model.ComputeProviderCostDay{
		{Provider: int16(second), Day: day, CostNanoUsd: 20},
		{Provider: int16(first), Day: start, CostNanoUsd: 60},
		{Provider: int16(second), Day: start, CostNanoUsd: 80},
		{Provider: int16(first), Day: day, CostNanoUsd: 40},
		{Provider: int16(refunded), Day: start, CostNanoUsd: -35},
	}, []model.ComputeProviderPaymentDay{
		{Provider: int16(second), Day: start, PaidNanoUsd: 96},
		{Provider: int16(paidOnly), Day: start, PaidNanoUsd: 10},
		{Provider: int16(first), Day: day, PaidNanoUsd: 95},
		{Provider: int16(refunded), Day: start, PaidNanoUsd: 6},
	})
	costDays := reader.ChargeDays
	reader.ChargeDays = func(ctx context.Context, gotStart time.Time, gotEnd time.Time) ([]*model.ComputeProviderCostDay, error) {
		if !gotStart.Equal(start) || !gotEnd.Equal(end) {
			t.Fatalf("charge window is [%v, %v), want [%v, %v)", gotStart, gotEnd, start, end)
		}
		return costDays(ctx, gotStart, gotEnd)
	}
	paymentDays := reader.RecordedPaymentDays
	reader.RecordedPaymentDays = func(ctx context.Context, gotStart time.Time, gotEnd time.Time) ([]model.ComputeProviderPaymentDay, error) {
		if !gotStart.Equal(start) || !gotEnd.Equal(end) {
			t.Fatalf("payment window is [%v, %v), want [%v, %v)", gotStart, gotEnd, start, end)
		}
		return paymentDays(ctx, gotStart, gotEnd)
	}
	reconciler, err := computeservice.NewGammaReconciler(reader, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := reconciler.Reconcile(context.Background(), day, end)
	if err != nil || report == nil || report.WeekStart == nil || !report.WeekStart.Equal(start) || len(report.Providers) != 2 {
		t.Fatalf("weekly report %+v, error %v", report, err)
	}
	want := []computeservice.ComputeProviderReconcileWeek{
		{Provider: first, CostNanoUsd: 100, PaidNanoUsd: 95, MarginNanoUsd: 5, MarginRateAvailable: true},
		{Provider: second, CostNanoUsd: 100, PaidNanoUsd: 96, MarginNanoUsd: 4, MarginRateAvailable: true, BelowMargin: true},
		{Provider: paidOnly, PaidNanoUsd: 10, MarginNanoUsd: -10},
		{Provider: refunded, CostNanoUsd: -35, PaidNanoUsd: 6, MarginNanoUsd: -41},
	}
	if !slices.Equal(report.WeekProviders, want) || report.Providers[0].PaidNanoUsd != 95 || report.Providers[1].PaidNanoUsd != 0 {
		t.Fatalf("weekly report %+v, daily providers %+v", report.WeekProviders, report.Providers)
	}
}

func TestReconcileRejectsWeeklyMarginSubtractionOverflow(t *testing.T) {
	day := time.Date(2026, time.November, 22, 0, 0, 0, 0, time.UTC)
	provider := int16(computeservice.ComputeProviderCodeEngy)
	reader := reconcileTestReader([]*model.ComputeProviderCostDay{
		{Provider: provider, Day: day, CostNanoUsd: math.MinInt64},
	}, []model.ComputeProviderPaymentDay{
		{Provider: provider, Day: day, PaidNanoUsd: 1},
	})
	reconciler, err := computeservice.NewGammaReconciler(reader, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := reconciler.Reconcile(context.Background(), day, day.AddDate(0, 0, 1))
	if !errors.Is(err, computeservice.ErrComputeReconcileData) || report != nil {
		t.Fatalf("report %+v, error %v", report, err)
	}
}

func TestReconcileReadsRecordedPayments(t *testing.T) {
	day := time.Date(2026, time.November, 24, 0, 0, 0, 0, time.UTC)
	paidOnly := computeservice.ComputeProviderCodeLium
	charged := computeservice.ComputeProviderCodeCathedral
	reader := reconcileTestReader([]*model.ComputeProviderCostDay{
		{Provider: int16(charged), Day: day, CostNanoUsd: 100},
		{Provider: int16(computeservice.ComputeProviderCodeParallel), Day: day, CostNanoUsd: 15},
	}, []model.ComputeProviderPaymentDay{
		{Provider: int16(charged), Day: day, PaidNanoUsd: 95},
		{Provider: int16(paidOnly), Day: day, PaidNanoUsd: 80},
	})
	reconciler, err := computeservice.NewGammaReconciler(reader, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := reconciler.Reconcile(context.Background(), day, day.AddDate(0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	want := []computeservice.ComputeProviderReconcileDay{
		{Provider: paidOnly, PaidNanoUsd: 80, BillBasis: computeservice.ComputeReconcileBillUnavailable},
		{Provider: charged, CostNanoUsd: 100, PaidNanoUsd: 95, BillBasis: computeservice.ComputeReconcileBillUnavailable},
	}
	if !slices.Equal(report.Providers, want) {
		t.Fatalf("providers %+v, want %+v", report.Providers, want)
	}
}

func TestReconcileSaysWhenTheBillWasReadAsBalanceDeltas(t *testing.T) {
	day := time.Date(2026, time.November, 24, 0, 0, 0, 0, time.UTC)
	first, second := computeservice.ComputeProviderCodeChutes, computeservice.ComputeProviderCodeEngy
	missingBalance := computeservice.ComputeProviderCodeSaygm
	reader := reconcileTestReader([]*model.ComputeProviderCostDay{
		{Provider: int16(first), Day: day, CostNanoUsd: 1_000},
		{Provider: int16(second), Day: day, CostNanoUsd: 10_000},
		{Provider: int16(missingBalance), Day: day, CostNanoUsd: 10_000},
	}, nil)
	var balanceReads []computeservice.ComputeProviderCode
	reader.BalanceDay = func(ctx context.Context, provider int16, gotDay time.Time) (*model.ComputeProviderBalanceDay, error) {
		if !gotDay.Equal(day) {
			t.Fatalf("balance day %v, want %v", gotDay, day)
		}
		code := computeservice.ComputeProviderCode(provider)
		balanceReads = append(balanceReads, code)
		if code == missingBalance {
			return nil, nil
		}
		return &model.ComputeProviderBalanceDay{OpeningNanoUsd: 6_000, ClosingNanoUsd: 5_500, CreditedNanoUsd: 500}, nil
	}
	billing := map[computeservice.ComputeProviderCode]computeservice.ComputeProviderBilling{
		first: reconcileBillFunc(func(ctx context.Context, day time.Time) (int64, error) {
			return 0, computeservice.ErrComputeNotOffered
		}),
		second: reconcileBillFunc(func(ctx context.Context, day time.Time) (int64, error) {
			return 150, errors.New("synthetic unavailable export")
		}),
	}
	reconciler, err := computeservice.NewGammaReconciler(reader, billing, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := reconciler.Reconcile(context.Background(), day, day.AddDate(0, 0, 1))
	if err != nil || report == nil || len(report.Providers) != 3 {
		t.Fatalf("report %+v, error %v", report, err)
	}
	estimate := report.Providers[0]
	if estimate.BillBasis != computeservice.ComputeReconcileBillBalanceDeltas || estimate.BilledNanoUsd == nil ||
		*estimate.BilledNanoUsd != 1_000 || estimate.NeedsReview {
		t.Fatalf("balance estimate %+v", estimate)
	}
	for _, entry := range report.Providers[1:] {
		if entry.BillBasis != computeservice.ComputeReconcileBillUnavailable || entry.BilledNanoUsd != nil || entry.NeedsReview {
			t.Errorf("unavailable bill %+v", entry)
		}
	}
	if !slices.Equal(balanceReads, []computeservice.ComputeProviderCode{first, missingBalance}) {
		t.Errorf("balance reads %v", balanceReads)
	}
}

func TestReconcileRejectsAnIncompleteLedger(t *testing.T) {
	day := time.Date(2026, time.November, 24, 0, 0, 0, 0, time.UTC)
	provider := computeservice.ComputeProviderCodeEngy
	row := model.ComputeProviderPaymentDay{Provider: int16(provider), Day: day, PaidNanoUsd: 5}
	for _, c := range []struct {
		rows []model.ComputeProviderPaymentDay
		err  error
	}{
		{rows: []model.ComputeProviderPaymentDay{row, row}},
		{rows: []model.ComputeProviderPaymentDay{row}, err: errors.New("synthetic partial response")},
	} {
		reader := reconcileTestReader(nil, nil)
		reader.RecordedPaymentDays = func(ctx context.Context, start time.Time, end time.Time) ([]model.ComputeProviderPaymentDay, error) {
			return c.rows, c.err
		}
		reconciler, err := computeservice.NewGammaReconciler(reader, map[computeservice.ComputeProviderCode]computeservice.ComputeProviderBilling{
			provider: reconcileBillFunc(func(ctx context.Context, day time.Time) (int64, error) {
				t.Fatal("a bill was read after the payment input failed")
				return 0, nil
			}),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		report, err := reconciler.Reconcile(context.Background(), day, day.AddDate(0, 0, 1))
		if !errors.Is(err, computeservice.ErrComputeReconcileData) || report != nil || strings.Contains(err.Error(), "synthetic partial response") {
			t.Fatalf("report %+v, error %v", report, err)
		}
	}
}

func TestReconcileRefusesBeforeTheUtcDayCloses(t *testing.T) {
	ctx := context.Background()
	day := time.Date(2026, time.November, 22, 0, 0, 0, 0, time.UTC)
	end := day.AddDate(0, 0, 1)
	var reads int
	reader := computeservice.ComputeReconcileReader{
		ChargeDays: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeProviderCostDay, error) {
			reads++
			return nil, nil
		},
		RecordedPaymentDays: func(ctx context.Context, start time.Time, end time.Time) ([]model.ComputeProviderPaymentDay, error) {
			reads++
			return nil, nil
		},
	}
	reconciler, err := computeservice.NewGammaReconciler(reader, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var runs int
	run := func(ctx context.Context, day time.Time) error {
		runs++
		return nil
	}
	for _, asOf := range []time.Time{day.Add(-time.Nanosecond), end.Add(-time.Nanosecond)} {
		report, err := reconciler.Reconcile(ctx, day, asOf)
		if !errors.Is(err, computeservice.ErrComputeReconcileData) || report != nil || reads != 0 {
			t.Fatalf("as of %v: reads %d, report %+v, error %v", asOf, reads, report, err)
		}
		if err := work.ComputeReconcileTask(ctx, day, asOf, run, run); !errors.Is(err, work.ErrComputeJobArgs) || runs != 0 {
			t.Fatalf("as of %v: runs %d, error %v", asOf, runs, err)
		}
	}
	report, err := reconciler.Reconcile(ctx, day, end)
	if err != nil || report == nil || report.WeekStart == nil || reads != 2 {
		t.Fatalf("as of %v: reads %d, report %+v, error %v", end, reads, report, err)
	}
	if err := work.ComputeReconcileTask(ctx, day, end, run, run); err != nil || runs != 2 {
		t.Fatalf("as of %v: runs %d, error %v", end, runs, err)
	}
}

func TestReconcileRunsSuppliedSteps(t *testing.T) {
	day := time.Date(2026, time.November, 24, 0, 0, 0, 0, time.UTC)
	asOf := day.AddDate(0, 0, 1)
	var calls []string
	readError := errors.New("synthetic provider read failed")
	searchError := errors.New("synthetic search balance failed")
	step := func(name string, err error) work.ComputeReconcileStep {
		return func(ctx context.Context, gotDay time.Time) error {
			if !gotDay.Equal(day) || gotDay.Location() != time.UTC {
				t.Fatalf("%s step for %v, want %v", name, gotDay, day)
			}
			calls = append(calls, name)
			return err
		}
	}
	err := work.ComputeReconcileTask(context.Background(), day, asOf, step("providers", readError), step("search", searchError), step("other", nil))
	if !errors.Is(err, readError) || !errors.Is(err, searchError) || !slices.Equal(calls, []string{"providers", "search", "other"}) {
		t.Fatalf("calls %v, error %v", calls, err)
	}
	calls = nil
	ctx, cancel := context.WithCancel(context.Background())
	err = work.ComputeReconcileTask(ctx, day, asOf, func(ctx context.Context, gotDay time.Time) error {
		cancel()
		return nil
	}, step("search", nil))
	if !errors.Is(err, context.Canceled) || len(calls) != 0 {
		t.Fatalf("after cancellation calls %v, error %v", calls, err)
	}
}
