package computeservice

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/sidecartest"
)

type testReconcileGauge map[string]float64

func (self testReconcileGauge) Set(value float64, labelValues ...string) {
	self[labelValues[0]] = value
}

// What the monitor's two pages read: the newest day's gap and the newest whole week's margin by provider, not a number
// where there is no bill or no charge. A read that fails changes neither, and a day without a bill leaves the gap of the
// last one compared.
func TestTheReconciliationsGauges(t *testing.T) {
	const usd int64 = 1_000_000_000
	// a Wednesday, so the week ended on the Sunday before
	clock := sidecartest.NewFakeClock(time.Date(2026, 11, 25, 5, 0, 0, 0, time.UTC))
	tuesday, sunday := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	chutes, cathedral := int16(ComputeProviderCodeChutes), int16(ComputeProviderCodeCathedral)
	charges := []*model.ComputeProviderCostDay{
		{Provider: chutes, Day: tuesday, CostNanoUsd: 8 * usd}, {Provider: cathedral, Day: tuesday, CostNanoUsd: 3 * usd},
		{Provider: chutes, Day: sunday, CostNanoUsd: 100 * usd},
	}
	var readErr error
	unread := false
	settings := DefaultGammaReconcileSettings()
	reconciler, err := NewGammaReconciler(ComputeReconcileReader{
		ChargeDays: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeProviderCostDay, error) {
			within := []*model.ComputeProviderCostDay{}
			for _, charge := range charges {
				if !charge.Day.Before(start) && charge.Day.Before(end) {
					within = append(within, charge)
				}
			}
			return within, readErr
		},
		RecordedPaymentDays: func(ctx context.Context, start time.Time, end time.Time) ([]model.ComputeProviderPaymentDay, error) {
			if start.After(sunday) || !sunday.Before(end) {
				return nil, nil
			}
			return []model.ComputeProviderPaymentDay{{Provider: chutes, Day: sunday, PaidNanoUsd: 97 * usd}, {Provider: cathedral, Day: sunday, PaidNanoUsd: usd}}, nil
		},
		BalanceDay: func(ctx context.Context, provider int16, day time.Time) (*model.ComputeProviderBalanceDay, error) {
			if provider != chutes || unread {
				return nil, nil
			}
			return &model.ComputeProviderBalanceDay{OpeningNanoUsd: 50 * usd, ClosingNanoUsd: 40 * usd}, nil
		},
	}, map[ComputeProviderCode]ComputeProviderBilling{ComputeProviderCodeChutes: nil}, settings)
	if err != nil {
		t.Fatal(err)
	}
	gap, margin := testReconcileGauge{}, testReconcileGauge{}
	run := &ComputeReconcileRun{reconciler: reconciler, gap: gap, margin: margin,
		args: ComputeReconcileRunArgs{Settings: settings, Clock: clock, Log: sidecar.NewNoopLogger()}}
	if err := run.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	near := func(value float64, want float64) bool { return math.Abs(value-want) < 1e-9 }
	if !near(gap["chutes"], 0.25) || !math.IsNaN(gap["cathedral"]) || len(gap) != 2 {
		t.Fatalf("the gaps read %v", gap)
	}
	if !near(margin["chutes"], 0.03) || !math.IsNaN(margin["cathedral"]) || len(margin) != 2 {
		t.Fatalf("the margins read %v", margin)
	}

	readErr = errors.New("the store is away")
	if err := run.Publish(t.Context()); err == nil || !near(gap["chutes"], 0.25) || !near(margin["chutes"], 0.03) {
		t.Fatalf("a failed read answered %v and left %v and %v", err, gap, margin)
	}
	readErr = nil

	// a day later nothing was charged at Cathedral, and Chutes took ten dollars for nothing we charged
	clock.AdvanceTo(clock.Now().AddDate(0, 0, 1))
	if err := run.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !near(gap["chutes"], 1) || !math.IsNaN(gap["cathedral"]) {
		t.Fatalf("a day later the gaps read %v", gap)
	}

	// the next day nobody read Chutes' balance, which clears no page
	unread = true
	clock.AdvanceTo(clock.Now().AddDate(0, 0, 1))
	if err := run.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !near(gap["chutes"], 1) || !math.IsNaN(gap["cathedral"]) {
		t.Fatalf("after a day without a bill the gaps read %v", gap)
	}
	unread = false
	clock.AdvanceTo(clock.Now().AddDate(0, 0, 1))
	charges = append(charges, &model.ComputeProviderCostDay{Provider: chutes, Day: tuesday.AddDate(0, 0, 3), CostNanoUsd: 10 * usd})
	if err := run.Publish(t.Context()); err != nil || !near(gap["chutes"], 0) {
		t.Fatalf("a day that balances left the gaps %v, %v", gap, err)
	}
}

// A review's amount is held at the largest there is rather than wrapping to the other sign.
func TestComputeReconcileGapNanoUsd(t *testing.T) {
	for _, c := range []struct{ billed, cost, want int64 }{
		{12, 10, 2}, {10, 12, -2}, {math.MaxInt64, -1, math.MaxInt64}, {math.MinInt64, 1, math.MinInt64},
	} {
		if gap := computeReconcileGapNanoUsd(c.billed, c.cost); gap != c.want {
			t.Errorf("billed %d against %d: %d, want %d", c.billed, c.cost, gap, c.want)
		}
	}
}
