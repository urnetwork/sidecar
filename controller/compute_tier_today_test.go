package controller

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// While a plan waits for the renewal, a plan asked for today is an upgrade from the one that the month was paid at: that
// difference is held to the network's limits, and the plan that waits can be had today. Counted from the waiting plan's
// price, which nobody paid, a move would pass the limits unseen (DESIGN-COMPUTE 48.6).
func TestComputeTierTodayCountsFromWhatWasPaid(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	const mini, pro, ultra = sidecar.ComputeTierMini, sidecar.ComputeTierPro, sidecar.ComputeTierUltra
	product := func(tier sidecar.ComputeTier) *sidecar.ComputeStoreProduct {
		sold, ok := computeTierProduct(settings, tier)
		if !ok {
			t.Fatalf("%s is not sold", tier.Name())
		}
		return sold
	}
	now := time.Date(2027, time.March, 10, 0, 0, 0, 0, time.UTC)
	end := now.AddDate(0, 0, 20)
	ref := "sub_example"
	for _, c := range []struct {
		label               string
		paid, renews, today sidecar.ComputeTier
		waits               bool
		market              model.ComputeMarket
		ref                 string
		want                int64
		asWaits             bool
	}{
		{"the waiting plan today", mini, ultra, ultra, true, model.ComputeMarketStripe, ref, product(ultra).PriceNanoUsd - product(mini).PriceNanoUsd, true},
		{"a plan between the two", mini, ultra, pro, true, model.ComputeMarketStripe, ref, product(pro).PriceNanoUsd - product(mini).PriceNanoUsd, true},
		{"a smaller one waits, and the paid one is kept", pro, mini, pro, true, model.ComputeMarketStripe, ref, 0, true},
		{"a smaller one waits, and a larger one today", pro, mini, ultra, true, model.ComputeMarketStripe, ref, product(ultra).PriceNanoUsd - product(pro).PriceNanoUsd, true},
		{"renewed as the plan that waited", ultra, ultra, ultra, true, model.ComputeMarketStripe, ref, 0, false},
		// an upgrade of today whose invoice isn't recorded: the same plan again is on already
		{"nothing waits", mini, ultra, ultra, false, model.ComputeMarketStripe, ref, 0, false},
		{"another subscription's month", mini, ultra, ultra, true, model.ComputeMarketStripe, "sub_other", 0, false},
		{"a store's month", mini, ultra, ultra, true, model.ComputeMarketAppStore, ref, 0, false},
	} {
		row := &model.ComputeAutoRenew{MonthlyCredits: &product(c.renews).ComputeCredits, StripeSubscriptionId: &ref}
		if c.waits {
			row.MonthlyStartTime = &end
		}
		period := &model.ComputeTier{Tier: ComputeTierLevelOf(c.paid), Market: c.market, MarketRef: c.ref, PeriodEnd: end, State: model.ComputeTierStateActive}
		if got := computeTierPurchaseNanoUsd(settings, product(c.today), ref, row, period, now); got != c.want {
			t.Errorf("%s: counts %d, want %d", c.label, got, c.want)
		}
		if got := computeMonthlyWaits(row, period, c.renews, now); got != c.asWaits {
			t.Errorf("%s: waits %t, want %t", c.label, got, c.asWaits)
		}
	}
	row := &model.ComputeAutoRenew{MonthlyStartTime: &end, StripeSubscriptionId: &ref}
	if computeMonthlyWaits(row, nil, ultra, now) {
		t.Error("a plan waits with no month under way")
	}
	// the month is over and its renewal unpaid or declined: the plan is on, and nothing more is sold of it
	month := &model.ComputeTier{Tier: ComputeTierLevelOf(mini), Market: model.ComputeMarketStripe, MarketRef: ref, PeriodEnd: end, State: model.ComputeTierStateRetry}
	if !computeMonthlyWaits(row, month, ultra, end.Add(-time.Second)) || computeMonthlyWaits(row, month, ultra, end) {
		t.Error("a plan waits for the end of the paid month, and no longer")
	}
}
