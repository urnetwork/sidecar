package controller

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// What the monthly row and the tier row say together: the plan in force renews, another waits, or none renews.
func TestComputeTierRenews(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	start := time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	end, after := start.AddDate(0, 1, 0), start.AddDate(0, 2, 0)
	mini, pro, ultra := sidecar.ComputeTierMini, sidecar.ComputeTierPro, sidecar.ComputeTierUltra
	for _, test := range []struct {
		name   string
		renews sidecar.ComputeTier
		waits  *time.Time
		edit   func(monthly *model.ComputeAutoRenew, tier *model.ComputeTier)
		want   sidecar.ComputeTier
		start  time.Time
	}{
		{name: "the plan in force", renews: pro, want: pro, start: end},
		{name: "a smaller one waits", renews: mini, waits: &end, want: mini, start: end},
		{name: "a larger one waits", renews: ultra, waits: &end, want: ultra, start: end},
		{name: "one waits past a renewal under way", renews: mini, waits: &after, want: mini, start: after},
		{name: "a larger one was charged today", renews: ultra, want: pro, start: end},
		{name: "the renewal it waited for was charged", renews: ultra, waits: &start, want: pro, start: end},
		{name: "a smaller one from before the time was kept", renews: mini, want: mini, start: end},
		{name: "a store's next plan", renews: ultra, edit: func(monthly *model.ComputeAutoRenew, tier *model.ComputeTier) {
			ref := "store_synthetic"
			monthly.Market, monthly.StripeSubscriptionId, monthly.StoreRef = model.ComputeMarketAppStore, nil, &ref
			tier.Market, tier.MarketRef = model.ComputeMarketAppStore, ref
		}, want: ultra, start: end},
		{name: "set to end", renews: mini, waits: &end, edit: func(monthly *model.ComputeAutoRenew, tier *model.ComputeTier) {
			tier.State = model.ComputeTierStateEnding
		}},
		{name: "turned off", renews: pro, edit: func(monthly *model.ComputeAutoRenew, tier *model.ComputeTier) { monthly.Enabled = false }},
		{name: "another subscription", renews: mini, waits: &end, edit: func(monthly *model.ComputeAutoRenew, tier *model.ComputeTier) {
			tier.MarketRef = "sub_synthetic_other"
		}},
	} {
		product, ok := computeTierProduct(settings, test.renews)
		if !ok {
			t.Fatalf("%s: no product", test.name)
		}
		credits, subscriptionId := product.ComputeCredits, "sub_synthetic"
		monthly := &model.ComputeAutoRenew{
			Mode: model.ComputeAutoRenewModeMonthly, Enabled: true, Market: model.ComputeMarketStripe,
			StripeSubscriptionId: &subscriptionId, MonthlyCredits: &credits, MonthlyStartTime: test.waits,
		}
		tier := &model.ComputeTier{
			Tier: model.ComputeTierLevelPro, Market: model.ComputeMarketStripe, MarketRef: subscriptionId,
			PeriodStart: start, PeriodEnd: end, State: model.ComputeTierStateActive,
		}
		if test.edit != nil {
			test.edit(monthly, tier)
		}
		renews, from := computeTierRenews(settings, monthly, tier)
		if renews != test.want || !from.Equal(test.start) {
			t.Errorf("%s: %q from %s, want %q from %s", test.name, renews, from, test.want, test.start)
		}
		if waits := computeTierWaits(settings, monthly, tier); waits != (test.want != 0 && test.want != pro) {
			t.Errorf("%s: a change waits: %v", test.name, waits)
		}
	}
	if renews, _ := computeTierRenews(settings, nil, nil); renews != 0 {
		t.Errorf("no plan renews as %q", renews)
	}
}

// A request names the plan from the renewal and another one that renews now, alone; and a record its subscription, its
// plan and its time, before anything is read.
func TestComputeTierRenewalArgs(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	networkId, memberId := sidecar.NewId(), sidecar.NewId()
	mini, pro := sidecar.ComputeTierMini, sidecar.ComputeTierPro
	for name, test := range map[string]struct {
		request ComputeCheckoutRequest
		ok      bool
	}{
		"a change":                          {request: ComputeCheckoutRequest{Tier: mini, AtRenewal: true, RenewsTier: pro}, ok: true},
		"one that doesn't renew":            {request: ComputeCheckoutRequest{Tier: mini, AtRenewal: true}, ok: true},
		"to itself":                         {request: ComputeCheckoutRequest{Tier: mini, AtRenewal: true, RenewsTier: mini}},
		"a tier not sold":                   {request: ComputeCheckoutRequest{Tier: mini, AtRenewal: true, RenewsTier: 4}},
		"credit":                            {request: ComputeCheckoutRequest{Credits: 25, AtRenewal: true}},
		"what renews without a renewal":     {request: ComputeCheckoutRequest{Tier: mini, RenewsTier: pro}},
		"a change with a mode of paying it": {request: ComputeCheckoutRequest{Tier: mini, AtRenewal: true, RenewsTier: pro, AutoRenew: model.ComputeAutoRenewModeThreshold}},
	} {
		test.request.NetworkId, test.request.MemberId = networkId, memberId
		if err := computeCheckoutCheck(settings, &test.request); (err == nil) != test.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	env := newTestLedgerEnv()
	for name, record := range map[string]struct {
		subscriptionId string
		tier           sidecar.ComputeTier
		start          time.Time
	}{
		"no subscription": {tier: mini, start: time.Now()},
		"no tier":         {subscriptionId: "sub_synthetic", start: time.Now()},
		"no time":         {subscriptionId: "sub_synthetic", tier: mini},
	} {
		if err := ComputeTierRenewalRecord(env, context.Background(), settings, networkId, record.subscriptionId, record.tier, record.start); err == nil || env.db.callCount != 0 {
			t.Errorf("%s: %v after %d calls", name, err, env.db.callCount)
		}
	}
}
