package controller

// Refunds, adjustments, disputes and closure as the sidecar repo sees them (BAL-M12-14): what each refuses before any
// store is asked, whole cents, the refund's and the adjustment's keys, and the store subscriptions a closure names and
// what covers them. The paths on real PostgreSQL and Redis run in server/computet3/compute_refund_t3_test.go.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// A refund, a charge's refund, an adjustment, a dispute and a closure the ledger cannot take are refused before the
// database is asked.
func TestComputeRefundsRefuseBeforeAnyStore(t *testing.T) {
	env := newTestLedgerEnv()
	settings := model.DefaultComputeLedgerSettings()
	ctx := context.Background()
	networkId := sidecar.NewId()
	if _, err := ComputeRefundLot(env, ctx, settings, &ComputeRefundLotRequest{NetworkId: networkId}); !errors.Is(err, ErrComputeRefundArgs) {
		t.Errorf("a refund with no lot: %v", err)
	}
	if ComputeRegisteredStripeRefunds() == nil {
		if _, err := ComputeRefundLot(env, ctx, settings, &ComputeRefundLotRequest{NetworkId: networkId, LotId: sidecar.NewId()}); !errors.Is(err, ErrComputeStripeRefundUnavailable) {
			t.Errorf("a refund with no Stripe refunds: %v", err)
		}
	}
	if err := ComputeRefundSend(env, ctx, sidecar.Id{}); !errors.Is(err, ErrComputeRefundArgs) {
		t.Errorf("an owed refund of no lot: %v", err)
	}
	if ComputeRegisteredStripeRefunds() == nil {
		if err := ComputeRefundSend(env, ctx, sidecar.NewId()); !errors.Is(err, ErrComputeStripeRefundUnavailable) {
			t.Errorf("an owed refund with no Stripe refunds: %v", err)
		}
	}
	for name, request := range map[string]*ComputeRefundChargeRequest{
		"no charge":         {},
		"a negative amount": {ChargeId: sidecar.NewId(), AmountNanoUsd: -1},
		"a negative cost":   {ChargeId: sidecar.NewId(), CostBackNanoUsd: -1},
	} {
		if _, err := ComputeRefundCharge(env, ctx, settings, request); !errors.Is(err, ErrComputeRefundArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	caseId := sidecar.NewId()
	for name, request := range map[string]*ComputeAdjustRequest{
		"no network":       {CaseId: caseId, Number: 1, AmountNanoUsd: 1},
		"no case":          {NetworkId: networkId, Number: 1, AmountNanoUsd: 1},
		"nothing":          {NetworkId: networkId, CaseId: caseId, Number: 1},
		"past the cap":     {NetworkId: networkId, CaseId: caseId, Number: 1, AmountNanoUsd: settings.BalanceCapNanoUsd + 1},
		"a credit past it": {NetworkId: networkId, CaseId: caseId, Number: 1, AmountNanoUsd: -settings.BalanceCapNanoUsd - 1},
	} {
		if _, err := ComputeAdjust(env, ctx, settings, request); !errors.Is(err, ErrComputeRefundArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, request := range map[string]*ComputeDisputeRequest{
		"no request":       {NetworkId: networkId, Provider: 1},
		"no provider":      {NetworkId: networkId, RequestId: sidecar.NewId()},
		"a negative count": {NetworkId: networkId, RequestId: sidecar.NewId(), Provider: 1, DeviceUnits: model.ComputeUnits{InputTokens: -1}},
	} {
		if _, err := ComputeDispute(env, ctx, settings, request); !errors.Is(err, ErrComputeRefundArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ComputeCloseNetwork(env, ctx, settings, sidecar.Id{}, nil); !errors.Is(err, ErrComputeRefundArgs) {
		t.Errorf("a closure of no network: %v", err)
	}
	if _, err := ComputeStoreSubscriptionsOf(env, ctx, settings, sidecar.Id{}); !errors.Is(err, ErrComputeRefundArgs) {
		t.Errorf("the store subscriptions of no network: %v", err)
	}
	if env.db.callCount != 0 {
		t.Fatalf("a refused call asked the database %d times", env.db.callCount)
	}
}

// Whole cents round down, so a part of a cent never goes back to a card; a refund's key is its charge's alone and an
// adjustment's its case's and number's.
func TestComputeRefundCentsAndKeys(t *testing.T) {
	for nanoUsd, cents := range map[int64]int64{0: 0, 9_999_999: 0, 10_000_000: 1, 4_996_000_000: 499, -5: 0} {
		if got := computeWholeCents(nanoUsd); got != cents {
			t.Errorf("%d nano-USD is %d cents, want %d", nanoUsd, got, cents)
		}
	}
	chargeId, caseId := sidecar.NewId(), sidecar.NewId()
	if ComputeOpKeyForRefund(chargeId) != ComputeOpKeyForRefund(chargeId) || ComputeOpKeyForRefund(chargeId) == ComputeOpKeyForRefund(sidecar.NewId()) {
		t.Error("a refund's key is not its charge's alone")
	}
	if ComputeOpKeyForAdjustment(caseId, 1) == ComputeOpKeyForAdjustment(caseId, 2) {
		t.Error("two numbers of a case share a key")
	}
}

// A closure's store subscriptions are the monthly row's, an App Store one by its original transaction id and a Play one
// by its token, and each App Store monthly grant within the window, newest first, once; other markets, kinds and older
// grants name none, and more grants than the count read as truncated.
func TestComputeStoreSubscriptionsNameTheRowAndRecentAppStoreGrants(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	settings.ClosureStoreGrantMaxCount = 3
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	networkId := sidecar.NewId()
	lot := func(kind model.ComputeLotKind, market model.ComputeMarket, marketRef string, age time.Duration) *model.ComputeLot {
		return &model.ComputeLot{LotId: sidecar.NewId(), NetworkId: networkId, Kind: kind, Market: market, MarketRef: marketRef, CreateTime: now.Add(-age)}
	}
	day := 24 * time.Hour
	lots := []*model.ComputeLot{
		lot(model.ComputeLotKindSubscription, model.ComputeMarketAppStore, "t-old", settings.ClosureStoreWindow+time.Second),
		lot(model.ComputeLotKindSubscription, model.ComputeMarketAppStore, "t-31", 31*day),
		lot(model.ComputeLotKindSubscription, model.ComputeMarketAppStore, "t-1", day),
		lot(model.ComputeLotKindPurchase, model.ComputeMarketAppStore, "t-consumable", day),
		lot(model.ComputeLotKindSubscription, model.ComputeMarketGooglePlay, "GPA.1", day),
		lot(model.ComputeLotKindSubscription, model.ComputeMarketStripe, "pi_x", day),
	}
	storeRef := "1000"
	apple := &model.ComputeAutoRenew{NetworkId: networkId, Mode: model.ComputeAutoRenewModeMonthly, Market: model.ComputeMarketAppStore, StoreRef: &storeRef}
	got := computeStoreSubscriptionsOf(settings, apple, nil, lots, now)
	if !slices.Equal(got.AppStoreTransactionIds, []string{"1000", "t-1", "t-31"}) || len(got.GooglePlayPurchaseTokens) != 0 || got.Truncated {
		t.Fatalf("an App Store plan: %+v", got)
	}
	token := "token-a"
	play := &model.ComputeAutoRenew{NetworkId: networkId, Mode: model.ComputeAutoRenewModeMonthly, Market: model.ComputeMarketGooglePlay, StoreRef: &token}
	got = computeStoreSubscriptionsOf(settings, play, nil, nil, now)
	if len(got.AppStoreTransactionIds) != 0 || !slices.Equal(got.GooglePlayPurchaseTokens, []string{"token-a"}) || got.Truncated {
		t.Fatalf("a Play plan: %+v", got)
	}
	// a grant named twice, as a plan change and its own row might, is asked about once
	lots = append(lots, lot(model.ComputeLotKindSubscription, model.ComputeMarketAppStore, "t-1", 2*day))
	got = computeStoreSubscriptionsOf(settings, nil, nil, lots, now)
	if !slices.Equal(got.AppStoreTransactionIds, []string{"t-1", "t-31"}) || got.Truncated {
		t.Fatalf("a grant twice: %+v", got)
	}
	lots = append(lots, lot(model.ComputeLotKindSubscription, model.ComputeMarketAppStore, "t-2", 3*day))
	got = computeStoreSubscriptionsOf(settings, nil, nil, lots, now)
	if !slices.Equal(got.AppStoreTransactionIds, []string{"t-1", "t-2"}) || !got.Truncated {
		t.Fatalf("past the count: %+v", got)
	}
	settings.ClosureStoreGrantMaxCount = 0
	if got := computeStoreSubscriptionsOf(settings, nil, nil, lots, now); len(got.AppStoreTransactionIds) != 0 || !got.Truncated {
		t.Fatalf("a count of none: %+v", got)
	}
}

// What a closure finds is covered only by a read that names every subscription of it: none needs nothing, nil and a
// truncated read cover none, and one subscription more than was checked refuses.
func TestComputeStoreSubscriptionsCoveredOnlyByWhatWasChecked(t *testing.T) {
	none := &ComputeStoreSubscriptions{}
	checked := &ComputeStoreSubscriptions{AppStoreTransactionIds: []string{"1000", "t-1"}, GooglePlayPurchaseTokens: []string{"token-a"}}
	if !none.coveredBy(nil) || !none.coveredBy(checked) {
		t.Fatal("a network with no store subscription needs nothing covered")
	}
	for name, c := range map[string]struct {
		found   *ComputeStoreSubscriptions
		covered *ComputeStoreSubscriptions
		want    bool
	}{
		"the same":             {checked, checked, true},
		"fewer":                {&ComputeStoreSubscriptions{AppStoreTransactionIds: []string{"t-1"}}, checked, true},
		"nothing checked":      {checked, nil, false},
		"a grant since":        {&ComputeStoreSubscriptions{AppStoreTransactionIds: []string{"t-0", "1000", "t-1"}}, checked, false},
		"a Play plan since":    {&ComputeStoreSubscriptions{GooglePlayPurchaseTokens: []string{"token-b"}}, checked, false},
		"a truncated find":     {&ComputeStoreSubscriptions{Truncated: true}, checked, false},
		"a truncated checking": {&ComputeStoreSubscriptions{AppStoreTransactionIds: []string{"t-1"}}, &ComputeStoreSubscriptions{AppStoreTransactionIds: []string{"t-1"}, Truncated: true}, false},
	} {
		if got := c.found.coveredBy(c.covered); got != c.want {
			t.Errorf("%s: covered %v, want %v", name, got, c.want)
		}
	}
}

// Another plan's store subscription may still bill beside the network's plan (compute_other_plan.go), so a closure
// covers it with the plan's own.
func TestComputeStoreSubscriptionsNameTheOtherPlans(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	subscriptionId := "sub_a"
	monthly := &model.ComputeAutoRenew{Mode: model.ComputeAutoRenewModeMonthly, Enabled: true, Market: model.ComputeMarketStripe, StripeSubscriptionId: &subscriptionId}
	got := computeStoreSubscriptionsOf(settings, monthly, []*model.ComputeOtherPlan{
		testOtherPlan(model.ComputeMarketAppStore, "1000", now.AddDate(0, -1, 0), now, true),
		testOtherPlan(model.ComputeMarketGooglePlay, "token-a", now.AddDate(0, -1, 0), now, true),
		testOtherPlan(model.ComputeMarketStripe, "sub_b", now.AddDate(0, -1, 0), now, true),
	}, nil, now)
	if !slices.Equal(got.AppStoreTransactionIds, []string{"1000"}) || !slices.Equal(got.GooglePlayPurchaseTokens, []string{"token-a"}) || got.Truncated {
		t.Fatalf("the other plans' subscriptions: %+v", got)
	}
	if got.coveredBy(&ComputeStoreSubscriptions{AppStoreTransactionIds: []string{"1000"}}) {
		t.Fatal("a closure covered Google Play's other plan without asking it")
	}
}

// What of a lot can go back to its card: a Stripe purchase's or plan grant's whole cents within 30 days, never past
// what the network can spend, once a lot; nothing of a store's, a promotion, a support credit, a pay-as-you-go block
// or a reversed one.
func TestComputeLotRefundable(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	bought := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	until := bought.Add(settings.RefundWindow)
	lotOf := func(change func(lot *model.ComputeLot)) *model.ComputeLot {
		lot := &model.ComputeLot{LotId: sidecar.NewId(), Kind: model.ComputeLotKindPurchase, Market: model.ComputeMarketStripe,
			AmountNanoUsd: 25 * model.ComputeCreditNanoUsd, RemainingNanoUsd: 20_005_000_000, CreateTime: bought}
		if change != nil {
			change(lot)
		}
		return lot
	}
	none := int64(0)
	for name, step := range map[string]struct {
		lot       *model.ComputeLot
		available int64
		now       time.Time
		want      int64
	}{
		"its whole cents":           {lotOf(nil), 100 * model.ComputeCreditNanoUsd, bought, 20_000_000_000},
		"a plan's grant":            {lotOf(func(lot *model.ComputeLot) { lot.Kind = model.ComputeLotKindSubscription }), 100 * model.ComputeCreditNanoUsd, bought, 20_000_000_000},
		"no more than is available": {lotOf(nil), 7_349_999_999, bought, 7_340_000_000},
		"nothing available":         {lotOf(nil), 0, bought, 0},
		"below zero":                {lotOf(nil), -model.ComputeCreditNanoUsd, bought, 0},
		"its last moment":           {lotOf(nil), 100 * model.ComputeCreditNanoUsd, until.Add(-time.Nanosecond), 20_000_000_000},
		"past its 30 days":          {lotOf(nil), 100 * model.ComputeCreditNanoUsd, until, 0},
		"spent but for a part of a cent": {lotOf(func(lot *model.ComputeLot) { lot.RemainingNanoUsd = 9_999_999 }),
			100 * model.ComputeCreditNanoUsd, bought, 0},
		"refunded before": {lotOf(func(lot *model.ComputeLot) { lot.RefundedNanoUsd = &none }), 100 * model.ComputeCreditNanoUsd, bought, 0},
		"reversed":        {lotOf(func(lot *model.ComputeLot) { lot.ReversedTime = &bought }), 100 * model.ComputeCreditNanoUsd, bought, 0},
		"a store's":       {lotOf(func(lot *model.ComputeLot) { lot.Market = model.ComputeMarketAppStore }), 100 * model.ComputeCreditNanoUsd, bought, 0},
		"a coin's":        {lotOf(func(lot *model.ComputeLot) { lot.Market = model.ComputeMarketCrypto }), 100 * model.ComputeCreditNanoUsd, bought, 0},
		"a promotion": {lotOf(func(lot *model.ComputeLot) {
			lot.Kind, lot.Market = model.ComputeLotKindPromotion, model.ComputeMarketPromotion
		}), 100 * model.ComputeCreditNanoUsd, bought, 0},
		"a support credit": {lotOf(func(lot *model.ComputeLot) {
			lot.Kind, lot.Market = model.ComputeLotKindAdjustment, model.ComputeMarketManual
		}), 100 * model.ComputeCreditNanoUsd, bought, 0},
		"a pay-as-you-go block": {lotOf(func(lot *model.ComputeLot) { lot.Kind = model.ComputeLotKindPaygoBlock }), 100 * model.ComputeCreditNanoUsd, bought, 0},
	} {
		back := computeLotRefundableOf(settings, step.lot, step.available, step.now)
		if step.want == 0 {
			if back != nil {
				t.Errorf("%s: %+v can go back", name, back)
			}
			continue
		}
		if back == nil || back.AmountNanoUsd != step.want || !back.UntilTime.Equal(until) {
			t.Errorf("%s: %+v, want %d until %v", name, back, step.want, until)
		}
	}
}
