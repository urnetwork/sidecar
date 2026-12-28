package controller

// Auto-renew as the sidecar repo sees it (BAL-M12-11): threshold's figures and their bounds, the day's and month's
// counts rolling over at UTC midnight and month, a top-up's idempotency key fixed by its network, day, attempt and pack,
// the run's cursor round trip, what a change refuses before any store is asked, and what a store subscription's report
// does to the network's monthly row. The runs on real PostgreSQL and Redis, with a fake Stripe and clock, are
// server/computet3/compute_auto_renew_t3_test.go's.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// A zero figure takes the fallback's; T and L stay within the balance cap, P is a positive pack up to the largest one
// sold, and L holds at least one P.
func TestComputeThresholdFiguresKeepTheirBounds(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	defaults := computeThresholdDefaults(settings)
	figures, err := computeThresholdFiguresOf(settings, defaults, 0, 0, 0)
	if err != nil || *figures != *defaults {
		t.Fatalf("all zero: %+v %v", figures, err)
	}
	if figures, err := computeThresholdFiguresOf(settings, defaults, 7*model.ComputeCreditNanoUsd, 30, 0); err != nil ||
		figures.belowNanoUsd != 7*model.ComputeCreditNanoUsd || figures.packCredits != 30 || figures.monthLimitNanoUsd != settings.ThresholdMonthLimitNanoUsd {
		t.Fatalf("T and P given: %+v %v", figures, err)
	}
	for name, args := range map[string][3]int64{
		"a pack past the largest":   {0, 501, 0},
		"L below one P":             {0, 100, 50 * model.ComputeCreditNanoUsd},
		"T past the cap":            {settings.BalanceCapNanoUsd + 1, 0, 0},
		"L past the cap":            {0, 0, settings.BalanceCapNanoUsd + 1},
		"a negative T":              {-1, 0, 0},
		"a pack below one credit":   {0, -1, 0},
		"L below the default's one": {0, 0, model.ComputeCreditNanoUsd},
	} {
		if _, err := computeThresholdFiguresOf(settings, defaults, args[0], args[1], args[2]); !errors.Is(err, ErrComputeAutoRenewArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The day's top-ups and failures count only on their UTC day and the month's sum only in its UTC month, so a run after
// midnight starts the day at zero.
func TestComputeThresholdCountsRollOverInUtc(t *testing.T) {
	day := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	month := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	row := &model.ComputeAutoRenew{TopUpDay: &day, TopUpDayCount: 2, FailureDayCount: 1, TopUpMonth: &month, TopUpMonthNanoUsd: 40}
	if counts := computeThresholdCountsOf(row, time.Date(2026, 11, 30, 23, 59, 0, 0, time.UTC)); counts.topUpsToday != 2 || counts.failuresToday != 1 || counts.monthNanoUsd != 40 {
		t.Errorf("the same day: %+v", counts)
	}
	if counts := computeThresholdCountsOf(row, time.Date(2026, 12, 1, 0, 0, 1, 0, time.UTC)); counts.topUpsToday != 0 || counts.failuresToday != 0 || counts.monthNanoUsd != 0 {
		t.Errorf("past UTC midnight into a new month: %+v", counts)
	}
	// 23:30 at UTC-8 on November 30 is December 1 in UTC
	if counts := computeThresholdCountsOf(row, time.Date(2026, 11, 30, 23, 30, 0, 0, time.FixedZone("UTC-8", -8*60*60))); counts.topUpsToday != 0 {
		t.Errorf("a zone's evening read in its own day: %+v", counts)
	}
	written := &model.ComputeAutoRenew{}
	(&computeThresholdCounts{topUpsToday: 1, monthNanoUsd: 20}).into(written, time.Date(2026, 11, 30, 13, 0, 0, 0, time.UTC))
	if !written.TopUpDay.Equal(day) || !written.TopUpMonth.Equal(month) || written.TopUpDayCount != 1 || written.TopUpMonthNanoUsd != 20 {
		t.Errorf("written: %+v", written)
	}
}

// A top-up's key is a function of its network, UTC day, attempt and pack alone, so a run retried after a crash sends
// the same one and another attempt or pack another.
func TestComputeTopUpKeyIsFixedByItsAttempt(t *testing.T) {
	networkId := sidecar.NewId()
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	key := computeTopUpKey(networkId, now, 1, 20)
	if computeTopUpKey(networkId, now.Add(13*time.Hour), 1, 20) != key {
		t.Error("one UTC day's attempt changed its key")
	}
	for _, other := range []string{
		computeTopUpKey(networkId, now.Add(14*time.Hour), 1, 20),
		computeTopUpKey(networkId, now, 2, 20),
		computeTopUpKey(networkId, now, 1, 25),
		computeTopUpKey(sidecar.NewId(), now, 1, 20),
	} {
		if other == key {
			t.Errorf("another attempt shares the key %s", key)
		}
	}
}

// A run's cursor comes back from its args, and empty args begin a pass.
func TestComputeAutoRenewCursorRoundTrips(t *testing.T) {
	if cursor, err := ParseComputeAutoRenewCursor(nil); err != nil || cursor != nil {
		t.Fatalf("no args: %v %v", cursor, err)
	}
	id := sidecar.NewId()
	cursor, err := ParseComputeAutoRenewCursor(ComputeAutoRenewCursorArgs(&id))
	if err != nil || cursor == nil || *cursor != id {
		t.Fatalf("a cursor: %v %v", cursor, err)
	}
	if _, err := ParseComputeAutoRenewCursor([]byte("not an id")); !errors.Is(err, ErrComputeAutoRenewArgs) {
		t.Fatalf("args that are no id: %v", err)
	}
}

// A saved card that names no threshold, no payer or no card is refused, and so is a plan that names no subscription or
// a plan not sold; none reaches a store.
func TestComputeAutoRenewRecordsRefuseWhatTheyCannotTake(t *testing.T) {
	env := newTestLedgerEnv()
	settings := model.DefaultComputeLedgerSettings()
	networkId, memberId := sidecar.NewId(), sidecar.NewId()
	for name, saved := range map[string]*ComputeCardSaved{
		"monthly":    {NetworkId: networkId, PayerMemberId: memberId, Mode: model.ComputeAutoRenewModeMonthly, StripeCustomerId: "cus_x", StripePaymentMethodId: "pm_x"},
		"no payer":   {NetworkId: networkId, Mode: model.ComputeAutoRenewModeThreshold, StripeCustomerId: "cus_x", StripePaymentMethodId: "pm_x"},
		"no card":    {NetworkId: networkId, PayerMemberId: memberId, Mode: model.ComputeAutoRenewModeThreshold, StripeCustomerId: "cus_x"},
		"no network": {PayerMemberId: memberId, Mode: model.ComputeAutoRenewModeThreshold, StripeCustomerId: "cus_x", StripePaymentMethodId: "pm_x"},
	} {
		if err := (computeAutoRenewCardTaker{}).CardSaved(env, context.Background(), saved); !errors.Is(err, ErrComputeAutoRenewArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, subscription := range map[string]*ComputeMonthlySubscription{
		"no subscription": {NetworkId: networkId, PayerMemberId: memberId, Tier: sidecar.ComputeTierMini, StripeCustomerId: "cus_x"},
		"a tier not sold": {NetworkId: networkId, PayerMemberId: memberId, Tier: 4, StripeCustomerId: "cus_x", StripeSubscriptionId: "sub_x"},
	} {
		if err := ComputeMonthlySubscribed(env, context.Background(), settings, subscription); !errors.Is(err, ErrComputeAutoRenewArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := ComputeMonthlyGrant(env, context.Background(), settings, &ComputeMonthlyGrantRequest{NetworkId: networkId, PaymentIntentId: "pi_x", Tier: 4}); !errors.Is(err, ErrComputeAutoRenewArgs) {
		t.Errorf("a grant of a tier not sold: %v", err)
	}
	if _, _, err := ComputeMonthlyGrant(env, context.Background(), settings, &ComputeMonthlyGrantRequest{NetworkId: networkId, PaymentIntentId: "pi_x", Tier: sidecar.ComputeTierPro, AmountNanoUsd: -1}); !errors.Is(err, ErrComputeAutoRenewArgs) {
		t.Errorf("a grant of a negative amount: %v", err)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for name, request := range map[string]*ComputeMonthlyGrantRequest{
		"a period with no subscription": {NetworkId: networkId, PaymentIntentId: "pi_x", Tier: sidecar.ComputeTierPro, PeriodStart: start, PeriodEnd: start.AddDate(0, 1, 0)},
		"a subscription with no period": {NetworkId: networkId, PaymentIntentId: "pi_x", Tier: sidecar.ComputeTierPro, SubscriptionId: "sub_x"},
		"a period ending at its start":  {NetworkId: networkId, PaymentIntentId: "pi_x", Tier: sidecar.ComputeTierPro, SubscriptionId: "sub_x", PeriodStart: start, PeriodEnd: start},
	} {
		if _, _, err := ComputeMonthlyGrant(env, context.Background(), settings, request); !errors.Is(err, ErrComputeAutoRenewArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	long := strings.Repeat("t", settings.StoreSubscriptionRefMaxByteCount+1)
	for name, report := range map[string]*ComputeStoreSubscriptionReport{
		"no network":          {Market: model.ComputeMarketGooglePlay, StoreRef: "token", NextTier: sidecar.ComputeTierMini, Renews: true},
		"Stripe's":            {NetworkId: networkId, Market: model.ComputeMarketStripe, StoreRef: "sub_x", NextTier: sidecar.ComputeTierMini, Renews: true},
		"no subscription":     {NetworkId: networkId, Market: model.ComputeMarketAppStore, NextTier: sidecar.ComputeTierMini, Renews: true},
		"no plan":             {NetworkId: networkId, Market: model.ComputeMarketAppStore, StoreRef: "1000", Renews: true},
		"a plan not sold":     {NetworkId: networkId, Market: model.ComputeMarketAppStore, StoreRef: "1000", NextTier: 4, Renews: true},
		"a token past bounds": {NetworkId: networkId, Market: model.ComputeMarketGooglePlay, StoreRef: long, NextTier: sidecar.ComputeTierMini, Renews: true},
		"a replaced token past bounds": {
			NetworkId: networkId, Market: model.ComputeMarketGooglePlay, StoreRef: "token", ReplacesStoreRef: long, NextTier: sidecar.ComputeTierMini, Renews: true,
		},
		"a period of no tier": {
			NetworkId: networkId, Market: model.ComputeMarketAppStore, StoreRef: "1000", NextTier: sidecar.ComputeTierMini, Renews: true,
			PeriodStart: start, PeriodEnd: start.AddDate(0, 1, 0),
		},
		"a period ending before it starts": {
			NetworkId: networkId, Market: model.ComputeMarketAppStore, StoreRef: "1000", NextTier: sidecar.ComputeTierMini, Renews: true,
			Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: start.AddDate(0, 0, -1),
		},
		"a state §48.17 does not name": {
			NetworkId: networkId, Market: model.ComputeMarketAppStore, StoreRef: "1000", NextTier: sidecar.ComputeTierMini, Renews: true, State: 5,
		},
	} {
		if _, err := ComputeMonthlyStoreReport(env, context.Background(), settings, report); !errors.Is(err, ErrComputeAutoRenewArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if env.db.callCount != 0 {
		t.Fatalf("a refused record asked the database %d times", env.db.callCount)
	}
}

// A store's plan on the network's monthly row, as its report names it: its subscription, the credits of the tier that
// renews next, on or off as it renews, and nothing of the Stripe plan that stood there before, whose late webhook then
// finds no row. Which report the row is written for is TestComputeStoreReportKeepsTheNewestPlan's.
func TestComputeStoreReportRowKeepsNoCard(t *testing.T) {
	networkId := sidecar.NewId()
	stripeRow := func() *model.ComputeAutoRenew {
		credits, customer, card, subscription, reason := int64(50), "cus_x", "pm_x", "sub_x", model.ComputeAutoRenewOffFailed
		return &model.ComputeAutoRenew{
			NetworkId: networkId, Mode: model.ComputeAutoRenewModeMonthly, Market: model.ComputeMarketStripe, MonthlyCredits: &credits,
			PayerMemberId: &networkId, StripeCustomerId: &customer, StripePaymentMethodId: &card, StripeSubscriptionId: &subscription, OffReason: &reason,
		}
	}
	for _, market := range []model.ComputeMarket{model.ComputeMarketAppStore, model.ComputeMarketGooglePlay} {
		for _, renews := range []bool{false, true} {
			for name, monthly := range map[string]*model.ComputeAutoRenew{"no row": nil, "a Stripe plan's row": stripeRow()} {
				row := computeStoreReportRow(monthly, &ComputeStoreSubscriptionReport{NetworkId: networkId, Market: market, StoreRef: "1000", Renews: renews}, 25)
				if row.NetworkId != networkId || row.Mode != model.ComputeAutoRenewModeMonthly || row.Market != market || row.Enabled != renews ||
					row.StoreRef == nil || *row.StoreRef != "1000" || row.MonthlyCredits == nil || *row.MonthlyCredits != 25 || row.OffReason != nil {
					t.Errorf("%s: wrote %+v", name, row)
				}
				if row.PayerMemberId != nil || row.StripeCustomerId != nil || row.StripePaymentMethodId != nil || row.StripeSubscriptionId != nil {
					t.Errorf("%s: a store's plan keeps a card or a Stripe subscription: %+v", name, row)
				}
			}
		}
	}
}

// A Stripe plan set to end at its period's end reads as off from then on, as a store's does, and as on again once it is
// kept after all. In its billing retry it still renews, and another subscription's tier, or a store's of the same
// name, says nothing of it (§9.12).
func TestComputeAutoRenewIsOffOnceAStripePlanEnds(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	networkId := sidecar.NewId()
	credits, subscriptionId := int64(15), "sub_synthetic_plan"
	plan := func(enabled bool) *model.ComputeAutoRenew {
		return &model.ComputeAutoRenew{
			NetworkId: networkId, Mode: model.ComputeAutoRenewModeMonthly, Enabled: enabled, Market: model.ComputeMarketStripe,
			MonthlyCredits: &credits, StripeSubscriptionId: &subscriptionId,
		}
	}
	tier := func(market model.ComputeMarket, ref string, state model.ComputeTierState) *model.ComputeTier {
		return &model.ComputeTier{NetworkId: networkId, Market: market, MarketRef: ref, State: state}
	}
	stripe := model.ComputeMarketStripe
	for name, c := range map[string]struct {
		monthly *model.ComputeAutoRenew
		tier    *model.ComputeTier
		want    bool
	}{
		"renewing":                              {plan(true), tier(stripe, subscriptionId, model.ComputeTierStateActive), true},
		"in its billing retry":                  {plan(true), tier(stripe, subscriptionId, model.ComputeTierStateRetry), true},
		"not yet paid, so no tier":              {plan(true), nil, true},
		"set to end":                            {plan(true), tier(stripe, subscriptionId, model.ComputeTierStateEnding), false},
		"another subscription set to end":       {plan(true), tier(stripe, "sub_synthetic_other", model.ComputeTierStateEnding), true},
		"a store's plan of the name set to end": {plan(true), tier(model.ComputeMarketAppStore, subscriptionId, model.ComputeTierStateEnding), true},
		"ended":                                 {plan(false), tier(stripe, subscriptionId, model.ComputeTierStateEnded), false},
	} {
		state := computeAutoRenewStateOf(settings, nil, c.monthly, c.tier, time.Now()).Monthly
		if state.On != c.want || state.Credits != credits || state.Market != stripe {
			t.Errorf("%s: %+v, want on %t with its %d credits on Stripe", name, state, c.want, credits)
		}
	}
}

// A store's month makes its subscription the network's plan with its credit (ComputeCreditTierPeriod), so the report that
// follows finds its own plan in the tier, with no monthly row or an ended plan's, and never another plan beside itself,
// whose days the network would be owed twice.
func TestComputeStoreReportFindsThePlanItsCreditMade(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end, now := start.AddDate(0, 1, 0), start.AddDate(0, 0, 1)
	period := &ComputeTierChange{Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: end, State: model.ComputeTierStateActive}
	report := func(ref string, replaces string) *ComputeStoreSubscriptionReport {
		return &ComputeStoreSubscriptionReport{Market: model.ComputeMarketGooglePlay, StoreRef: ref, ReplacesStoreRef: replaces, NextTier: sidecar.ComputeTierMini, Renews: true}
	}
	credited := testPlanRows(model.ComputeMarketGooglePlay, "token-a", true, start, end)
	ended := testPlanRows(model.ComputeMarketStripe, "sub_a", false, start, end)
	for name, c := range map[string]struct {
		monthly *model.ComputeAutoRenew
		report  *ComputeStoreSubscriptionReport
	}{
		"the first plan":            {nil, report("token-a", "")},
		"after an ended plan":       {ended.monthly, report("token-a", "")},
		"changed before its report": {nil, report("token-b", "token-a")},
	} {
		rows := &computePlanRows{monthly: c.monthly, tier: credited.tier}
		if got := computeStoreReportPlace(rows, period, c.report, now); got != computeStoreReportOwn {
			t.Errorf("%s: %d, want the plan's own", name, got)
		}
	}
}

// With no Stripe for auto-renew registered, a tier's checkout refuses before anything is read.
func TestComputeTierCheckoutRefusesWithoutStripe(t *testing.T) {
	if ComputeRegisteredStripeRenew() != nil {
		t.Skip("this test binary registered a Stripe for auto-renew")
	}
	env := newTestLedgerEnv()
	_, err := (computeTierCheckoutTaker{}).TierCheckout(env, context.Background(), model.DefaultComputeLedgerSettings(), &ComputeCheckoutRequest{
		NetworkId: sidecar.NewId(), MemberId: sidecar.NewId(), Tier: sidecar.ComputeTierMini,
	})
	if !errors.Is(err, ErrComputeStripeUnavailable) || env.db.callCount != 0 {
		t.Fatalf("no Stripe: %v, %d calls", err, env.db.callCount)
	}
}

// §9.11's limits count what a tier can charge today: its price for a new subscription, the difference for a move up in
// place, and nothing for a move down. At the whole price a new payer's $100 a day refused Compute Pro's move to Compute
// Ultra on the day Pro was bought, and could refuse a move down that charges nothing (TIER-2).
func TestComputeTierPurchaseIsWhatAMoveCharges(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	price := func(tier sidecar.ComputeTier) int64 {
		product, ok := computeTierProduct(settings, tier)
		if !ok {
			t.Fatalf("%s is not sold", tier.Name())
		}
		return product.PriceNanoUsd
	}
	const mini, pro, ultra = sidecar.ComputeTierMini, sidecar.ComputeTierPro, sidecar.ComputeTierUltra
	for _, c := range []struct {
		current, tier sidecar.ComputeTier
		replaces      string
		want          int64
	}{
		{0, ultra, "", price(ultra)},
		// a plan that ended keeps its row and is replaced by a new subscription
		{pro, ultra, "", price(ultra)},
		{mini, pro, "sub_example", price(pro) - price(mini)},
		{pro, ultra, "sub_example", price(ultra) - price(pro)},
		{ultra, pro, "sub_example", 0},
		{ultra, mini, "sub_example", 0},
	} {
		var row *model.ComputeAutoRenew
		if c.current != 0 {
			current, _ := computeTierProduct(settings, c.current)
			row = &model.ComputeAutoRenew{MonthlyCredits: &current.ComputeCredits}
		}
		product, _ := computeTierProduct(settings, c.tier)
		if got := computeTierPurchaseNanoUsd(settings, product, c.replaces, row, nil, time.Now()); got != c.want {
			t.Errorf("%s to %s, replacing %q, counts %d, want %d", c.current.Name(), c.tier.Name(), c.replaces, got, c.want)
		}
	}
	// credits no tier sells tell nothing of the price they were sold at
	unknown := int64(1)
	product, _ := computeTierProduct(settings, ultra)
	if got := computeTierPurchaseNanoUsd(settings, product, "sub_example", &model.ComputeAutoRenew{MonthlyCredits: &unknown}, nil, time.Now()); got != product.PriceNanoUsd {
		t.Errorf("a move from an unknown tier counts %d, want the whole price", got)
	}
	// a move back up within the month counts from what the month was paid at, where the plan was moved down since; a
	// month that ended, another subscription's and an ended plan's say nothing
	now := time.Date(2027, time.March, 10, 0, 0, 0, 0, time.UTC)
	paid := func(ref string, end time.Time, state model.ComputeTierState) *model.ComputeTier {
		return &model.ComputeTier{Tier: ComputeTierLevelOf(pro), Market: model.ComputeMarketStripe, MarketRef: ref, PeriodEnd: end, State: state}
	}
	active := model.ComputeTierStateActive
	for name, c := range map[string]struct {
		tier   sidecar.ComputeTier
		period *model.ComputeTier
		want   int64
	}{
		"back up":                      {pro, paid("sub_example", now.Add(time.Hour), active), 0},
		"past what was paid":           {ultra, paid("sub_example", now.Add(time.Hour), active), price(ultra) - price(pro)},
		"a month that ended":           {pro, paid("sub_example", now, active), price(pro) - price(mini)},
		"another subscription's month": {pro, paid("sub_other", now.Add(time.Hour), active), price(pro) - price(mini)},
		"an ended plan's month":        {pro, paid("sub_example", now.Add(time.Hour), model.ComputeTierStateEnded), price(pro) - price(mini)},
	} {
		renews, _ := computeTierProduct(settings, mini)
		product, _ := computeTierProduct(settings, c.tier)
		if got := computeTierPurchaseNanoUsd(settings, product, "sub_example", &model.ComputeAutoRenew{MonthlyCredits: &renews.ComputeCredits}, c.period, now); got != c.want {
			t.Errorf("%s counts %d, want %d", name, got, c.want)
		}
	}
	// Compute Pro and the move to Compute Ultra on one day are within a new payer's day
	if day := price(pro) + price(ultra) - price(pro); settings.NewAccountDayNanoUsd < day {
		t.Errorf("a day's move up from Compute Pro counts %d of a new account's %d", day, settings.NewAccountDayNanoUsd)
	}
}

// A checkout naming the monthly mode is refused as the tiers it became, as is a tier with credits or threshold beside it
// or one §48.5 does not name; a tier alone passes the shape check (§48.6).
func TestComputeCheckoutTiersReplaceTheMonthlyPlan(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	networkId, memberId := sidecar.NewId(), sidecar.NewId()
	for name, request := range map[string]*ComputeCheckoutRequest{
		"the monthly mode":      {NetworkId: networkId, MemberId: memberId, AutoRenew: model.ComputeAutoRenewModeMonthly},
		"a tier with credits":   {NetworkId: networkId, MemberId: memberId, Tier: sidecar.ComputeTierMini, Credits: 25},
		"a tier with threshold": {NetworkId: networkId, MemberId: memberId, Tier: sidecar.ComputeTierPro, AutoRenew: model.ComputeAutoRenewModeThreshold},
		"a tier with a T":       {NetworkId: networkId, MemberId: memberId, Tier: sidecar.ComputeTierUltra, BelowNanoUsd: 1},
		"a tier not sold":       {NetworkId: networkId, MemberId: memberId, Tier: 4},
	} {
		if err := computeCheckoutCheck(settings, request); !errors.Is(err, ErrComputeCheckoutArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, tier := range []sidecar.ComputeTier{sidecar.ComputeTierMini, sidecar.ComputeTierPro, sidecar.ComputeTierUltra} {
		if err := computeCheckoutCheck(settings, &ComputeCheckoutRequest{NetworkId: networkId, MemberId: memberId, Tier: tier}); err != nil {
			t.Errorf("%s alone: %v", tier.Name(), err)
		}
	}
}
