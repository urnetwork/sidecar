// A network's compute tier row (DESIGN-COMPUTE §48.5, §48.17; TIER-2's upgrade, TIER-7's store periods): what each
// period and change of state does to it, a period only moving forward within one subscription, the same period keeping
// its first start and the higher tier, an ended period staying ended, and another subscription taking the row only
// with a paid period; and the refusals of a change that names too little, which reach no database.

package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Keep a late store update from rolling the tier back.
func TestComputeTierRowMovesOnlyForward(t *testing.T) {
	networkId := sidecar.NewId()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	row := func(tier model.ComputeTierLevel, market model.ComputeMarket, ref string, periodStart time.Time, periodEnd time.Time, state model.ComputeTierState) *model.ComputeTier {
		return &model.ComputeTier{
			NetworkId: networkId, Tier: tier, Market: market, MarketRef: ref, PeriodStart: periodStart, PeriodEnd: periodEnd,
			State: state, UpdateTime: start,
		}
	}
	change := func(tier sidecar.ComputeTier, market model.ComputeMarket, ref string, periodStart time.Time, periodEnd time.Time, state model.ComputeTierState) *ComputeTierChange {
		return &ComputeTierChange{
			NetworkId: networkId, Tier: tier, Market: market, MarketRef: ref, PeriodStart: periodStart, PeriodEnd: periodEnd, State: state,
		}
	}
	stateOnly := func(market model.ComputeMarket, ref string, state model.ComputeTierState) *ComputeTierChange {
		return &ComputeTierChange{NetworkId: networkId, Market: market, MarketRef: ref, State: state}
	}
	stripe, apple, play := model.ComputeMarketStripe, model.ComputeMarketAppStore, model.ComputeMarketGooglePlay
	active, retry, ending, ended := model.ComputeTierStateActive, model.ComputeTierStateRetry, model.ComputeTierStateEnding, model.ComputeTierStateEnded
	mini, pro := model.ComputeTierLevelMini, model.ComputeTierLevelPro
	current := row(mini, stripe, "sub_a", start, end, active)
	upgraded := start.AddDate(0, 0, 10)
	for name, c := range map[string]struct {
		current *model.ComputeTier
		change  *ComputeTierChange
		// nil for no write
		want *model.ComputeTier
	}{
		"a first period": {nil, change(sidecar.ComputeTierMini, stripe, "sub_a", start, end, active),
			row(mini, stripe, "sub_a", start, end, active)},
		"a change of state with no row": {nil, stateOnly(stripe, "sub_a", retry), nil},
		"the same period again":         {current, change(sidecar.ComputeTierMini, stripe, "sub_a", start, end, active), nil},
		"an earlier period, late": {current, change(sidecar.ComputeTierPro, stripe, "sub_a", start.AddDate(0, -1, 0), start, active),
			nil},
		"an upgrade within the period": {current, change(sidecar.ComputeTierPro, stripe, "sub_a", upgraded, end, active),
			row(pro, stripe, "sub_a", start, end, active)},
		"the renewal replayed after an upgrade": {row(pro, stripe, "sub_a", start, end, active),
			change(sidecar.ComputeTierMini, stripe, "sub_a", start, end, active), nil},
		"a downgrade at the renewal": {row(pro, stripe, "sub_a", start, end, active),
			change(sidecar.ComputeTierMini, stripe, "sub_a", end, end.AddDate(0, 1, 0), active),
			row(mini, stripe, "sub_a", end, end.AddDate(0, 1, 0), active)},
		"a billing retry":               {current, stateOnly(stripe, "sub_a", retry), row(mini, stripe, "sub_a", start, end, retry)},
		"auto-renew turned off":         {current, change(sidecar.ComputeTierMini, stripe, "sub_a", start, end, ending), row(mini, stripe, "sub_a", start, end, ending)},
		"the same state again":          {current, stateOnly(stripe, "sub_a", active), nil},
		"cancelled at the period's end": {current, stateOnly(stripe, "sub_a", ending), row(mini, stripe, "sub_a", start, end, ending)},
		"kept after all":                {row(mini, stripe, "sub_a", start, end, ending), stateOnly(stripe, "sub_a", active), row(mini, stripe, "sub_a", start, end, active)},
		"an upgrade while it ends": {row(mini, stripe, "sub_a", start, end, ending),
			change(sidecar.ComputeTierPro, stripe, "sub_a", upgraded, end, active),
			row(pro, stripe, "sub_a", start, end, ending)},
		"a period paid after its cancellation": {row(mini, stripe, "sub_a", start, end, ending),
			change(sidecar.ComputeTierMini, stripe, "sub_a", end, end.AddDate(0, 1, 0), active),
			row(mini, stripe, "sub_a", end, end.AddDate(0, 1, 0), ending)},
		"a store's renewal turned on again": {row(mini, apple, "1000", start, end, ending),
			change(sidecar.ComputeTierMini, apple, "1000", start, end, active),
			row(mini, apple, "1000", start, end, active)},
		"a retry of another plan": {current, stateOnly(apple, "1000", retry), nil},
		"an ended tier's state":   {row(mini, stripe, "sub_a", start, end, ended), stateOnly(stripe, "sub_a", active), nil},
		"an ended period's grant replayed": {row(mini, stripe, "sub_a", start, end, ended),
			change(sidecar.ComputeTierMini, stripe, "sub_a", start, end, active), nil},
		"recovered with a new period": {row(mini, apple, "1000", start, end, retry),
			change(sidecar.ComputeTierMini, apple, "1000", end, end.AddDate(0, 1, 0), active),
			row(mini, apple, "1000", end, end.AddDate(0, 1, 0), active)},
		"resubscribed after the end": {row(mini, stripe, "sub_a", start, end, ended),
			change(sidecar.ComputeTierPro, stripe, "sub_a", end, end.AddDate(0, 1, 0), active),
			row(pro, stripe, "sub_a", end, end.AddDate(0, 1, 0), active)},
		"another subscription's period": {current, change(sidecar.ComputeTierPro, play, "token-a", upgraded, upgraded.AddDate(0, 1, 0), active),
			row(pro, play, "token-a", upgraded, upgraded.AddDate(0, 1, 0), active)},
	} {
		next := computeTierNext(c.current, c.change)
		switch {
		case c.want == nil && next != nil:
			t.Errorf("%s: wrote %+v", name, next)
		case c.want != nil && next == nil:
			t.Errorf("%s: wrote nothing", name)
		case c.want != nil && (next.NetworkId != c.want.NetworkId || next.Tier != c.want.Tier || next.Market != c.want.Market ||
			next.MarketRef != c.want.MarketRef || !next.PeriodStart.Equal(c.want.PeriodStart) || !next.PeriodEnd.Equal(c.want.PeriodEnd) ||
			next.State != c.want.State):
			t.Errorf("%s: wrote %+v, want %+v", name, next, c.want)
		case next != nil:
			if err := next.Check(); err != nil {
				t.Errorf("%s: wrote a row §48.17 refuses: %v", name, err)
			}
		}
	}
}

// A store's subscription keeps the device that first reported it through its renewals and upgrades (§48.6); another
// subscription starts with none.
func TestComputeTierKeepsTheStoresDevice(t *testing.T) {
	networkId, phoneId := sidecar.NewId(), sidecar.NewId()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	current := &model.ComputeTier{NetworkId: networkId, Tier: model.ComputeTierLevelMini, Market: model.ComputeMarketAppStore, MarketRef: "1000",
		PeriodStart: start, PeriodEnd: end, State: model.ComputeTierStateActive, StoreSidecarId: &phoneId}
	for name, c := range map[string]struct {
		change *ComputeTierChange
		kept   bool
	}{
		"a renewal": {change: &ComputeTierChange{NetworkId: networkId, Tier: sidecar.ComputeTierMini, Market: model.ComputeMarketAppStore, MarketRef: "1000",
			PeriodStart: end, PeriodEnd: end.AddDate(0, 1, 0), State: model.ComputeTierStateActive}, kept: true},
		"an upgrade": {change: &ComputeTierChange{NetworkId: networkId, Tier: sidecar.ComputeTierPro, Market: model.ComputeMarketAppStore, MarketRef: "1000",
			PeriodStart: start, PeriodEnd: end, State: model.ComputeTierStateActive}, kept: true},
		"a billing retry": {change: &ComputeTierChange{NetworkId: networkId, Market: model.ComputeMarketAppStore, MarketRef: "1000",
			State: model.ComputeTierStateRetry}, kept: true},
		"another subscription": {change: &ComputeTierChange{NetworkId: networkId, Tier: sidecar.ComputeTierPro, Market: model.ComputeMarketGooglePlay, MarketRef: "token-b",
			PeriodStart: start, PeriodEnd: end, State: model.ComputeTierStateActive}},
	} {
		next := computeTierNext(current, c.change)
		if next == nil || (next.StoreSidecarId != nil) != c.kept || (c.kept && *next.StoreSidecarId != phoneId) || next.Check() != nil {
			t.Errorf("%s: wrote %+v", name, next)
		}
	}
	stripe := *current
	stripe.Market = model.ComputeMarketStripe
	if stripe.Check() == nil {
		t.Error("a Stripe tier with a store's device passed")
	}
}

// A paid month takes the network's tier where it is the plan's own or no plan renews, and never from another plan.
func TestComputePaidPeriodTakesTheTierOfItsOwnPlan(t *testing.T) {
	stripeRef, storeRef := "sub_a", "1000"
	stripePlan := func(enabled bool) *model.ComputeAutoRenew {
		return &model.ComputeAutoRenew{Enabled: enabled, Market: model.ComputeMarketStripe, StripeSubscriptionId: &stripeRef}
	}
	storePlan := &model.ComputeAutoRenew{Enabled: true, Market: model.ComputeMarketAppStore, StoreRef: &storeRef}
	for name, c := range map[string]struct {
		monthly *model.ComputeAutoRenew
		market  model.ComputeMarket
		ref     string
		want    bool
	}{
		"no plan yet":                      {nil, model.ComputeMarketAppStore, "1000", true},
		"the App Store plan's own month":   {storePlan, model.ComputeMarketAppStore, "1000", true},
		"another App Store subscription's": {storePlan, model.ComputeMarketAppStore, "2000", false},
		"Stripe's beside an App Store one": {storePlan, model.ComputeMarketStripe, "sub_a", false},
		"the Stripe plan's own month":      {stripePlan(true), model.ComputeMarketStripe, "sub_a", true},
		"a store's beside a Stripe one":    {stripePlan(true), model.ComputeMarketAppStore, "1000", false},
		"a store's after a Stripe one":     {stripePlan(false), model.ComputeMarketAppStore, "1000", true},
	} {
		if got := computeMonthlyLeavesTier(c.monthly, &ComputeTierChange{Market: c.market, MarketRef: c.ref}); got != c.want {
			t.Errorf("%s: takes the tier %t, want %t", name, got, c.want)
		}
	}
}

// A change that names no network, subscription or state, a market that sells no tier, a reference past its bound, a
// period that does not end after it starts, or a period of a tier not sold is refused before the database; and a
// refund's end names its period and ends.
func TestComputeTierChangesRefuseWhatTheyCannotTake(t *testing.T) {
	env := newTestLedgerEnv()
	settings := model.DefaultComputeLedgerSettings()
	networkId := sidecar.NewId()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	long := strings.Repeat("t", settings.StoreSubscriptionRefMaxByteCount+1)
	ended := model.ComputeTierStateEnded
	for name, change := range map[string]*ComputeTierChange{
		"no network":       {Market: model.ComputeMarketAppStore, MarketRef: "1000", Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: end, State: ended},
		"no subscription":  {NetworkId: networkId, Market: model.ComputeMarketAppStore, Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: end, State: ended},
		"no state":         {NetworkId: networkId, Market: model.ComputeMarketAppStore, MarketRef: "1000", Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: end},
		"a promotion":      {NetworkId: networkId, Market: model.ComputeMarketPromotion, MarketRef: "1000", Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: end, State: ended},
		"past its bound":   {NetworkId: networkId, Market: model.ComputeMarketGooglePlay, MarketRef: long, Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: end, State: ended},
		"a period ending":  {NetworkId: networkId, Market: model.ComputeMarketAppStore, MarketRef: "1000", Tier: sidecar.ComputeTierMini, PeriodStart: end, PeriodEnd: start, State: ended},
		"a tier not sold":  {NetworkId: networkId, Market: model.ComputeMarketAppStore, MarketRef: "1000", Tier: 4, PeriodStart: start, PeriodEnd: end, State: ended},
		"no period's end":  {NetworkId: networkId, Market: model.ComputeMarketAppStore, MarketRef: "1000", State: ended},
		"a refund's retry": {NetworkId: networkId, Market: model.ComputeMarketAppStore, MarketRef: "1000", Tier: sidecar.ComputeTierMini, PeriodStart: start, PeriodEnd: end, State: model.ComputeTierStateRetry},
	} {
		if err := ComputeTierChanged(env, context.Background(), settings, change); !errors.Is(err, ErrComputeAutoRenewArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if env.db.callCount != 0 {
		t.Fatalf("a refused change asked the database %d times", env.db.callCount)
	}
}

// The root's tier identifiers and compute_tier's are one table: each tier's number, its word, and the product the
// ledger's settings sell of it.
func TestComputeTierLevelsAreTheRootsTiers(t *testing.T) {
	for _, tier := range []sidecar.ComputeTier{sidecar.ComputeTierMini, sidecar.ComputeTierPro, sidecar.ComputeTierUltra} {
		level := ComputeTierLevelOf(tier)
		if !level.Valid() || level.String() != tier.String() || ComputeTierOfLevel(level) != tier {
			t.Errorf("%s is %s in compute_tier", tier.Name(), level)
		}
		product, ok := computeTierProduct(model.DefaultComputeLedgerSettings(), tier)
		plan := model.DefaultComputeLedgerSettings().TierPlan(level)
		if !ok || plan == nil || product.PriceNanoUsd != plan.PriceNanoUsd || product.ComputeCredits != plan.ComputeCredits {
			t.Errorf("%s sells as %+v, the ledger's %+v", tier.Name(), product, plan)
		}
	}
	if _, ok := computeTierProduct(model.DefaultComputeLedgerSettings(), 4); ok {
		t.Error("a fourth tier sells")
	}
}

// A period whose end was moved past another plan's days (compute_other_plan.go) keeps its end when its store names the
// period as it sold it, taking its state alone; and a refund of it still finds it.
func TestComputeTierKeepsAMovedEnd(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	moved := end.AddDate(0, 0, 18)
	row := &model.ComputeTier{
		NetworkId: sidecar.NewId(), Tier: model.ComputeTierLevelMini, Market: model.ComputeMarketAppStore, MarketRef: "1000",
		PeriodStart: start, PeriodEnd: moved, State: model.ComputeTierStateActive,
	}
	change := func(periodStart time.Time, periodEnd time.Time, state model.ComputeTierState) *ComputeTierChange {
		return &ComputeTierChange{
			NetworkId: row.NetworkId, Tier: sidecar.ComputeTierMini, Market: row.Market, MarketRef: row.MarketRef,
			PeriodStart: periodStart, PeriodEnd: periodEnd, State: state,
		}
	}
	if next := computeTierNext(row, change(start, end, model.ComputeTierStateActive)); next != nil {
		t.Errorf("the period as sold rewrote the row: %+v", next)
	}
	if next := computeTierNext(row, change(start, end, model.ComputeTierStateEnding)); next == nil || next.State != model.ComputeTierStateEnding || !next.PeriodEnd.Equal(moved) {
		t.Errorf("its renewal turned off: %+v", next)
	}
	if next := computeTierNext(row, change(start.AddDate(0, -1, 0), start, model.ComputeTierStateActive)); next != nil {
		t.Errorf("an earlier period rewrote the row: %+v", next)
	}
	if !computeTierSamePeriod(row, change(start, end, model.ComputeTierStateEnded)) || !computeTierSamePeriod(row, change(start, moved, model.ComputeTierStateEnded)) {
		t.Error("a refund of the moved period does not find it")
	}
	if computeTierSamePeriod(row, change(start.AddDate(0, -1, 0), start, model.ComputeTierStateEnded)) {
		t.Error("a refund of an earlier period ends this one")
	}
}
