// A compute tier's month's grant (DESIGN-COMPUTE §48.5; D-TIER-12; Q-TIER-1, Q-TIER-2; TIER-11's grant part, TIER-2's
// upgrade): the mail enclave's month on the cheapest verified cpu-1 for 730 hours plus the tier's compute credits, read
// from a fixture catalog; the lookup failing closed to the credits alone with no source or no verified seller; a
// source's error failing the grant; and an upgrade granting the new tier's grant less the old tier's unused part.

package controller

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// A fixture catalog: the retail hour price of each shape a verified seller offers.
type testTierEnclavePrice struct {
	hourNanoUsd map[string]int64
	err         error
	asked       []string
}

// Record the requested shape before looking up its fixture price.
func (self *testTierEnclavePrice) EnclaveHourNanoUsd(env operator.Env, ctx context.Context, shapeId string) (int64, bool, error) {
	self.asked = append(self.asked, shapeId)
	if self.err != nil {
		return 0, false, self.err
	}
	hour, ok := self.hourNanoUsd[shapeId]
	return hour, ok, nil
}

// Use the cheapest eligible cpu-1 offer for the monthly enclave grant.
func TestComputeTierGrantFollowsTheCheapestCpu1(t *testing.T) {
	env := newTestLedgerEnv()
	ctx := context.Background()
	// Cathedral's sealed-1x2 at $0.005 an hour is $0.006 with the 1.20 markup: $4.38 for 730 hours
	catalog := &testTierEnclavePrice{hourNanoUsd: map[string]int64{"cpu-1": 6_000_000, "cpu-2": 24_000_000}}
	for _, c := range []struct {
		tier  sidecar.ComputeTier
		grant int64
	}{
		{tier: sidecar.ComputeTierMini, grant: 9_380_000_000},
		{tier: sidecar.ComputeTierPro, grant: 19_380_000_000},
		{tier: sidecar.ComputeTierUltra, grant: 74_380_000_000},
	} {
		product, ok := sidecar.ComputeStoreProductOfTier(nil, c.tier)
		if !ok {
			t.Fatalf("%s is not sold", c.tier.Name())
		}
		answer, err := ComputeTierGrant(env, ctx, nil, nil, catalog, product)
		if err != nil {
			t.Fatal(err)
		}
		if answer.GrantNanoUsd != c.grant || answer.EnclaveMonthNanoUsd != 4_380_000_000 || !answer.EnclavePriced ||
			answer.ComputeNanoUsd != product.ComputeCredits*model.ComputeCreditNanoUsd {
			t.Errorf("%s: %+v, want a grant of %d", c.tier.Name(), answer, c.grant)
		}
	}
	for _, shape := range catalog.asked {
		if shape != "cpu-1" {
			t.Fatalf("the grant priced %s", shape)
		}
	}
	// the cheapest cpu-1 raised: the next grant follows it, and the compute part stays 5 credits
	catalog.hourNanoUsd["cpu-1"] = 7_000_000
	mini, _ := sidecar.ComputeStoreProductOfTier(nil, sidecar.ComputeTierMini)
	answer, err := ComputeTierGrant(env, ctx, nil, nil, catalog, mini)
	if err != nil || answer.EnclaveMonthNanoUsd != 5_110_000_000 || answer.ComputeNanoUsd != 5*model.ComputeCreditNanoUsd || answer.GrantNanoUsd != 10_110_000_000 {
		t.Errorf("a raised cpu-1: %+v, %v", answer, err)
	}
}

// Refuse a grant when no eligible cpu-1 price can be established.
func TestComputeTierGrantFailsClosedWithoutAPricedCpu1(t *testing.T) {
	env := newTestLedgerEnv()
	ctx := context.Background()
	mini, _ := sidecar.ComputeStoreProductOfTier(nil, sidecar.ComputeTierMini)
	// no verified seller offers cpu-1: the compute credits alone
	answer, err := ComputeTierGrant(env, ctx, nil, nil, &testTierEnclavePrice{hourNanoUsd: map[string]int64{"cpu-2": 24_000_000}}, mini)
	if err != nil || answer.EnclavePriced || answer.EnclaveMonthNanoUsd != 0 || answer.GrantNanoUsd != 5*model.ComputeCreditNanoUsd {
		t.Errorf("no seller of cpu-1: %+v, %v", answer, err)
	}
	// no source registered: the same
	if ComputeRegisteredTierEnclavePrice() == nil {
		answer, err = ComputeTierGrant(env, ctx, nil, nil, nil, mini)
		if err != nil || answer.EnclavePriced || answer.GrantNanoUsd != 5*model.ComputeCreditNanoUsd {
			t.Errorf("no source: %+v, %v", answer, err)
		}
	}
	// a source that errs fails the grant, so the renewal is sent again rather than credited short
	failing := errors.New("catalog unreadable")
	if _, err := ComputeTierGrant(env, ctx, nil, nil, &testTierEnclavePrice{err: failing}, mini); !errors.Is(err, failing) || !errors.Is(err, ErrComputeTierGrant) {
		t.Errorf("a source's error: %v", err)
	}
	// a negative price, a month past int64, no product, a tier the ledger does not sell, and settings without a shape
	// or month are refused
	ledgerWith := func(change func(ledger *model.ComputeLedgerSettings)) *model.ComputeLedgerSettings {
		ledger := model.DefaultComputeLedgerSettings()
		change(ledger)
		return ledger
	}
	for name, c := range map[string]struct {
		ledger   *model.ComputeLedgerSettings
		settings *ComputeTierGrantSettings
		price    ComputeTierEnclavePrice
		product  *sidecar.ComputeStoreProduct
	}{
		"a negative price": {price: &testTierEnclavePrice{hourNanoUsd: map[string]int64{"cpu-1": -1}}, product: mini},
		"past int64":       {price: &testTierEnclavePrice{hourNanoUsd: map[string]int64{"cpu-1": math.MaxInt64 / 2}}, product: mini},
		"no product":       {price: &testTierEnclavePrice{}},
		"no shape":         {settings: &ComputeTierGrantSettings{}, price: &testTierEnclavePrice{}, product: mini},
		"no month": {ledger: ledgerWith(func(ledger *model.ComputeLedgerSettings) { ledger.TierEnclaveMonthTime = 0 }),
			price: &testTierEnclavePrice{}, product: mini},
		"a tier not sold": {ledger: ledgerWith(func(ledger *model.ComputeLedgerSettings) { ledger.TierPlans = ledger.TierPlans[1:] }),
			price: &testTierEnclavePrice{}, product: mini},
		"credits past them": {ledger: ledgerWith(func(ledger *model.ComputeLedgerSettings) { ledger.TierPlans[0].ComputeCredits = math.MaxInt64 }),
			price: &testTierEnclavePrice{}, product: mini},
	} {
		if _, err := ComputeTierGrant(env, ctx, c.ledger, c.settings, c.price, c.product); !errors.Is(err, ErrComputeTierGrant) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The grant's figures are the ledger's (QD-702): its compute credits are TierPlans', and the enclave's month is
// TierEnclaveMonthTime of the hour's price, exact to the nano-USD.
func TestComputeTierGrantReadsTheLedgersTierPlans(t *testing.T) {
	env := newTestLedgerEnv()
	ctx := context.Background()
	ledger := model.DefaultComputeLedgerSettings()
	ledger.TierPlans[0].ComputeCredits = 6
	ledger.TierEnclaveMonthTime = 720*time.Hour + 30*time.Minute
	mini, _ := sidecar.ComputeStoreProductOfTier(nil, sidecar.ComputeTierMini)
	answer, err := ComputeTierGrant(env, ctx, ledger, nil, &testTierEnclavePrice{hourNanoUsd: map[string]int64{"cpu-1": 6_000_000}}, mini)
	// $0.006 × 720.5 h = $4.323
	if err != nil || answer.ComputeNanoUsd != 6*model.ComputeCreditNanoUsd || answer.EnclaveMonthNanoUsd != 4_323_000_000 ||
		answer.GrantNanoUsd != 10_323_000_000 {
		t.Errorf("the ledger's figures: %+v, %v", answer, err)
	}
	// the store products the ledger sells are its TierPlans, in order, at their prices and credits
	products := sidecar.ComputeStoreProducts(ComputeTierProductSettings(ledger))
	if len(products) != len(ledger.TierPlans) {
		t.Fatalf("%d products of %d tiers", len(products), len(ledger.TierPlans))
	}
	for i, product := range products {
		plan := ledger.TierPlans[i]
		if ComputeTierLevelOf(product.Tier) != plan.Tier || product.PriceNanoUsd != plan.PriceNanoUsd || product.ComputeCredits != plan.ComputeCredits ||
			product.GroupLevel != i+1 {
			t.Errorf("product %d is %+v of %+v", i, product, plan)
		}
	}
}

// A repeated plan change must award the difference only once.
func TestComputeTierPlanChangeGrantsTheDifferenceOnce(t *testing.T) {
	const day = int64(24 * 60 * 60)
	mini, pro, ultra := int64(9_380_000_000), int64(19_380_000_000), int64(74_380_000_000)
	for name, c := range map[string]struct {
		newGrant, oldGrant, period, unused, want int64
	}{
		// Mini to Pro halfway through a 30-day period: Pro's grant less half of Mini's
		"halfway":           {newGrant: pro, oldGrant: mini, period: 30 * day, unused: 15 * day, want: pro - mini/2},
		"at the period end": {newGrant: pro, oldGrant: mini, period: 30 * day, unused: 0, want: pro},
		"at once":           {newGrant: ultra, oldGrant: pro, period: 30 * day, unused: 30 * day, want: ultra - pro},
		"past the period":   {newGrant: ultra, oldGrant: pro, period: 30 * day, unused: 40 * day, want: ultra - pro},
		"a smaller grant":   {newGrant: mini, oldGrant: ultra, period: 30 * day, unused: 30 * day, want: 0},
		"from Pro":          {newGrant: mini, oldGrant: 0, period: 30 * day, unused: 30 * day, want: mini},
		"no period":         {newGrant: mini, oldGrant: pro, period: 0, unused: day, want: mini},
	} {
		if got := ComputeTierPlanChange(c.newGrant, c.oldGrant, c.period, c.unused); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	// four changes in one sitting grant about the largest tier's grant, not the sum
	total := mini
	total += ComputeTierPlanChange(pro, mini, 30*day, 30*day-60)
	total += ComputeTierPlanChange(ultra, pro, 30*day, 30*day-120)
	total += ComputeTierPlanChange(mini, ultra, 30*day, 30*day-180)
	if total < ultra || ultra+mini < total {
		t.Errorf("four changes granted %d against the largest grant %d", total, ultra)
	}
}

// A move up within a month that keeps its end credits the part of the month it charges, whatever is left of it: an
// hour's difference for the last hour, never a second month's grant.
func TestComputeTierRestOfMonthIsThePartCharged(t *testing.T) {
	const hour = int64(time.Hour)
	const month = 30 * 24 * hour
	mini, pro, ultra := int64(9_380_000_000), int64(19_380_000_000), int64(74_380_000_000)
	for name, c := range map[string]struct {
		newGrant, oldGrant, period, unused, want int64
	}{
		"at once":           {newGrant: ultra, oldGrant: pro, period: month, unused: month, want: ultra - pro},
		"halfway":           {newGrant: pro, oldGrant: mini, period: month, unused: month / 2, want: (pro - mini) / 2},
		"the last hour":     {newGrant: ultra, oldGrant: mini, period: month, unused: hour, want: (ultra - mini) / 720},
		"at the period end": {newGrant: ultra, oldGrant: mini, period: month, unused: 0, want: 0},
		"past the period":   {newGrant: ultra, oldGrant: pro, period: month, unused: 2 * month, want: ultra - pro},
		"a smaller grant":   {newGrant: mini, oldGrant: ultra, period: month, unused: month, want: 0},
		"no period":         {newGrant: ultra, oldGrant: mini, period: 0, unused: hour, want: 0},
	} {
		if got := ComputeTierRestOfMonth(c.newGrant, c.oldGrant, c.period, c.unused); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	// two steps in one month credit what one step does, but for a nano-USD of rounding
	steps := ComputeTierRestOfMonth(pro, mini, month, month/3) + ComputeTierRestOfMonth(ultra, pro, month, month/3)
	if once := ComputeTierRestOfMonth(ultra, mini, month, month/3); once < steps || steps+1 < once {
		t.Errorf("two steps credit %d, one %d", steps, once)
	}
}
