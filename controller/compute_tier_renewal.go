// Another monthly plan from the next renewal (DESIGN-COMPUTE §48.6, D-BAL-8): nothing is charged when it is chosen, the
// month that was paid for runs to its end, and the renewal is then the chosen plan's. Until then it can be changed again,
// and taken back by choosing the plan in force. Beside it stands the change of today, a larger plan whose difference is
// charged at once (computeTierCheckoutTaker).
//
// The renewal's order is Stripe's own invoice of the subscription's price. Stripe makes that invoice when the month ends
// and charges it about an hour later at the price it was made with. So a change sets the subscription's price with no
// proration: it charges nothing, no renewal charges twice, and one that meets a renewal already under way holds from the
// one after it. The time it holds from is read from Stripe's answer and never worked out here.
//
// A change is one conditional write: the request names what the person saw the plan renew as, and where another plan
// renews by then it is refused (plan_moved) and changes nothing. Changes of one network are made in turn
// (model.ComputeTierLock), and Stripe's own state is held to the same condition. A request made again after its answer
// was lost finds its plan renewing already, and is answered as made.
//
// The monthly row says what renews and the tier row what was paid for, so a change that waits is where the two differ. A
// larger plan that was paid for at once differs too until its invoice is heard of; monthly_start_time tells it apart.
//
// A store changes its own subscriptions (plan_in_store), and says what renews next in its notifications.

package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

const (
	// Another plan renews than the one the person saw, or none does any more.
	ComputeCheckoutRefusalPlanMoved ComputeCheckoutRefusal = sidecar.ComputeRefusalPlanMoved
	// A store bills the plan, and changes it.
	ComputeCheckoutRefusalPlanInStore ComputeCheckoutRefusal = sidecar.ComputeRefusalPlanInStore
	// Another member's card pays for the plan, who alone changes it.
	ComputeCheckoutRefusalPlanPayer ComputeCheckoutRefusal = sidecar.ComputeRefusalPlanPayer
)

// A change of a tier's subscription on Stripe from its next renewal.
type ComputeStripeTierRenewalRequest struct {
	NetworkId operator.Id
	// Who asks: the member whose card pays, or it is refused.
	MemberId       operator.Id
	SubscriptionId string
	// The tier to renew as, its product id and its price a month before tax.
	Tier         sidecar.ComputeTier
	ProductId    string
	PriceNanoUsd int64
	// What it must renew as now, zero where it is set to end.
	RenewsTier sidecar.ComputeTier
}

// What came of it: Moved, Payer or neither, and then the renewal from which the tier holds.
type ComputeStripeTierRenewalAnswer struct {
	// It renews as another tier than the request says, or runs no more. Nothing changed.
	Moved bool
	// Another member pays for it. Nothing changed.
	Payer     bool
	StartTime time.Time
}

// The host's Stripe, where it changes a tier from its next renewal: server's ComputeServerStripe. Safe for concurrent
// use. It charges nothing, and takes back an end that the subscription was set to.
type ComputeStripeTierRenewal interface {
	TierAtRenewal(ctx context.Context, request *ComputeStripeTierRenewalRequest) (*ComputeStripeTierRenewalAnswer, error)
}

// The tier that the network's plan renews as and from when, whichever store bills it: zero where nothing renews. tier is
// the network's, as its last paid period left it.
func computeTierRenews(settings *model.ComputeLedgerSettings, monthly *model.ComputeAutoRenew, tier *model.ComputeTier) (renews sidecar.ComputeTier, start time.Time) {
	if monthly == nil || tier == nil || !monthly.Enabled || monthly.Market != tier.Market || computePlanRefOfRow(monthly).marketRef != tier.MarketRef ||
		tier.State == model.ComputeTierStateEnding || tier.State == model.ComputeTierStateEnded {
		return 0, time.Time{}
	}
	paid := ComputeTierOfLevel(tier.Tier)
	if monthly.MonthlyCredits == nil {
		return paid, tier.PeriodEnd
	}
	product, ok := computeTierProductOfCredits(settings, *monthly.MonthlyCredits)
	if !ok || product.Tier == paid {
		return paid, tier.PeriodEnd
	}
	waits := monthly.MonthlyStartTime
	switch {
	case monthly.Market.Store():
		// the store's own word of its next renewal
		return product.Tier, tier.PeriodEnd
	case waits != nil && waits.After(tier.PeriodStart):
		return product.Tier, waits.UTC()
	case product.Tier < paid:
		// changed before the time was kept
		return product.Tier, tier.PeriodEnd
	}
	// it was paid for at once, or its renewal was, and the invoice is on its way
	return paid, tier.PeriodEnd
}

// Whether a plan chosen for the next renewal waits for it, so the month under way was paid at another.
func computeTierWaits(settings *model.ComputeLedgerSettings, monthly *model.ComputeAutoRenew, tier *model.ComputeTier) bool {
	renews, _ := computeTierRenews(settings, monthly, tier)
	return renews != 0 && renews != ComputeTierOfLevel(tier.Tier)
}

// The plan that networkId's next renewal is for where it isn't tier, the one in force, and from when it holds; zero for
// none.
func ComputeTierNextOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, tier *model.ComputeTier) (sidecar.ComputeTier, time.Time, error) {
	if tier == nil {
		return 0, time.Time{}, nil
	}
	db, err := env.Db()
	if err != nil {
		return 0, time.Time{}, err
	}
	var monthly *model.ComputeAutoRenew
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		monthly, err = model.ComputeAutoRenewGetInTx(env, ctx, tx, tier.NetworkId, model.ComputeAutoRenewModeMonthly, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil || !computeTierWaits(settings, monthly, tier) {
		return 0, time.Time{}, err
	}
	renews, start := computeTierRenews(settings, monthly, tier)
	return renews, start, nil
}

// Changes the network's plan to product from its next renewal (see the file header), in this order: no Stripe on the host
// that does it, refused before anything is read; the network's other changes waited out; no plan in force, or a store's;
// the plan it renews as, held to the request's; a larger plan than the month was paid at while none is sold, and the
// limits for the difference, as for the same change today; then Stripe, and the record of what it answered.
func computeTierAtRenewal(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, stripe ComputeStripeRenew, request *ComputeCheckoutRequest, product *sidecar.ComputeStoreProduct) (*ComputeCheckoutAnswer, error) {
	host, ok := stripe.(ComputeStripeTierRenewal)
	if !ok {
		return nil, ErrComputeStripeUnavailable
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	redis, err := env.Redis()
	if err != nil {
		return nil, err
	}
	unlock, err := model.ComputeTierLock(ctx, clock, redis, request.NetworkId, settings.TierChangeLockTime, settings.TierChangeLockPollTime)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// what Stripe changes is recorded whatever becomes of the request, and is over before the lock lets another change in
	changeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settings.TierChangeTimeout)
	defer cancel()
	var monthly *model.ComputeAutoRenew
	var tier *model.ComputeTier
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		monthly, err = model.ComputeAutoRenewGetInTx(env, ctx, tx, request.NetworkId, model.ComputeAutoRenewModeMonthly, false)
		if err != nil {
			return err
		}
		tier, err = model.ComputeTierGetInTx(env, ctx, tx, request.NetworkId, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	ref := computePlanRefOfRow(monthly)
	switch {
	case tier == nil || tier.State == model.ComputeTierStateEnded:
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalPlanMoved}, nil
	case tier.Market.Store():
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalPlanInStore}, nil
	case monthly == nil || !monthly.Enabled || ref.market != tier.Market || ref.marketRef != tier.MarketRef:
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalPlanMoved}, nil
	}
	renews, start := computeTierRenews(settings, monthly, tier)
	if renews == product.Tier {
		// made before, its answer lost
		return &ComputeCheckoutAnswer{Changed: true, StartTime: start}, nil
	}
	if renews != request.RenewsTier {
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalPlanMoved}, nil
	}
	if paid, ok := computeTierProduct(settings, ComputeTierOfLevel(tier.Tier)); !ok || paid.PriceNanoUsd < product.PriceNanoUsd {
		if !ComputePlanSalesOpen(env, ctx, request.NetworkId) {
			return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalPlansClosed}, nil
		}
		amount := product.PriceNanoUsd
		if ok {
			amount -= paid.PriceNanoUsd
		}
		limits, err := ComputePurchaseCheck(env, ctx, settings, ComputeRegisteredLedgerSecrets(), &ComputePurchaseRequest{NetworkId: request.NetworkId, AmountNanoUsd: amount})
		if err != nil {
			return nil, err
		}
		if !limits.Allowed {
			return computeCheckoutLimited(settings, limits), nil
		}
	}
	answer, err := host.TierAtRenewal(changeCtx, &ComputeStripeTierRenewalRequest{
		NetworkId: request.NetworkId, MemberId: request.MemberId, SubscriptionId: ref.marketRef, Tier: product.Tier,
		ProductId: product.ProductId, PriceNanoUsd: product.PriceNanoUsd, RenewsTier: request.RenewsTier,
	})
	switch {
	case err != nil:
		return nil, err
	case answer == nil || !answer.Moved && !answer.Payer && answer.StartTime.IsZero():
		return nil, errors.New("compute auto-renew: a change from the next renewal answered no renewal")
	case answer.Payer:
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalPlanPayer}, nil
	case answer.Moved:
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalPlanMoved}, nil
	}
	if err := ComputeTierRenewalRecord(env, changeCtx, settings, request.NetworkId, ref.marketRef, product.Tier, answer.StartTime); err != nil {
		return nil, err
	}
	return &ComputeCheckoutAnswer{Changed: true, StartTime: answer.StartTime.UTC()}, nil
}

// Records what a Stripe subscription of networkId renews as from start, as Stripe holds it: also for a change whose own
// record was lost, from the subscription's event. It renews, so an end it was set to is taken back in the tier too.
// Nothing where the network's plan is another subscription by now.
func ComputeTierRenewalRecord(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, subscriptionId string, renews sidecar.ComputeTier, start time.Time) error {
	product, ok := computeTierProduct(settings, renews)
	if !ok || subscriptionId == "" || start.IsZero() {
		return fmt.Errorf("%w: a renewal names its subscription, a tier sold and its time", ErrComputeAutoRenewArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		monthly, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, networkId, model.ComputeAutoRenewModeMonthly, true)
		if err != nil || monthly == nil || monthly.Market.Store() || monthly.StripeSubscriptionId == nil || *monthly.StripeSubscriptionId != subscriptionId {
			return err
		}
		now, credits, from := clock.Now(), product.ComputeCredits, start.UTC()
		monthly.MonthlyCredits, monthly.MonthlyStartTime = &credits, &from
		if err := model.ComputeAutoRenewPutInTx(env, ctx, tx, monthly, now); err != nil {
			return err
		}
		tier, err := model.ComputeTierGetInTx(env, ctx, tx, networkId, true)
		if err != nil || tier == nil || tier.State != model.ComputeTierStateEnding || tier.Market != model.ComputeMarketStripe || tier.MarketRef != subscriptionId {
			return err
		}
		return computeTierChangeInTx(env, ctx, tx, settings, &ComputeTierChange{
			NetworkId: networkId, Market: model.ComputeMarketStripe, MarketRef: subscriptionId, State: model.ComputeTierStateActive,
		}, now)
	}, operator.DbIsolationReadCommitted)
}
