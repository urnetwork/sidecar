// A network's compute tier as compute_tier holds it (DESIGN-COMPUTE §48.5, §48.6, §48.17; D-TIER-1, D-TIER-12,
// D-TIER-18; entry 23 of DESIGN-SECOND-PASS.md until its fold): the tier its current period paid for, where it was
// bought, that period, and the state of its subscription, written by every path that learns of a tier's period or of a
// change of its renewal:
//
//	Stripe     invoice.paid (ComputeMonthlyGrant) writes the period, active; invoice.payment_failed
//	           (ComputeMonthlyPaymentFailed) the retry; customer.subscription.updated (ComputeMonthlyStateChanged) whether
//	           it renews, ending where it is set to cancel at its period's end; customer.subscription.deleted
//	           (ComputeMonthlyEnded), and auto-renew turned off (which cancels it at once), the end
//	the stores each month credited (ComputeCreditTierPeriod) its period, active, whichever of the app's report and the
//	           store's notice credits it; each report of a subscription (ComputeMonthlyStoreReport) its period and state
//	           as the store answered it:
//	           active, in the store's billing retry, ending at its period's end, or ended; a refunded or revoked period
//	           (ComputeTierChanged) ends it
//
// One row a network, which stands for the subscription the network's monthly plan names (compute_auto_renew.go): the
// store report's decision, or for Stripe the plan's own subscription, so a second subscription renewing beside it
// never moves the row. Within one subscription a period only moves forward: an earlier period, replayed or late,
// changes nothing; the same period again keeps its first start and the higher tier, since an upgrade takes effect at
// once and a downgrade only at the next renewal (D-BAL-8); and a period, once ended by a refund, stays ended. A change
// of state alone needs the row to hold its subscription already, and an ended tier comes back only with a paid period.
//
// The tiers' prices and grants are the ledger's settings (ComputeLedgerSettings' TierPlans, QD-702):
// ComputeTierProductSettings gives the root's store products from them, so what the server sells, credits and checks
// is one list; the device's own default list is held to it by model's compute_store_products_test.go.

package controller

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The tier's number as compute_tier holds it: the root's identifier and the ledger's are the same numbers
// (compute_store_products_test.go holds them to one table).
func ComputeTierLevelOf(tier sidecar.ComputeTier) model.ComputeTierLevel {
	return model.ComputeTierLevel(tier)
}

// The root's tier of a compute_tier number.
func ComputeTierOfLevel(level model.ComputeTierLevel) sidecar.ComputeTier {
	return sidecar.ComputeTier(level)
}

// The store products the ledger's settings sell (see the file header): each of TierPlans, in its order, at its price
// and compute credits. Nil settings take the ledger's defaults.
func ComputeTierProductSettings(ledger *model.ComputeLedgerSettings) *sidecar.ComputeStoreProductSettings {
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	settings := &sidecar.ComputeStoreProductSettings{Tiers: []*sidecar.ComputeTierSettings{}}
	for _, plan := range ledger.TierPlans {
		settings.Tiers = append(settings.Tiers, &sidecar.ComputeTierSettings{
			Tier:           ComputeTierOfLevel(plan.Tier),
			PriceNanoUsd:   plan.PriceNanoUsd,
			ComputeCredits: plan.ComputeCredits,
		})
	}
	return settings
}

// The product of tier as the ledger's settings sell it, false for a tier they do not.
func computeTierProduct(ledger *model.ComputeLedgerSettings, tier sidecar.ComputeTier) (*sidecar.ComputeStoreProduct, bool) {
	return sidecar.ComputeStoreProductOfTier(ComputeTierProductSettings(ledger), tier)
}

// A tier's period, or a change of its subscription's state, as a store's or Stripe's path learned it.
type ComputeTierChange struct {
	NetworkId operator.Id
	// stripe, app_store or google_play.
	Market model.ComputeMarket
	// The subscription, kept across its renewals: Stripe's subscription id, the App Store's original transaction id,
	// Play's purchase token.
	MarketRef string
	// The tier the period paid for; zero for a change of state alone, which keeps the row's.
	Tier sidecar.ComputeTier
	// The period paid for, ending at its next renewal; both zero for a change of state alone.
	PeriodStart time.Time
	PeriodEnd   time.Time
	State       model.ComputeTierState
}

// Whether the change names a network, a market that sells tiers, its subscription and a state, and either a tier
// sold for a period that ends after it starts, or neither.
func (self *ComputeTierChange) check(ledger *model.ComputeLedgerSettings) error {
	var zero operator.Id
	switch {
	case self == nil || self.NetworkId == zero || self.MarketRef == "" || !self.State.Valid():
		return fmt.Errorf("%w: a tier's change names its network, its subscription and a state", ErrComputeAutoRenewArgs)
	case self.Market != model.ComputeMarketStripe && !self.Market.Store():
		return fmt.Errorf("%w: %s sells no tier", ErrComputeAutoRenewArgs, self.Market)
	case len(self.MarketRef) > ledger.StoreSubscriptionRefMaxByteCount:
		return fmt.Errorf("%w: a subscription reference past %d bytes", ErrComputeAutoRenewArgs, ledger.StoreSubscriptionRefMaxByteCount)
	case self.PeriodStart.IsZero() && self.PeriodEnd.IsZero():
		return nil
	case !self.PeriodStart.Before(self.PeriodEnd):
		return fmt.Errorf("%w: a period that does not end after it starts", ErrComputeAutoRenewArgs)
	}
	if _, ok := computeTierProduct(ledger, self.Tier); !ok {
		return fmt.Errorf("%w: a period of a tier the settings do not sell", ErrComputeAutoRenewArgs)
	}
	return nil
}

// What change does to the network's row, current, nil where it has none (see the file header): the row to write, nil
// for none. The caller has decided the change's subscription is the network's plan.
func computeTierNext(current *model.ComputeTier, change *ComputeTierChange) *model.ComputeTier {
	period := !change.PeriodEnd.IsZero()
	own := current != nil && current.Market == change.Market && current.MarketRef == change.MarketRef
	switch {
	case !period && !own:
		// a change of state of a subscription the row does not hold, or of none: no period to write
		return nil
	case !period:
		if current.State == change.State || current.State == model.ComputeTierStateEnded {
			return nil
		}
		next := *current
		next.State = change.State
		return &next
	case own && change.PeriodEnd.Before(current.PeriodEnd):
		// an earlier period, replayed or late: the row keeps its later one
		return nil
	}
	next := &model.ComputeTier{
		NetworkId:   change.NetworkId,
		Tier:        ComputeTierLevelOf(change.Tier),
		Market:      change.Market,
		MarketRef:   change.MarketRef,
		PeriodStart: change.PeriodStart.UTC(),
		PeriodEnd:   change.PeriodEnd.UTC(),
		State:       change.State,
	}
	if own {
		// the subscription's device stays the one that first reported it (§48.6)
		next.StoreSidecarId = current.StoreSidecarId
	}
	if own && change.Market == model.ComputeMarketStripe && change.State == model.ComputeTierStateActive && current.State == model.ComputeTierStateEnding {
		// a paid invoice, as an upgrade's, says nothing of the next one: the subscription's own update does
		next.State = model.ComputeTierStateEnding
	}
	if own && change.PeriodEnd.Equal(current.PeriodEnd) {
		// the same period again, or an upgrade within it: its first start, the higher tier, and an end that stays
		if current.PeriodStart.Before(next.PeriodStart) {
			next.PeriodStart = current.PeriodStart
		}
		next.Tier = max(next.Tier, current.Tier)
		if current.State == model.ComputeTierStateEnded {
			next.State = model.ComputeTierStateEnded
		}
		if next.Tier == current.Tier && next.State == current.State && next.PeriodStart.Equal(current.PeriodStart) {
			return nil
		}
	}
	return next
}

// Whether change's subscription may hold the network's tier beside monthly, its plan's row, nil for none: it is the
// plan's own, or no plan renews.
func computeMonthlyLeavesTier(monthly *model.ComputeAutoRenew, change *ComputeTierChange) bool {
	if monthly == nil || !monthly.Enabled {
		return true
	}
	ref := monthly.StripeSubscriptionId
	if change.Market.Store() {
		ref = monthly.StoreRef
	}
	return ref != nil && *ref == change.MarketRef
}

// Writes change in tx (computeTierNext), the network's row read locked; nothing where it changes nothing.
func computeTierChangeInTx(env operator.Env, ctx context.Context, tx operator.DbTx, ledger *model.ComputeLedgerSettings, change *ComputeTierChange, now time.Time) error {
	if err := change.check(ledger); err != nil {
		return err
	}
	current, err := model.ComputeTierGetInTx(env, ctx, tx, change.NetworkId, true)
	if err != nil {
		return err
	}
	next := computeTierNext(current, change)
	if next == nil {
		return nil
	}
	return model.ComputeTierPutInTx(env, ctx, tx, next, now)
}

// Ends a refunded, revoked or voided period of a tier (the stores' refund paths): the row's state ended where it holds
// change's subscription at the same period; a refund of an earlier period, or of a subscription the row does not
// hold, changes nothing.
func ComputeTierChanged(env operator.Env, ctx context.Context, ledger *model.ComputeLedgerSettings, change *ComputeTierChange) error {
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	if err := change.check(ledger); err != nil {
		return err
	}
	if change.State != model.ComputeTierStateEnded || change.PeriodEnd.IsZero() {
		return fmt.Errorf("%w: a refunded period names its end, and ends", ErrComputeAutoRenewArgs)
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
		current, err := model.ComputeTierGetInTx(env, ctx, tx, change.NetworkId, true)
		if err != nil || current == nil || current.Market != change.Market || current.MarketRef != change.MarketRef ||
			!current.PeriodEnd.Equal(change.PeriodEnd.UTC()) || current.State == model.ComputeTierStateEnded {
			return err
		}
		current.State = model.ComputeTierStateEnded
		return model.ComputeTierPutInTx(env, ctx, tx, current, clock.Now())
	}, operator.DbIsolationReadCommitted)
}
