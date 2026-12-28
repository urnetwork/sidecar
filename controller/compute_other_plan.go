// A compute plan bought where another store already bills one (DESIGN-COMPUTE §48.6; "Paying is always easy",
// 2026-12-22): the payment is taken where the person is, the new plan is the network's, and the plan it took over from
// stays beside it as another plan (compute_other_plan) until its paid days are over.
//
//	credits   each payment's month's grant is credited at once and once, by its own reference, whichever plan it is of
//	          (compute_lot): nothing here moves credits.
//	days      the network's plan starts its paid month when the other one's ends. The payment was taken today for a month
//	          from today, so the days the other plan had left are owed: the network's plan next bills that much later
//	          (computePlanOwe), its store told by MoveNextBill and its Pro lasting as long (ExtendPro). A plan that bills
//	          once more all the same, since only its holder can end it, moves the network's plan again by the days it
//	          added, so no month is billed twice by us.
//	renewal   the other plan's renewal is turned off by us where its store lets us, Stripe's and Google Play's, each
//	          keeping its paid days; the App Store's only its holder can, whom the device helps (ComputeOtherPlanOf). One
//	          its holder turned back on is theirs, and is left alone.
//
// Which subscription is the network's plan: the newest. One already known as another plan stays one, so a late or
// repeated notice of it moves its own row alone, never the plan; one that was off and is bought again after the plan
// began is the newest once more. A subscription first heard of late, whose paid period began before the plan's, is
// another plan as well: whichever came first, the days owed are the same. When the network's plan ends while another
// lives, or one lives again after, that one is the plan (computePlanPromoteInTx). A plan whose month is refunded gives way
// to one that is paid for, and stays beside it, its refunded days counting for nothing, until its store bills it again.
//
// Nothing calls a store on a payment's path: a payment writes what is owed, and ComputeOtherPlanRun, which
// compute_auto_renew runs each minute, calls the stores and tries again with growing waits until each is done. The stores
// are asked for a state, never a step, so a call repeated after a crash changes nothing.
//
// Every function here runs under the network's fence, which each caller takes before it locks a row.

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// A store that would not move a plan's next bill, or turn another plan's renewal off, after the settings' tries: a
// person's paid days wait for a person.
const ComputeAlarmOtherPlan = "other_plan"

// The host registered no stores for other plans: their work waits.
var ErrComputePlanStoresUnavailable = errors.New("compute other plan: this host holds no stores")

// One move of a subscription's next bill, charging nothing.
type ComputePlanMove struct {
	NetworkId operator.Id
	Market    model.ComputeMarket
	MarketRef string
	// When it bills next as the ledger holds it, and when it is to.
	From time.Time
	To   time.Time
}

// What a move came to.
type ComputePlanMoveAnswer struct {
	// When the store bills it next.
	NextBillTime time.Time
	// It bills at the move's time, moved now or before. False where it billed again since, or changed, so the days owed
	// are counted from NextBillTime.
	Moved bool
}

// The stores' subscriptions as the other plans' work reaches them (server's ComputeServerPlanStores). Each call asks
// for a state: repeated, it changes nothing. Implementations are safe for concurrent use.
type ComputePlanStores interface {
	// Turns a subscription's renewal off, its paid period kept: done where it renews no more, holder where its store lets
	// only its holder.
	StopRenewal(ctx context.Context, market model.ComputeMarket, marketRef string) (model.ComputeOtherPlanStop, error)
	// Moves a subscription's next bill to the move's time; of one whose renewal is off, its paid end.
	MoveNextBill(ctx context.Context, move *ComputePlanMove) (*ComputePlanMoveAnswer, error)
	// Makes the Pro of a subscription's last paid period last until end, once.
	ExtendPro(ctx context.Context, networkId operator.Id, marketRef string, tier sidecar.ComputeTier, end time.Time) error
}

var (
	computePlanStoresLock sync.Mutex
	computePlanStores     ComputePlanStores
)

// Registers the host's stores, once a process. A second registration, or a nil one, panics.
func RegisterComputePlanStores(stores ComputePlanStores) {
	if stores == nil {
		panic("compute other plan: nil stores")
	}
	computePlanStoresLock.Lock()
	defer computePlanStoresLock.Unlock()
	if computePlanStores != nil {
		panic("compute other plan: the stores are registered once")
	}
	computePlanStores = stores
}

// The registered stores, nil until registered.
func ComputeRegisteredPlanStores() ComputePlanStores {
	computePlanStoresLock.Lock()
	defer computePlanStoresLock.Unlock()
	return computePlanStores
}

// A subscription: its market and its reference, kept across renewals. The zero value is none.
type computePlanRef struct {
	market    model.ComputeMarket
	marketRef string
}

// The subscription the monthly row stands for, on or off.
func computePlanRefOfRow(monthly *model.ComputeAutoRenew) computePlanRef {
	switch {
	case monthly == nil:
	case monthly.Market == model.ComputeMarketStripe && monthly.StripeSubscriptionId != nil:
		return computePlanRef{market: monthly.Market, marketRef: *monthly.StripeSubscriptionId}
	case monthly.Market.Store() && monthly.StoreRef != nil:
		return computePlanRef{market: monthly.Market, marketRef: *monthly.StoreRef}
	}
	return computePlanRef{}
}

// Whether tier holds paid days of ref at now.
func computeTierHolds(tier *model.ComputeTier, ref computePlanRef, now time.Time) bool {
	return tier != nil && tier.Market == ref.market && tier.MarketRef == ref.marketRef &&
		tier.State != model.ComputeTierStateEnded && now.Before(tier.PeriodEnd)
}

// The network's plan at now: the subscription its monthly row renews, else the one its tier still holds paid days of;
// none for neither.
func computePlanLive(monthly *model.ComputeAutoRenew, tier *model.ComputeTier, now time.Time) computePlanRef {
	if monthly != nil && monthly.Enabled {
		if ref := computePlanRefOfRow(monthly); ref != (computePlanRef{}) {
			return ref
		}
	}
	if tier != nil {
		if ref := (computePlanRef{market: tier.Market, marketRef: tier.MarketRef}); computeTierHolds(tier, ref, now) {
			return ref
		}
	}
	return computePlanRef{}
}

// What becomes of another plan's renewal, by its market: ours to turn off, but the App Store's.
func computeOtherPlanStopOf(market model.ComputeMarket) model.ComputeOtherPlanStop {
	if market == model.ComputeMarketAppStore {
		return model.ComputeOtherPlanStopHolder
	}
	return model.ComputeOtherPlanStopOwed
}

// The other plan networkId's plan becomes when taking, a newer subscription, takes its place at now; nil where there is
// none, or taking is the plan already. Its paid period is the tier's where the tier holds it; else none is known, which
// owes no day until its store names one.
func computePlanLeft(settings *model.ComputeLedgerSettings, networkId operator.Id, monthly *model.ComputeAutoRenew, tier *model.ComputeTier, taking computePlanRef, now time.Time) *model.ComputeOtherPlan {
	ref := computePlanLive(monthly, tier, now)
	if ref == (computePlanRef{}) || ref == taking {
		return nil
	}
	left := &model.ComputeOtherPlan{
		NetworkId: networkId, Market: ref.market, MarketRef: ref.marketRef, Tier: model.ComputeTierLevelMini,
		PeriodStart: now.UTC(), PeriodEnd: now.UTC(), Stop: computeOtherPlanStopOf(ref.market),
		Renews: monthly != nil && monthly.Enabled && computePlanRefOfRow(monthly) == ref,
	}
	if monthly != nil && monthly.MonthlyCredits != nil {
		if product, ok := computeTierProductOfCredits(settings, *monthly.MonthlyCredits); ok {
			left.Tier = ComputeTierLevelOf(product.Tier)
		}
	}
	if computeTierHolds(tier, ref, now) {
		left.Tier, left.PeriodStart, left.PeriodEnd = tier.Tier, tier.PeriodStart, tier.PeriodEnd
	}
	return left
}

// Takes what a notice of another plan says into its row: a paid period, zero for none, which only moves forward, and
// whether its store bills it again. One turned off before we did is done; one on again after that is its holder's.
func computeOtherPlanNotice(row *model.ComputeOtherPlan, tier sidecar.ComputeTier, periodStart time.Time, periodEnd time.Time, renews bool) {
	if row.PeriodEnd.Before(periodEnd) {
		row.Tier, row.PeriodStart, row.PeriodEnd = ComputeTierLevelOf(tier), periodStart.UTC(), periodEnd.UTC()
		row.Refunded = false
	}
	if row.Renews && !renews && row.Stop == model.ComputeOtherPlanStopOwed {
		row.Stop = model.ComputeOtherPlanStopDone
	}
	row.Renews = renews
}

// The days another plan holds past from, the start of the network's plan, that the plan was not moved past yet.
func computeOtherPlanOwed(row *model.ComputeOtherPlan, from time.Time) time.Duration {
	if row.Refunded {
		return 0
	}
	if from.Before(row.PeriodStart) {
		from = row.PeriodStart
	}
	if row.PassedEnd != nil && from.Before(*row.PassedEnd) {
		from = *row.PassedEnd
	}
	return max(row.PeriodEnd.Sub(from), 0)
}

// Whether another plan holds paid days at now.
func computeOtherPlanPaid(row *model.ComputeOtherPlan, now time.Time) bool {
	return !row.Refunded && now.Before(row.PeriodEnd)
}

// Whether another plan has work for the sweep: a move, or a renewal to turn off.
func computeOtherPlanOpen(row *model.ComputeOtherPlan) bool {
	return row.MoveTo != nil || (row.Renews && row.Stop == model.ComputeOtherPlanStopOwed)
}

// Puts a move under way on the next bill of the network's plan as tier holds it: whether it changed. The days owed stay
// as many where the plan billed again before its store could be asked, or where another plan took its place, which is
// owed them all from then on.
func computePlanMoveRebase(tier *model.ComputeTier, row *model.ComputeOtherPlan) bool {
	if row.MoveTo == nil || row.MoveFrom.Equal(tier.PeriodEnd) {
		return false
	}
	from, to := tier.PeriodEnd, tier.PeriodEnd.Add(row.MoveTo.Sub(*row.MoveFrom))
	row.MoveFrom, row.MoveTo = &from, &to
	return true
}

// Counts the days the network's plan, whose tier is given, is owed by its other plans, and opens the work each has at
// now: the rows it changed. A move under way grows by what is added to it. Less than the settings' least move, such as
// the minutes between two stores' clocks, is let go.
func computePlanOwe(settings *model.ComputeLedgerSettings, tier *model.ComputeTier, others []*model.ComputeOtherPlan, now time.Time) []*model.ComputeOtherPlan {
	changed := []*model.ComputeOtherPlan{}
	for _, row := range others {
		change := computePlanMoveRebase(tier, row)
		if owed := computeOtherPlanOwed(row, tier.PeriodStart); 0 < owed {
			passed := row.PeriodEnd
			row.PassedEnd = &passed
			change = true
			if settings.OtherPlanMoveMinTime <= owed {
				from, to := tier.PeriodEnd, tier.PeriodEnd.Add(owed)
				if row.MoveTo != nil {
					from, to = *row.MoveFrom, row.MoveTo.Add(owed)
				}
				row.MoveFrom, row.MoveTo = &from, &to
			}
		}
		if open := computeOtherPlanOpen(row); open != (row.NextTryTime != nil) || (open && change) {
			row.TryCount, row.NextTryTime = 0, nil
			if open {
				next := now.UTC()
				row.NextTryTime = &next
			}
			change = true
		}
		if change {
			changed = append(changed, row)
		}
	}
	return changed
}

// The other plan of ref among others, nil for none.
func computeOtherPlanOfRef(others []*model.ComputeOtherPlan, ref computePlanRef) *model.ComputeOtherPlan {
	for _, row := range others {
		if row.Market == ref.market && row.MarketRef == ref.marketRef {
			return row
		}
	}
	return nil
}

// A network's plan as its rows stand, read locked under its fence.
type computePlanRows struct {
	monthly *model.ComputeAutoRenew
	tier    *model.ComputeTier
	others  []*model.ComputeOtherPlan
}

func computePlanRowsInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, lock bool) (*computePlanRows, error) {
	monthly, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, networkId, model.ComputeAutoRenewModeMonthly, lock)
	if err != nil {
		return nil, err
	}
	tier, err := model.ComputeTierGetInTx(env, ctx, tx, networkId, lock)
	if err != nil {
		return nil, err
	}
	others, err := model.ComputeOtherPlansInTx(env, ctx, tx, networkId, lock)
	if err != nil {
		return nil, err
	}
	return &computePlanRows{monthly: monthly, tier: tier, others: others}, nil
}

// Whether the network's plan is paid for: its tier holds a period of the plan the monthly row stands for, or of the only
// one there is. Before that the tier, where there is one, is the plan's it took over from.
func (self *computePlanRows) credited() bool {
	if self.tier == nil || self.tier.State == model.ComputeTierStateEnded {
		return false
	}
	ref := computePlanRefOfRow(self.monthly)
	return ref == (computePlanRef{}) || ref == computePlanRef{market: self.tier.Market, marketRef: self.tier.MarketRef}
}

// Writes what the network's plan is owed by its other plans, and their open work, as its rows stand now; nothing before
// the plan is paid for, so no other plan is turned off for a payment that did not come.
func computePlanSettleInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, now time.Time) error {
	rows, err := computePlanRowsInTx(env, ctx, tx, networkId, true)
	if err != nil || len(rows.others) == 0 || !rows.credited() {
		return err
	}
	return computeOtherPlansPutInTx(env, ctx, tx, computePlanOwe(settings, rows.tier, rows.others, now), now)
}

func computeOtherPlansPutInTx(env operator.Env, ctx context.Context, tx operator.DbTx, others []*model.ComputeOtherPlan, now time.Time) error {
	for _, row := range others {
		if err := model.ComputeOtherPlanPutInTx(env, ctx, tx, row, now); err != nil {
			return err
		}
	}
	return nil
}

// Puts taking, a newer subscription, in the place of the network's plan: the plan it leaves becomes another plan. A move
// under way stays on its row and is owed to the new plan once that is paid for (computePlanMoveRebase). One of replaced,
// the references taking was known by as another plan, is that no more, and the days it was still owed go to the row of
// the plan that is left. The caller writes the monthly row, and the tier with the paid period.
func computePlanTakeInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, rows *computePlanRows, taking computePlanRef, now time.Time, replaced ...computePlanRef) error {
	others := []*model.ComputeOtherPlan{}
	owed := time.Duration(0)
	for _, row := range rows.others {
		if ref := (computePlanRef{market: row.Market, marketRef: row.MarketRef}); ref != taking && !slices.Contains(replaced, ref) {
			others = append(others, row)
			continue
		}
		if row.MoveTo != nil {
			owed += row.MoveTo.Sub(*row.MoveFrom)
		}
		if err := model.ComputeOtherPlanDeleteInTx(env, ctx, tx, networkId, row.Market, row.MarketRef); err != nil {
			return err
		}
	}
	rows.others = others
	left := computePlanLeft(settings, networkId, rows.monthly, rows.tier, taking, now)
	if left == nil {
		return nil
	}
	if 0 < owed {
		from, to := left.PeriodEnd, left.PeriodEnd.Add(owed)
		left.MoveFrom, left.MoveTo = &from, &to
	}
	return model.ComputeOtherPlanPutInTx(env, ctx, tx, left, now)
}

// The other plan among others that lives longest at now: one with paid days or a renewal, one that renews first, then the
// one with the latest paid end, and one refunded last; nil where none does.
func computePlanNext(others []*model.ComputeOtherPlan, now time.Time) *model.ComputeOtherPlan {
	var next *model.ComputeOtherPlan
	for _, row := range others {
		if !row.Renews && !computeOtherPlanPaid(row, now) {
			continue
		}
		switch {
		case next == nil:
			next = row
		case row.Refunded != next.Refunded:
			if next.Refunded {
				next = row
			}
		case row.Renews != next.Renews:
			if row.Renews {
				next = row
			}
		case next.PeriodEnd.Before(row.PeriodEnd):
			next = row
		}
	}
	return next
}

// Puts the network's plan, whose month was refunded, beside another one that is paid for, which becomes the plan, or one
// that only renews where it does not itself; nothing where none is. Whether it renews is its holder's affair, so nobody
// turns that off, and once its store bills it again it is the plan when no other is.
func computePlanGiveWayInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, now time.Time) error {
	rows, err := computePlanRowsInTx(env, ctx, tx, networkId, true)
	if err != nil || rows.tier == nil {
		return err
	}
	ref, tier := computePlanRef{market: rows.tier.Market, marketRef: rows.tier.MarketRef}, rows.tier
	renews := rows.monthly != nil && rows.monthly.Enabled && computePlanRefOfRow(rows.monthly) == ref
	if next := computePlanNext(rows.others, now); next == nil || (renews && !computeOtherPlanPaid(next, now)) {
		return nil
	}
	err = model.ComputeOtherPlanPutInTx(env, ctx, tx, &model.ComputeOtherPlan{
		NetworkId: networkId, Market: ref.market, MarketRef: ref.marketRef, Tier: tier.Tier,
		PeriodStart: tier.PeriodStart, PeriodEnd: tier.PeriodEnd, Refunded: true, Renews: renews, Stop: model.ComputeOtherPlanStopDone,
	}, now)
	if err != nil {
		return err
	}
	return computePlanPromoteInTx(env, ctx, tx, settings, networkId, now)
}

// Makes the network's plan, which ended, the other plan that lives longest (computePlanNext); nothing where none does.
func computePlanPromoteInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, now time.Time) error {
	rows, err := computePlanRowsInTx(env, ctx, tx, networkId, true)
	if err != nil {
		return err
	}
	next := computePlanNext(rows.others, now)
	if next == nil {
		return nil
	}
	monthly := rows.monthly
	if monthly == nil {
		monthly = &model.ComputeAutoRenew{NetworkId: networkId, Mode: model.ComputeAutoRenewModeMonthly}
	}
	if product, ok := computeTierProduct(settings, ComputeTierOfLevel(next.Tier)); ok {
		credits := product.ComputeCredits
		monthly.MonthlyCredits = &credits
	}
	marketRef := next.MarketRef
	monthly.MonthlyStartTime = nil
	monthly.Enabled = next.Renews
	monthly.Market = next.Market
	monthly.PayerMemberId, monthly.StripeCustomerId, monthly.StripePaymentMethodId = nil, nil, nil
	monthly.StripeSubscriptionId, monthly.StoreRef = nil, nil
	if next.Market == model.ComputeMarketStripe {
		monthly.StripeSubscriptionId = &marketRef
	} else {
		monthly.StoreRef = &marketRef
	}
	monthly.OffReason = nil
	if err := model.ComputeAutoRenewPutInTx(env, ctx, tx, monthly, now); err != nil {
		return err
	}
	if next.PeriodStart.Before(next.PeriodEnd) {
		state := model.ComputeTierStateEnding
		switch {
		case next.Refunded:
			state = model.ComputeTierStateEnded
		case next.Renews:
			state = model.ComputeTierStateActive
		}
		err := model.ComputeTierPutInTx(env, ctx, tx, &model.ComputeTier{
			NetworkId: networkId, Tier: next.Tier, Market: next.Market, MarketRef: next.MarketRef,
			PeriodStart: next.PeriodStart, PeriodEnd: next.PeriodEnd, State: state,
		}, now)
		if err != nil {
			return err
		}
	}
	if err := model.ComputeOtherPlanDeleteInTx(env, ctx, tx, networkId, next.Market, next.MarketRef); err != nil {
		return err
	}
	// a move under way of a third plan's days is owed to this one now
	return computePlanSettleInTx(env, ctx, tx, settings, networkId, now)
}

// Records a paid period of a Stripe subscription, credited just now (invoice.paid), whichever of it and the checkout's
// completion comes first: the network's plan's own; another plan's, which moves its row; or a subscription not heard of
// yet, the network's plan where it began after the one that stands, and another plan where it began before.
func computePlanPeriodInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, period *ComputeTierChange, now time.Time) error {
	rows, err := computePlanRowsInTx(env, ctx, tx, period.NetworkId, true)
	if err != nil {
		return err
	}
	ref := computePlanRef{market: period.Market, marketRef: period.MarketRef}
	live := computePlanLive(rows.monthly, rows.tier, now)
	if other := computeOtherPlanOfRef(rows.others, ref); other != nil {
		computeOtherPlanNotice(other, period.Tier, period.PeriodStart, period.PeriodEnd, other.Renews)
		if err := model.ComputeOtherPlanPutInTx(env, ctx, tx, other, now); err != nil {
			return err
		}
		if live == (computePlanRef{}) {
			return computePlanPromoteInTx(env, ctx, tx, settings, period.NetworkId, now)
		}
		return computePlanSettleInTx(env, ctx, tx, settings, period.NetworkId, now)
	}
	if live != (computePlanRef{}) && live != ref {
		if computeTierHolds(rows.tier, live, now) && period.PeriodStart.Before(rows.tier.PeriodStart) {
			err := model.ComputeOtherPlanPutInTx(env, ctx, tx, &model.ComputeOtherPlan{
				NetworkId: period.NetworkId, Market: period.Market, MarketRef: period.MarketRef, Tier: ComputeTierLevelOf(period.Tier),
				PeriodStart: period.PeriodStart, PeriodEnd: period.PeriodEnd, Renews: true, Stop: computeOtherPlanStopOf(period.Market),
			}, now)
			if err != nil {
				return err
			}
			return computePlanSettleInTx(env, ctx, tx, settings, period.NetworkId, now)
		}
		if err := computePlanTakeInTx(env, ctx, tx, settings, period.NetworkId, rows, ref, now); err != nil {
			return err
		}
		// its checkout's completion, still to come, names the payer and customer
		product, ok := computeTierProduct(settings, period.Tier)
		if !ok {
			return fmt.Errorf("%w: a period of a tier the settings do not sell", ErrComputeAutoRenewArgs)
		}
		monthly := rows.monthly
		if monthly == nil {
			monthly = &model.ComputeAutoRenew{NetworkId: period.NetworkId, Mode: model.ComputeAutoRenewModeMonthly}
		}
		credits, subscriptionId := product.ComputeCredits, period.MarketRef
		monthly.Enabled, monthly.Market, monthly.MonthlyCredits = true, model.ComputeMarketStripe, &credits
		monthly.PayerMemberId, monthly.StripeCustomerId, monthly.StripePaymentMethodId = nil, nil, nil
		monthly.StripeSubscriptionId, monthly.StoreRef, monthly.OffReason = &subscriptionId, nil, nil
		monthly.MonthlyStartTime = nil
		if err := model.ComputeAutoRenewPutInTx(env, ctx, tx, monthly, now); err != nil {
			return err
		}
	}
	if err := computeTierChangeInTx(env, ctx, tx, settings, period, now); err != nil {
		return err
	}
	return computePlanSettleInTx(env, ctx, tx, settings, period.NetworkId, now)
}

// Whether change's period is row's last one, whose end may have been moved past other days while it was the network's plan
// (computeTierSamePeriod).
func computeOtherPlanSamePeriod(row *model.ComputeOtherPlan, change *ComputeTierChange) bool {
	return row.PeriodEnd.Equal(change.PeriodEnd) ||
		(change.PeriodEnd.Before(row.PeriodEnd) && !change.PeriodStart.Before(row.PeriodStart))
}

// Ends the paid period of another plan that was refunded or revoked: its days that no store moved a bill past yet are
// owed no more, and those one did stay. False where change's subscription is none of its network's other plans.
func computeOtherPlanRefundedInTx(env operator.Env, ctx context.Context, tx operator.DbTx, change *ComputeTierChange, now time.Time) (bool, error) {
	others, err := model.ComputeOtherPlansInTx(env, ctx, tx, change.NetworkId, true)
	if err != nil {
		return false, err
	}
	row := computeOtherPlanOfRef(others, computePlanRef{market: change.Market, marketRef: change.MarketRef})
	if row == nil {
		return false, nil
	}
	if !computeOtherPlanSamePeriod(row, change) {
		return true, nil
	}
	passed := row.PeriodEnd
	row.Refunded, row.PassedEnd, row.MoveFrom, row.MoveTo = true, &passed, nil, nil
	if !computeOtherPlanOpen(row) {
		row.TryCount, row.NextTryTime = 0, nil
	}
	return true, model.ComputeOtherPlanPutInTx(env, ctx, tx, row, now)
}

// What one run of the other plans' work did.
type ComputeOtherPlanRunResult struct {
	// The rows whose work was due.
	DueCount int
	// Renewals turned off, or found their holder's; next bills moved; and rows a store failed.
	StoppedCount int
	MovedCount   int
	FailedCount  int
}

// Does the other plans' work that is due (see the file header): at most the settings' batch, the longest due first. A
// store that fails one row leaves the others: its error is counted and its row tried again after a wait. nil without
// stores or work.
func ComputeOtherPlanRun(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings) (*ComputeOtherPlanRunResult, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var due []*model.ComputeOtherPlan
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		due, err = model.ComputeOtherPlansDueInTx(env, ctx, tx, clock.Now(), settings.OtherPlanBatchCount)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil || len(due) == 0 {
		return nil, err
	}
	stores := ComputeRegisteredPlanStores()
	if stores == nil {
		return nil, ErrComputePlanStoresUnavailable
	}
	result := &ComputeOtherPlanRunResult{DueCount: len(due)}
	for _, row := range due {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if err := computeOtherPlanStep(env, ctx, settings, stores, row, result); err != nil {
			return result, err
		}
	}
	return result, nil
}

// One row's work: read under the fence, done at the stores with nothing held, and written under the fence again. The
// error is the ledger's; a store's is the row's next try.
func computeOtherPlanStep(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, stores ComputePlanStores, due *model.ComputeOtherPlan, result *ComputeOtherPlanRunResult) error {
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	ref := computePlanRef{market: due.Market, marketRef: due.MarketRef}
	var stop bool
	var move *ComputePlanMove
	var tier sidecar.ComputeTier
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		stop, move, tier = false, nil, 0
		if err := model.ComputeFenceInTx(env, ctx, tx, due.NetworkId); err != nil {
			return err
		}
		rows, err := computePlanRowsInTx(env, ctx, tx, due.NetworkId, true)
		if err != nil {
			return err
		}
		row := computeOtherPlanOfRef(rows.others, ref)
		if row == nil || row.NextTryTime == nil || !rows.credited() {
			if row != nil && row.NextTryTime != nil {
				// opened again when the plan is paid for
				row.NextTryTime = nil
				return model.ComputeOtherPlanPutInTx(env, ctx, tx, row, clock.Now())
			}
			return nil
		}
		stop = row.Renews && row.Stop == model.ComputeOtherPlanStopOwed
		if computePlanMoveRebase(rows.tier, row) {
			// another row's move, or a bill, moved it since
			if err := model.ComputeOtherPlanPutInTx(env, ctx, tx, row, clock.Now()); err != nil {
				return err
			}
		}
		if row.MoveTo != nil {
			tier = ComputeTierOfLevel(rows.tier.Tier)
			move = &ComputePlanMove{NetworkId: due.NetworkId, Market: rows.tier.Market, MarketRef: rows.tier.MarketRef, From: *row.MoveFrom, To: *row.MoveTo}
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil || (!stop && move == nil) {
		return err
	}
	var stopped model.ComputeOtherPlanStop
	var moved *ComputePlanMoveAnswer
	var stopErr, moveErr error
	if stop {
		if stopped, stopErr = stores.StopRenewal(ctx, due.Market, due.MarketRef); stopErr == nil {
			result.StoppedCount += 1
		}
	}
	if move != nil {
		if moved, moveErr = stores.MoveNextBill(ctx, move); moveErr == nil && moved.Moved {
			moveErr = stores.ExtendPro(ctx, due.NetworkId, move.MarketRef, tier, moved.NextBillTime)
		}
		if moveErr == nil && moved.Moved {
			result.MovedCount += 1
		}
	}
	failed := stopErr != nil || moveErr != nil
	if failed {
		result.FailedCount += 1
	}
	alarm := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		alarm = false
		if err := model.ComputeFenceInTx(env, ctx, tx, due.NetworkId); err != nil {
			return err
		}
		rows, err := computePlanRowsInTx(env, ctx, tx, due.NetworkId, true)
		if err != nil {
			return err
		}
		row := computeOtherPlanOfRef(rows.others, ref)
		if row == nil {
			return nil
		}
		now := clock.Now()
		if stop && stopErr == nil && row.Stop == model.ComputeOtherPlanStopOwed {
			row.Stop = stopped
			if stopped == model.ComputeOtherPlanStopDone {
				row.Renews = false
			}
		}
		if move != nil && moveErr == nil && computePlanMoved(settings, rows.tier, row, move, moved) {
			if err := model.ComputeTierPutInTx(env, ctx, tx, rows.tier, now); err != nil {
				return err
			}
		}
		alarm = computeOtherPlanTried(settings, row, failed, now)
		return model.ComputeOtherPlanPutInTx(env, ctx, tx, row, now)
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return err
	}
	if alarm {
		computeAlarm(env)(ComputeAlarmOtherPlan)
	}
	return nil
}

// Takes a move's answer into its row and the network's tier: whether the tier changed. A move that grew while its store
// was asked keeps what was added, and one its store made in part, since the store moves a bill only so far at once, keeps
// the rest; what is left under the settings' least move, as a store that counts whole seconds leaves, is let go. One its
// store answers was not made, since the plan billed again or changed since, is owed from the bill that stands now.
func computePlanMoved(settings *model.ComputeLedgerSettings, tier *model.ComputeTier, row *model.ComputeOtherPlan, move *ComputePlanMove, answer *ComputePlanMoveAnswer) bool {
	next := answer.NextBillTime.UTC()
	switch {
	case tier == nil || tier.Market != move.Market || tier.MarketRef != move.MarketRef:
		// taken over meanwhile: the days are owed to another plan now
		return false
	case row.MoveTo == nil && answer.Moved && tier.PeriodEnd.Equal(move.From) && move.From.Before(next):
		// the other month was refunded meanwhile, and its store moved the bill all the same: those days stay
		tier.PeriodEnd = next
		return true
	case row.MoveTo == nil || !row.MoveFrom.Equal(move.From):
		return false
	}
	left := row.MoveTo.Sub(*row.MoveFrom)
	if answer.Moved {
		left -= min(max(next.Sub(move.From), 0), move.To.Sub(move.From))
	}
	row.MoveFrom, row.MoveTo = nil, nil
	if settings.OtherPlanMoveMinTime <= left {
		to := next.Add(left)
		row.MoveFrom, row.MoveTo = &next, &to
	}
	if !answer.Moved || !tier.PeriodEnd.Before(next) {
		return false
	}
	tier.PeriodEnd = next
	return true
}

// Sets when row's work is tried next, nil once it has none: at once where a store answered, after a growing wait where it
// failed. Whether it failed often enough to ask a person.
func computeOtherPlanTried(settings *model.ComputeLedgerSettings, row *model.ComputeOtherPlan, failed bool, now time.Time) bool {
	if !computeOtherPlanOpen(row) {
		row.TryCount, row.NextTryTime = 0, nil
		return false
	}
	wait := time.Duration(0)
	if failed {
		wait = settings.OtherPlanRetryInterval
		for i := int32(0); i < row.TryCount && wait < settings.OtherPlanRetryMaxInterval; i += 1 {
			wait *= 2
		}
		wait = min(wait, settings.OtherPlanRetryMaxInterval)
		row.TryCount += 1
	} else {
		row.TryCount = 0
	}
	next := now.Add(wait).UTC()
	row.NextTryTime = &next
	return failed && row.TryCount == settings.OtherPlanAlarmTryCount
}

// What a person is told of another plan's renewal: identifiers of the tiers route.
type ComputeOtherPlanRenewal string

const (
	// It bills again unless its holder turns it off.
	ComputeOtherPlanRenewalOn ComputeOtherPlanRenewal = "on"
	// We are turning it off.
	ComputeOtherPlanRenewalStopping ComputeOtherPlanRenewal = "stopping"
	// It bills no more, and lasts until its paid end.
	ComputeOtherPlanRenewalOff ComputeOtherPlanRenewal = "off"
)

// The other plan a person is told of beside the network's plan (§48.6).
type ComputeOtherPlanState struct {
	Market  model.ComputeMarket
	Tier    model.ComputeTierLevel
	Renewal ComputeOtherPlanRenewal
	// Its paid days' end; its next bill where it renews.
	PeriodEnd time.Time
}

// The other plan networkId's people are told of, nil for none and before the network's plan is paid for, so nobody is
// asked to end one plan for a payment that did not come: the one that bills again first, then the one that lasts longest.
func ComputeOtherPlanOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (*ComputeOtherPlanState, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var rows *computePlanRows
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		rows, err = computePlanRowsInTx(env, ctx, tx, networkId, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	return computeOtherPlanTold(settings, rows, clock.Now()), nil
}

// ComputeOtherPlanOf's choice among rows at now.
func computeOtherPlanTold(settings *model.ComputeLedgerSettings, rows *computePlanRows, now time.Time) *ComputeOtherPlanState {
	if !rows.credited() {
		return nil
	}
	live := []*model.ComputeOtherPlan{}
	for _, row := range rows.others {
		if row.Renews || computeOtherPlanPaid(row, now) {
			live = append(live, row)
		}
	}
	if len(live) == 0 {
		return nil
	}
	row := slices.MaxFunc(live, func(a *model.ComputeOtherPlan, b *model.ComputeOtherPlan) int {
		if a.Renews != b.Renews {
			if a.Renews {
				return 1
			}
			return -1
		}
		return a.PeriodEnd.Compare(b.PeriodEnd)
	})
	state := &ComputeOtherPlanState{Market: row.Market, Tier: row.Tier, Renewal: ComputeOtherPlanRenewalOff, PeriodEnd: row.PeriodEnd}
	switch {
	case !row.Renews:
	case row.Stop == model.ComputeOtherPlanStopOwed && row.TryCount < settings.OtherPlanAskTryCount:
		state.Renewal = ComputeOtherPlanRenewalStopping
	default:
		state.Renewal = ComputeOtherPlanRenewalOn
	}
	return state
}
