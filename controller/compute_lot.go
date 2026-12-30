// Lots (DESIGN-COMPUTE §9.4, §9.5, §9.11, §9.12, D-BAL-10, IC-4; BAL-M12-07): crediting a lot once and reversing one,
// each in one transaction under the network's fence, which compute_settle's booking and the lost cache's rebuild also
// take, then the projection through the drop script's version guard, as a booking's drop does.
//
//	ComputeCreditLot   a lot under UNIQUE (market, market_ref), so a webhook replayed twice credits once: a replay
//	                   answers the lot that stands and credits nothing. The account's settled balance rises by the
//	                   lot and its version by one; any overrun, charges no lot paid that left settled below the lots'
//	                   remaining, is drawn from the new lot at once, its draws written for the charges it pays, so a
//	                   later refund knows what the lot paid for (§9.4's "drawn from the next lot credited"); a
//	                   purchase is counted to its payer. A store purchase, whose payer was known only after the store
//	                   took the money, is credited whatever the limits say, and flagged for review past one; so is a
//	                   purchase with no chargeback, a crypto invoice the rail credited or an agent's x402 top-up
//	                   (§48.8), which names no payer and is held to the daily load and the cap alone, the new-account
//	                   limits not binding it. A
//	                   purchase, a plan's grant and a pay-as-you-go block, from any market, move the account's
//	                   credit_expire_time to a year on (DESIGN-SECOND-PASS.md §48.7, D-TIER-39, CO-140), never back;
//	                   a promotion, an adjustment and a replay move nothing, and a reversal never does.
//	ComputeReverseLot  a refund or a chargeback (§9.12): the lot's reversed_time set and its remaining
//	                   removed, while what it paid for stays charged and is owed, so settled falls by the lot's whole
//	                   paid amount and may go negative; what other unreversed lots have left pays what it can of that
//	                   at once, as booking would have drawn them. A chargeback also suspends the network's compute and
//	                   lapses its promotional lots at once (§9.11); so does one that comes after a refund.
//	ComputeChargebackReview  ends that suspension once a person of the staff has looked, with who and why on the lots.
//
// A promotion pays no overrun: it pays no search (§9.11), and a reversed purchase's debt is not free credit's to settle,
// so a promotion's credit leaves the overrun where it stands, and what of the promotion is left lapses with it.
//
// The compute and the transfer balance share no table, and nothing here converts between them (IC-4). A lot names no
// payer, and no row joins a payer to a network.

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

// The alarm kind of a store purchase flagged for review.
const ComputeAlarmPurchaseFlagged = "purchase_flagged"

// A credit to a deleted network's closed account: nothing is credited, and the caller refunds the purchase where its
// market allows (§9.5).
var ErrComputeAccountClosed = errors.New("compute ledger: the network's account is closed, so it is credited nothing")

// One credit to write (§9.4, §9.5).
type ComputeCreditRequest struct {
	// The server's payment lock and evidence checks. Never opens another
	// connection. Taken before the account fence for a consistent lock order.
	VerifyInTx func(tx operator.DbTx) error
	NetworkId  operator.Id
	Kind       model.ComputeLotKind
	Market     model.ComputeMarket
	// The PaymentIntent's id, the App Store's transaction id, Play's order id (never its purchase token, which a
	// subscription keeps across renewals), a crypto invoice's id, an x402 settlement's transaction, a redemption's id,
	// or an operator's case.
	MarketRef     string
	AmountNanoUsd int64
	// A promotion's lapse; nil for the rest.
	ExpireTime *time.Time
	// The payer's keyed hash (ComputePayerHash), whose limits a purchase counts to: a Stripe card's or an App Store
	// account's. nil for a Play purchase, a crypto or x402 purchase (§48.8), each of which counts to its network alone,
	// a promotion and an operator's credit.
	PayerHash []byte
	// A store purchase: the store took the money before its payer was known, so it is credited whatever the limits
	// say and flagged for review past one. A Stripe purchase was checked before payment (ComputePurchaseCheck).
	Store bool
}

// What a credit did.
type ComputeCreditAnswer struct {
	// The lot of the request's (market, market_ref): credited now, or by an earlier delivery of a replay.
	Lot *model.ComputeLot
	// This call credited it; false for a replay, which credits nothing.
	Credited bool
	// What of the lot paid the network's overrun at once (§9.4).
	OverrunDrawnNanoUsd int64
	// A store purchase past a limit: credited, and flagged for review; the limits it passed.
	Flagged  bool
	Breaches []*ComputeLimitBreach
	// The account the credit left.
	Account *model.ComputeAccount
	// The projection took the account; where it did not, the next booking's drop or a rebuild brings it.
	Projected bool
}

// Checks request as one of §9.4's lots.
func computeCreditCheck(request *ComputeCreditRequest) error {
	var zero operator.Id
	if request.NetworkId == zero || !request.Kind.Valid() || !request.Market.Valid() || request.MarketRef == "" {
		return fmt.Errorf("%w: a credit names its network, kind, market and reference", ErrComputeLedgerArgs)
	}
	if request.AmountNanoUsd <= 0 {
		return fmt.Errorf("%w: a credit's amount is positive", ErrComputeLedgerArgs)
	}
	promotion := request.Kind == model.ComputeLotKindPromotion
	if promotion != (request.Market == model.ComputeMarketPromotion) || promotion != (request.ExpireTime != nil) {
		return fmt.Errorf("%w: a promotion, and only one, is the promotion market's and lapses", ErrComputeLedgerArgs)
	}
	if request.PayerHash != nil && !request.Kind.Paid() {
		return fmt.Errorf("%w: only a purchase counts to a payer", ErrComputeLedgerArgs)
	}
	if request.Store && request.Market != model.ComputeMarketAppStore && request.Market != model.ComputeMarketGooglePlay {
		return fmt.Errorf("%w: a store purchase is the App Store's or Play's", ErrComputeLedgerArgs)
	}
	if ComputeMarketWithoutChargeback(request.Market) && (request.Kind != model.ComputeLotKindPurchase || request.PayerHash != nil) {
		return fmt.Errorf("%w: a crypto or x402 lot is a purchase naming no payer (§48.8)", ErrComputeLedgerArgs)
	}
	return nil
}

// Credits request's lot in tx, which holds the network's fence (see the file header): the one place a lot is written,
// for a purchase, a subscription's grant, a promotion's redemption and an operator's credit.
func computeCreditLotInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, request *ComputeCreditRequest, now time.Time) (*ComputeCreditAnswer, error) {
	answer := &ComputeCreditAnswer{}
	withoutChargeback := ComputeMarketWithoutChargeback(request.Market)
	if request.Store || withoutChargeback {
		// read before the lot is written, so the purchase counts once among what the limits sum; a purchase with no
		// chargeback against the daily load and the cap alone
		breaches, err := computeLoadBreachesInTx(env, ctx, tx, settings, &computeLoad{
			networkId: request.NetworkId, payerHash: request.PayerHash, amount: request.AmountNanoUsd,
			purchase: request.Kind.Paid() && !withoutChargeback,
		}, now)
		if err != nil {
			return nil, err
		}
		answer.Breaches = breaches
	}
	lot := &model.ComputeLot{
		LotId:            sidecar.NewId(),
		NetworkId:        request.NetworkId,
		Kind:             request.Kind,
		Market:           request.Market,
		MarketRef:        request.MarketRef,
		AmountNanoUsd:    request.AmountNanoUsd,
		RemainingNanoUsd: request.AmountNanoUsd,
		CreateTime:       now.UTC(),
	}
	if request.ExpireTime != nil {
		expire := request.ExpireTime.UTC()
		lot.ExpireTime = &expire
	}
	inserted, stands, err := model.ComputeLotInsertInTx(env, ctx, tx, lot)
	if err != nil {
		return nil, err
	}
	if !inserted {
		// A replay answers the original lot without recreating a pruned account.
		return &ComputeCreditAnswer{Lot: stands}, nil
	}
	before, err := model.ComputeAccountForUpdateInTx(env, ctx, tx, request.NetworkId, now)
	if err != nil {
		return nil, err
	}
	if before.State == model.ComputeAccountStateClosed {
		// a deleted network credits nothing (§9.5), and the transaction's rollback takes the lot back
		return nil, ErrComputeAccountClosed
	}
	account, err := model.ComputeAccountMoveInTx(env, ctx, tx, request.NetworkId, request.AmountNanoUsd, nil, now)
	if err != nil {
		return nil, err
	}
	if request.Kind.RestartsCreditYear() {
		// §48.7: any credit added restarts the balance's year, whatever market sold it (D-TIER-39)
		account, err = model.ComputeAccountCreditExpireMoveInTx(env, ctx, tx, request.NetworkId, settings.CreditExpireTimeAfter(now))
		if err != nil {
			return nil, err
		}
	}
	if request.Kind != model.ComputeLotKindPromotion {
		drawn, err := computeDrawOverrunInTx(env, ctx, tx, settings, request.NetworkId, account.SettledNanoUsd, []*model.ComputeLot{stands}, now)
		if err != nil {
			return nil, err
		}
		answer.OverrunDrawnNanoUsd = drawn
		stands.RemainingNanoUsd -= drawn
	}
	if request.PayerHash != nil {
		if err := model.ComputePayerRecordInTx(env, ctx, tx, request.PayerHash, request.AmountNanoUsd, now); err != nil {
			return nil, err
		}
	}
	answer.Lot = stands
	answer.Credited = true
	answer.Account = account
	answer.Flagged = 0 < len(answer.Breaches)
	return answer, nil
}

// Draws what it can of networkId's overrun from sources in tx: the overrun is what the lots have left past settled,
// which after the change in hand is the charges no unreversed lot paid; sources pay the oldest of those charges first,
// each in its order, up to what they have left and what the overrun is, and each draw is written for the charge it
// pays, after the charge's own. What it drew in all. An overrun no charge is found for within the settings' bound and
// the charges' retention stays in settled's negative, for the next lot.
func computeDrawOverrunInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, settled int64, sources []*model.ComputeLot, now time.Time) (int64, error) {
	remaining, err := model.ComputeLotsRemainingInTx(env, ctx, tx, networkId)
	if err != nil {
		return 0, err
	}
	overrun := remaining - settled
	available := int64(0)
	for _, source := range sources {
		available += max(source.RemainingNanoUsd, 0)
	}
	budget := min(overrun, available)
	if budget <= 0 {
		return 0, nil
	}
	charges, err := model.ComputeUncoveredChargesInTx(env, ctx, tx, networkId, now.Add(-settings.ChargeRetention), settings.OverrunDrawMaxChargeCount)
	if err != nil {
		return 0, err
	}
	left := map[operator.Id]int64{}
	for _, source := range sources {
		left[source.LotId] = max(source.RemainingNanoUsd, 0)
	}
	draws := []*model.ComputeChargeDraw{}
	changes := map[operator.Id]*model.ComputeLotChange{}
	drawn := int64(0)
	for _, charge := range charges {
		owed := charge.UncoveredNanoUsd
		index := charge.LastDrawIndex + 1
		for _, source := range sources {
			if budget <= 0 || owed <= 0 {
				break
			}
			take := min(owed, left[source.LotId], budget)
			if take <= 0 {
				continue
			}
			draws = append(draws, &model.ComputeChargeDraw{ChargeId: charge.ChargeId, LotId: source.LotId, AmountNanoUsd: take, DrawIndex: index})
			index += 1
			left[source.LotId] -= take
			owed -= take
			budget -= take
			drawn += take
			change, ok := changes[source.LotId]
			if !ok {
				change = &model.ComputeLotChange{LotId: source.LotId}
				changes[source.LotId] = change
			}
			change.RemainingDelta -= take
		}
		if budget <= 0 {
			break
		}
	}
	if err := model.ComputeDrawsInsertInTx(env, ctx, tx, draws); err != nil {
		return 0, err
	}
	lotChanges := []*model.ComputeLotChange{}
	for _, change := range changes {
		lotChanges = append(lotChanges, change)
	}
	if err := model.ComputeLotsChangeInTx(env, ctx, tx, lotChanges); err != nil {
		return 0, err
	}
	return drawn, nil
}

// Credits request's lot (see the file header): in one transaction under the network's fence, then the projection.
// A replay answers the lot that stands, credited false.
func ComputeCreditLot(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeCreditRequest) (*ComputeCreditAnswer, error) {
	return computeCreditLotWithPeriod(env, ctx, settings, request, nil)
}

// As ComputeCreditLot for a store's month: the period it paid for is the network's tier from the same commit, so the
// device that reported the purchase shows the plan it bought before the store's own notice of it arrives, and no other
// device is sold a second one meanwhile. The notice, which alone knows whether the plan renews, still sets that.
func ComputeCreditTierPeriod(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeCreditRequest, period *ComputeTierChange) (*ComputeCreditAnswer, error) {
	ledger := settings
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	if period == nil || period.PeriodEnd.IsZero() || request == nil || period.NetworkId != request.NetworkId || period.Market != request.Market {
		return nil, fmt.Errorf("%w: a month's credit names the period it paid for, of its own network and market", ErrComputeLedgerArgs)
	}
	if err := period.check(ledger); err != nil {
		return nil, err
	}
	return computeCreditLotWithPeriod(env, ctx, settings, request, period)
}

// Keeps a paid period with its grant under the same network fence. A replay must not clear a later billing retry.
func computeCreditLotWithPeriod(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeCreditRequest, period *ComputeTierChange) (*ComputeCreditAnswer, error) {
	if err := computeCreditCheck(request); err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	var answer *ComputeCreditAnswer
	reserved := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		reserved = false
		if request.VerifyInTx != nil {
			if err := request.VerifyInTx(tx); err != nil {
				return err
			}
		}
		if err := model.ComputeFenceInTx(env, ctx, tx, request.NetworkId); err != nil {
			return err
		}
		var err error
		answer, err = computeCreditLotInTx(env, ctx, tx, settings, request, now)
		if err != nil || !answer.Credited || period == nil {
			return err
		}
		if period.Market.Store() {
			// beside another plan, a store's month takes no place here: its report (ComputeMonthlyStoreReport), which
			// alone knows whether it renews, says which is the network's plan, and what the other one's days are owed
			rows, err := computePlanRowsInTx(env, ctx, tx, period.NetworkId, true)
			if err != nil {
				return err
			}
			live := computePlanLive(rows.monthly, rows.tier, now)
			held := live != (computePlanRef{}) && live != computePlanRef{market: period.Market, marketRef: period.MarketRef}
			if held || !computeMonthlyLeavesTier(rows.monthly, period) {
				return nil
			}
		}
		// the mail enclave's month is reserved from the grant before anything else is admitted on it (§48.13)
		reserved, err = computeTierReservingInTx(env, ctx, tx, settings, period.NetworkId, now, func() error {
			return computePlanPeriodInTx(env, ctx, tx, settings, period, now)
		})
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if answer.Flagged {
		computeAlarm(env)(ComputeAlarmPurchaseFlagged)
	}
	if answer.Credited {
		answer.Projected = computeProjectionRefresh(env, ctx, settings, request.NetworkId, now, reserved)
		// a balance lifted above zero returns the account to active or low at once (§9.9; BAL-M12-12)
		computeStateReview(env, ctx, settings, request.NetworkId)
	}
	return answer, nil
}

// Takes networkId's committed account into its projection through the drop script's version guard, under the
// network's fence, as a booking's drop does: a projection with a newer version is left, an absent one waits for its
// rebuild. Whether the projection now holds the account. Where a fall in the balance (lower) did not reach it, the
// projection is marked for a rebuild, so it admits nothing on credit it no longer has.
func computeProjectionRefresh(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, now time.Time, lower bool) bool {
	db, err := env.Db()
	if err != nil {
		return false
	}
	projected := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		projected = false
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		account, err := model.ComputeAccountProjectionInTx(env, ctx, tx, networkId, now)
		if err != nil {
			return err
		}
		testHookBarrier("compute_lot.projection.before", networkId.String())
		if _, err := model.ComputeProjectionDrop(env, ctx, settings, &model.ComputeDropRequest{NetworkId: networkId, Account: account}); err != nil {
			return err
		}
		testHookBarrier("compute_lot.projection.after", networkId.String())
		projected = true
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil && lower {
		model.ComputeProjectionMarkRebuild(env, ctx, networkId)
	}
	return err == nil && projected
}

// One reversal (§9.12).
type ComputeReverseRequest struct {
	Market    model.ComputeMarket
	MarketRef string
	// A chargeback: beside the reversal, the network's compute suspended and its promotional lots lapsed at once
	// (§9.11). A refund is no chargeback, a store's or one of a card's payment.
	Chargeback bool
}

// What a reversal did.
type ComputeReverseAnswer struct {
	// The lot of the reference, as it stands after; nil where no lot was credited for it, which reverses nothing.
	Lot *model.ComputeLot
	// This call reversed it; false where it stood reversed, which changes nothing but for ChargedBack.
	Reversed bool
	// This call is the chargeback of a lot that a refund had reversed before: the money is gone already, and the network's
	// compute is suspended and its promotional lots lapsed all the same.
	ChargedBack bool
	// What the lot had left, removed, and what it had paid for, which stays charged and is owed.
	RemovedNanoUsd int64
	OwedNanoUsd    int64
	// What other lots paid of that at once, and what of the network's promotions a chargeback lapsed.
	OverrunDrawnNanoUsd int64
	LapsedNanoUsd       int64
	// The account the reversal left.
	Account   *model.ComputeAccount
	Projected bool
}

// Reverses request's lot (see the file header): a store's refund or a chargeback. A lot already reversed is answered as
// it stands; no lot for the reference answers a nil Lot, reversing nothing. A promotion is no market's money and is
// never reversed: it lapses. A chargeback after a refund of the same payment takes nothing more, and suspends.
func ComputeReverseLot(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeReverseRequest) (*ComputeReverseAnswer, error) {
	if !request.Market.Valid() || request.Market == model.ComputeMarketPromotion || request.MarketRef == "" {
		return nil, fmt.Errorf("%w: a reversal names a market's money and its reference", ErrComputeLedgerArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	var answer *ComputeReverseAnswer
	var finish func()
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var inner error
		answer, finish, inner = ComputeReverseLotInTx(env, ctx, tx, settings, request, now)
		return inner
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	finish()
	return answer, nil
}

// Reverse the lot in the host's refund transaction, including the one-shot
// refund marker and the ledger entry in one commit. Run finish only after a
// successful commit, outside the transaction, to refresh derived state.
func ComputeReverseLotInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, request *ComputeReverseRequest, now time.Time) (*ComputeReverseAnswer, func(), error) {
	if !request.Market.Valid() || request.Market == model.ComputeMarketPromotion || request.MarketRef == "" {
		return nil, nil, fmt.Errorf("%w: a reversal names a market's money and its reference", ErrComputeLedgerArgs)
	}
	answer := &ComputeReverseAnswer{}
	stateBefore := model.ComputeAccountState(0)
	changed := false
	err := func() error {
		// the network first, unlocked, so the fence is taken before any row lock, as a booking takes them
		found, err := model.ComputeLotByMarketRefInTx(env, ctx, tx, request.Market, request.MarketRef, false)
		if err != nil || found == nil {
			return err
		}
		if err := model.ComputeFenceInTx(env, ctx, tx, found.NetworkId); err != nil {
			return err
		}
		lot, err := model.ComputeLotByMarketRefInTx(env, ctx, tx, request.Market, request.MarketRef, true)
		if err != nil || lot == nil {
			return err
		}
		answer.Lot = lot
		// a chargeback after a refund of the same payment takes nothing more, and still suspends
		refunded := lot.ReversedTime != nil
		if refunded && (!request.Chargeback || lot.ChargebackTime != nil) {
			return nil
		}
		before, err := model.ComputeAccountForUpdateInTx(env, ctx, tx, lot.NetworkId, now)
		if err != nil {
			return err
		}
		stateBefore = before.State
		removed := lot.RemainingNanoUsd
		owed := lot.AmountNanoUsd - lot.RemainingNanoUsd
		if lot.LapsedNanoUsd != nil {
			owed -= *lot.LapsedNanoUsd
		}
		if lot.RefundedNanoUsd != nil {
			owed -= *lot.RefundedNanoUsd
		}
		owed = max(owed, 0)
		if refunded {
			owed = 0
		}
		reversed, err := model.ComputeLotReverseInTx(env, ctx, tx, lot.LotId, request.Chargeback, now)
		if err != nil {
			return err
		}
		lapsed := int64(0)
		var state *model.ComputeAccountState
		if request.Chargeback {
			promotions, err := model.ComputeNetworkPromotionsInTx(env, ctx, tx, lot.NetworkId)
			if err != nil {
				return err
			}
			for _, promotion := range promotions {
				lapsedNow, err := model.ComputeLotLapseInTx(env, ctx, tx, promotion.LotId)
				if err != nil {
					return err
				}
				lapsed += lapsedNow
			}
			// A late chargeback reverses the lot but cannot reopen a closed account.
			if before.State != model.ComputeAccountStateClosed {
				suspended := model.ComputeAccountStateSuspended
				state = &suspended
			}
		}
		account, err := model.ComputeAccountMoveInTx(env, ctx, tx, lot.NetworkId, -(removed + owed + lapsed), state, now)
		if err != nil {
			return err
		}
		// a chargeback's suspension owes its notice as compute_suspend's changes do (BAL-M12-12)
		if err := computeChargebackSuspendedInTx(env, ctx, tx, before, account); err != nil {
			return err
		}
		if request.Chargeback {
			// what the balance now lacks below zero comes from the reserves, the indexer's month last
			// (DESIGN-SECOND-PASS.md §48.13; compute_enclave_reserve.go)
			if _, err := computeChargebackCutInTx(env, ctx, tx, settings, lot.NetworkId); err != nil {
				return err
			}
		}
		sources, err := model.ComputeOverrunLotsInTx(env, ctx, tx, lot.NetworkId, nil)
		if err != nil {
			return err
		}
		drawn, err := computeDrawOverrunInTx(env, ctx, tx, settings, lot.NetworkId, account.SettledNanoUsd, sources, now)
		if err != nil {
			return err
		}
		*answer = ComputeReverseAnswer{
			Lot: reversed, Reversed: !refunded, ChargedBack: refunded, RemovedNanoUsd: removed, OwedNanoUsd: owed,
			OverrunDrawnNanoUsd: drawn, LapsedNanoUsd: lapsed, Account: account,
		}
		changed = true
		return nil
	}()
	if err != nil {
		return nil, nil, err
	}
	finish := func() {
		if !changed {
			return
		}
		answer.Projected = computeProjectionRefresh(env, ctx, settings, answer.Lot.NetworkId, now, true)
		computeStateEffects(env, ctx, answer.Lot.NetworkId, stateBefore, answer.Account.State)
		computeStateReview(env, ctx, settings, answer.Lot.NetworkId)
	}
	return answer, finish, nil
}

// Whether a chargeback suspends networkId's compute (§9.11): what the promotion route refuses by, and what §9.9's
// states (BAL-M12-12) keep suspended whatever the balance says, until a person's review (ComputeChargebackReview).
func ComputeChargebackSuspended(env operator.Env, ctx context.Context, networkId operator.Id) (bool, error) {
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	suspended := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		suspended, err = model.ComputeChargebackSuspendedInTx(env, ctx, tx, networkId)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return suspended, err
}

// A person of the staff looked at what suspended a network's compute (§9.11).
type ComputeChargebackReviewRequest struct {
	NetworkId operator.Id
	// The staff member's opaque reviewer id (abuse-staff.yml), which the lots keep.
	StaffId operator.Id
	// The review's reference, an operator's ticket or case, which the lots keep as the reason.
	Reference string
}

// What a review came to.
type ComputeChargebackReviewAnswer struct {
	// The chargebacks whose suspension it ended, 0 for a retry or where none stood.
	ReviewedCount int64
	// The network's state after it (§9.9): suspended still while its balance says so.
	State model.ComputeAccountState
}

// Ends the suspension that chargebacks left on request's network, on the record: what it buys from now on can be used, as
// its balance allows. The reversed lots stay reversed, what they had paid for stays owed, and an operator's hold (§17.2)
// stands. A retry changes nothing and reviews the state again.
func ComputeChargebackReview(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeChargebackReviewRequest) (*ComputeChargebackReviewAnswer, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	answer := &ComputeChargebackReviewAnswer{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		if err := model.ComputeFenceInTx(env, ctx, tx, request.NetworkId); err != nil {
			return err
		}
		var err error
		answer.ReviewedCount, err = model.ComputeChargebackReviewInTx(env, ctx, tx, request.NetworkId, request.StaffId, request.Reference, clock.Now())
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	// a review that fails here is made good by a retry, or by compute_suspend's next run
	change, err := ComputeSuspendEvaluate(env, ctx, settings, request.NetworkId)
	if err != nil {
		return nil, err
	}
	answer.State = change.To
	return answer, nil
}
