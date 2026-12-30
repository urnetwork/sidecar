// Credit expiry (DESIGN-SECOND-PASS.md §48.7, §48.11, §48.13, D-TIER-39, R-TIER-20, CO-140; TIER-30;
// tier-credit-expiry): a network's free balance, a Team's shared one, expires a year after the last credit added to
// it, replacing Q-BAL-4's "never" for purchased and subscription credits; reserves never expire.
//
//	the date            computeCreditLotInTx (compute_lot.go) moves compute_account.credit_expire_time to a year on
//	                    for every purchase, plan grant and pay-as-you-go block, whatever market sold it; promotions,
//	                    adjustments and reversals move nothing. The date in force is the later of it and a lifetime
//	                    past the terms' effective time (ComputeLedgerSettings.CreditExpireTimeOf), so credits sold
//	                    before the rule start their year when the terms take effect.
//	ComputeExpireCredits compute_credit_expiry, daily: off, doing nothing, until the settings carry the terms'
//	                    effective time. Then, a page of networks at a time by network id, each whose date in force
//	                    falls within the longest notice offset and whose lots hold more than its reserves:
//	                    - before the date, the notice at the smallest offset the time left falls within (30 or 7
//	                      days), to the Owners and Billing admins, keyed by the network, the date and the offset, so a
//	                      daily run owes each once and a date a new credit moved owes its own;
//	                    - at or past it, in one transaction under the network's fence, with the date read again under
//	                      the account's lock (a credit added meanwhile moved it): any overrun drawn from the network's
//	                      non-promotional lots first, as the next lot credited would pay it (§9.4), and what is
//	                      left of one whose charges are past their retention paid by them too, then every lot's
//	                      remainder beyond what the reserves hold lapses into lapsed_nano_usd, the reserves' credit
//	                      kept in the lots their charges draw first, and settled falls by as much, never as a charge;
//	                      then the projection through the drop script's version guard, and §9.9's states at once.
//	                      What charges not yet booked and open holds still take was used before the date and is kept
//	                      beside the reserves: lapsed, their booking would leave a debt the person's next purchase
//	                      pays. What they leave of it lapses with the next daily run, which finds the network again.
//
// While nothing can spend a network's credit, neither happens to credit that this counts for: its end moves on once
// something can (compute_credit_closed.go).
//
// What a lapse leaves is the reserves' credit alone: an enclave's reserved month and hosted storage's retention reserve
// draw on (§48.13's "It never expires"); storage with nothing left beyond its reserve then takes the out-of-credit path
// the balance's states give it, as a spend-down does (§48.11, Q-TIER-22).

package controller

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// The notice key's date layout: the UTC day the balance lapses on.
const computeCreditExpiryKeyDayLayout = "2006-01-02"

// What one run of compute_credit_expiry did.
type ComputeCreditExpiryResult struct {
	// The rule was off: the settings carry no terms' effective time, so nothing was read.
	Off bool
	// Notices owed this run, counting each owed again (a key owed before owes nothing more).
	NoticeCount int
	// Networks whose free balance lapsed, and what lapsed in all.
	NetworkCount  int
	LapsedNanoUsd int64
	// What of the networks' overruns their expiring lots paid first.
	OverrunDrawnNanoUsd int64
	// Networks whose projection did not take the lapse, marked for a rebuild.
	UnprojectedCount int
}

// The notice offset the time left, left, falls within: the smallest of offsets at or past it; ok false where left is
// past every offset or not positive.
func computeCreditNoticeOffset(offsets []time.Duration, left time.Duration) (time.Duration, bool) {
	if left <= 0 {
		return 0, false
	}
	found := false
	var smallest time.Duration
	for _, offset := range offsets {
		if offset <= 0 || offset < left {
			continue
		}
		if !found || offset < smallest {
			smallest = offset
			found = true
		}
	}
	return smallest, found
}

// The credit expiry notice's key: the network, the date in force's UTC day and the offset's whole hours.
func computeCreditNoticeKey(networkId operator.Id, expire time.Time, offset time.Duration) string {
	return fmt.Sprintf("credit_expiring/%s/%s/%dh", networkId, expire.UTC().Format(computeCreditExpiryKeyDayLayout), int64(offset/time.Hour))
}

// Runs one pass of compute_credit_expiry (see the file header). A network that fails waits for the next run, the
// first error answered with the rest's result.
func ComputeExpireCredits(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings) (*ComputeCreditExpiryResult, error) {
	result := &ComputeCreditExpiryResult{}
	floor := settings.CreditExpiryFloor()
	if floor == nil {
		result.Off = true
		return result, nil
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	now := clock.Now().UTC()
	horizon := now
	for _, offset := range settings.CreditExpiryNoticeOffsets {
		if now.Add(offset).After(horizon) {
			horizon = now.Add(offset)
		}
	}
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	var cursor *operator.Id
	for {
		networks, err := model.ComputeCreditExpiring(env, ctx, *floor, horizon, now.Add(-settings.CreditClosedUnseenMax), cursor, settings.CreditExpiryBatchCount)
		if err != nil {
			return result, err
		}
		for _, network := range networks {
			if network.ExpireTime.After(now) {
				owed, err := computeCreditNotice(env, ctx, settings, network, now)
				keep(err)
				if owed {
					result.NoticeCount += 1
				}
				continue
			}
			lapse, err := computeCreditLapse(env, ctx, settings, network.NetworkId, now)
			keep(err)
			if err != nil || lapse.lapsed == 0 {
				continue
			}
			result.NetworkCount += 1
			result.LapsedNanoUsd += lapse.lapsed
			result.OverrunDrawnNanoUsd += lapse.drawn
			if !computeProjectionRefresh(env, ctx, settings, network.NetworkId, now, true) {
				result.UnprojectedCount += 1
			}
			// a balance the lapse emptied moves §9.9's state at once, as a credit's rise does (BAL-M12-12)
			computeStateReview(env, ctx, settings, network.NetworkId)
		}
		if len(networks) < settings.CreditExpiryBatchCount || len(networks) == 0 {
			break
		}
		last := networks[len(networks)-1].NetworkId
		cursor = &last
	}
	return result, firstErr
}

// Owes network's notice at the offset its time left falls within, in a transaction of its own; whether one was owed.
func computeCreditNotice(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, network *model.ComputeCreditExpiringNetwork, now time.Time) (bool, error) {
	offset, ok := computeCreditNoticeOffset(settings.CreditExpiryNoticeOffsets, network.ExpireTime.Sub(now))
	if !ok {
		return false, nil
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	expire := network.ExpireTime.UTC()
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		return computeNoticeInTx(env, ctx, tx, &ComputeNotice{
			NetworkId:      network.NetworkId,
			Kind:           ComputeNoticeCreditExpiring,
			Key:            computeCreditNoticeKey(network.NetworkId, expire, offset),
			BalanceNanoUsd: network.UnreservedNanoUsd,
			ExpireTime:     &expire,
		})
	}, operator.DbIsolationReadCommitted)
	return err == nil, err
}

// What one network's lapse did.
type computeCreditLapseResult struct {
	lapsed int64
	drawn  int64
}

// The amounts a lapse takes from lots, given in the order ComputeCreditExpiryLotsInTx lists them: the promotions
// lapse whole, and the rest keep reserved between them, the first in the order first, and lapse what is left past it.
// Of that, overrun is no credit but what the settled balance is already short of the lots by: it leaves the lots, first
// in the order first, and lapses nothing. The changes to write, and what lapses in all.
func computeCreditLapseChanges(lots []*model.ComputeLot, reserved int64, overrun int64) ([]*model.ComputeLotChange, int64) {
	changes := []*model.ComputeLotChange{}
	lapsed := int64(0)
	keep, spent := max(reserved, 0), max(overrun, 0)
	for _, lot := range lots {
		remaining, paid := max(lot.RemainingNanoUsd, 0), int64(0)
		if lot.Kind != model.ComputeLotKindPromotion {
			kept := min(keep, remaining)
			keep -= kept
			remaining -= kept
			paid = min(spent, remaining)
			spent -= paid
		}
		if remaining <= 0 {
			continue
		}
		changes = append(changes, &model.ComputeLotChange{LotId: lot.LotId, RemainingDelta: -remaining, LapsedAddNanoUsd: remaining - paid})
		lapsed += remaining - paid
	}
	return changes, lapsed
}

// What networkId's credit still pays for at its date, in tx: what its reserves hold, its settled operations not yet
// booked and what its open holds stand on, an enclave's intervals counted once, within the month that pays them.
func computeCreditOwedInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id) (int64, error) {
	balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
	if err != nil {
		return 0, err
	}
	held, err := model.ComputeHeldInTx(env, ctx, tx, settings, networkId, nil)
	if err != nil {
		return 0, err
	}
	return max(0, balance.ReservedNanoUsd) + max(0, balance.UnsettledNanoUsd) + max(0, held-balance.ReserveHeldNanoUsd), nil
}

// Lapses networkId's free balance in one transaction under its fence (see the file header), reading its date in force
// again under the account's lock, so a credit added since the page was read lapses nothing.
func computeCreditLapse(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, now time.Time) (*computeCreditLapseResult, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	result := &computeCreditLapseResult{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*result = computeCreditLapseResult{}
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		closed, _, err := computeCreditClosedNowInTx(env, ctx, tx, settings, networkId, now)
		if err != nil {
			return err
		}
		account, err := model.ComputeAccountForUpdateInTx(env, ctx, tx, networkId, now)
		if err != nil {
			return err
		}
		expire := settings.CreditExpireTimeOf(account.CreditExpireTime)
		if expire == nil || now.Before(*expire) || account.State == model.ComputeAccountStateClosed || computeCreditClosedHolds(closed, *expire) {
			return nil
		}
		// an overrun is paid first by the credit about to lapse, as the next lot credited would pay it (§9.4)
		sources, err := model.ComputeOverrunLotsInTx(env, ctx, tx, networkId, nil)
		if err != nil {
			return err
		}
		drawn, err := computeDrawOverrunInTx(env, ctx, tx, settings, networkId, account.SettledNanoUsd, sources, now)
		if err != nil {
			return err
		}
		// What is left of the overrun has no charge to be drawn for, since they are kept for ChargeRetention: settled is
		// that much less than the lots hold, and lapsing it as well would leave it to the person's next purchase again.
		remaining, err := model.ComputeLotsRemainingInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		overrun := remaining - account.SettledNanoUsd
		owed, err := computeCreditOwedInTx(env, ctx, tx, settings, networkId)
		if err != nil {
			return err
		}
		lots, err := model.ComputeCreditExpiryLotsInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		changes, lapsed := computeCreditLapseChanges(lots, owed, overrun)
		if len(changes) == 0 {
			result.drawn = drawn
			return nil
		}
		if err := model.ComputeLotsChangeInTx(env, ctx, tx, changes); err != nil {
			return err
		}
		if 0 < lapsed {
			if _, err := model.ComputeAccountMoveInTx(env, ctx, tx, networkId, -lapsed, nil, now); err != nil {
				return err
			}
		}
		result.lapsed = lapsed
		result.drawn = drawn
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return result, nil
}
