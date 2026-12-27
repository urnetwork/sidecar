// Credit stays valid for as long as nothing could spend it (DESIGN-COMPUTE.md §48.7, owner decision 1507). A compute
// plan renews and is charged as always while remote models, web search and enclaves are all closed to its network; the
// time that takes, counted from a day, moves the end of the network's credit on instead, once.
//
//	ComputeTrackCreditClosed compute_credit_closed, hourly. It asks whether credit can be spent (ComputeSpendableNow)
//	                       and keeps each network's time in model/compute_credit_closed.go: the first check that finds
//	                       everything closed starts one, dated a check back, since it closed after the check before;
//	                       a check that finds anything open ends it, and only then is the credit's end moved, by
//	                       whole days, rounded up.
//	what isn't known       starts and ends nothing. A time that goes on counts through it for CreditClosedUnseenMax and
//	                       ends there: so a check that failed or came late takes nothing from a person, and one that
//	                       never comes again doesn't count as closed for ever. That no broker answers at all is known,
//	                       and means closed.
//	whose closing          URnetwork's alone: while a network that has nothing of its own against it could spend
//	                       (ComputeSalesNewNetworkId), no time counts for any. A policy, a suspension or terms that keep
//	                       one network from it are no reason to keep its credit longer.
//	which credit           what the network had when it closed, unless its end had come before. Credit added while it
//	                       was closed counts from then. While a time goes on, the credit it counts for doesn't lapse
//	                       (compute_credit_expiry.go), so nothing is brought back from a lapse.
//
// Promotions keep their own 30 days.

package controller

import (
	"context"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// After as many networks in a row that nobody answered for, a run asks about no other: each waits for its answer.
const computeCreditClosedUnansweredMax = 16

// What one run of compute_credit_closed did.
type ComputeCreditClosedResult struct {
	// The networks asked about one by one, and those of them that nobody could answer for.
	AskedCount   int
	UnknownCount int
	// The networks whose credit's end moved.
	ExtendedCount int
}

// One run (see the file header). A network that fails waits for the next run, the first error answered with the rest's
// result.
func ComputeTrackCreditClosed(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings) (*ComputeCreditClosedResult, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	anyone := ComputeSpendableNow(env, ctx, ComputeSalesNewNetworkId)
	result := &ComputeCreditClosedResult{}
	var resultLock sync.Mutex
	var firstErr error
	unansweredInRow := 0
	// whether a network's own answer is still worth its wait
	asks := func() bool {
		resultLock.Lock()
		defer resultLock.Unlock()
		return anyone == ComputeSpendableNo && unansweredInRow < computeCreditClosedUnansweredMax
	}
	track := func(networkId operator.Id) {
		asked := asks()
		spendable := ComputeSpendableUnknown
		if asked {
			spendable = ComputeSpendableNow(env, ctx, networkId)
		} else if anyone == ComputeSpendableYes {
			spendable = anyone
		}
		extended, err := computeCreditClosedCheck(env, ctx, settings, networkId, spendable, clock.Now().UTC())
		resultLock.Lock()
		defer resultLock.Unlock()
		if asked {
			result.AskedCount += 1
			unansweredInRow += 1
			if spendable == ComputeSpendableUnknown {
				result.UnknownCount += 1
			} else {
				unansweredInRow = 0
			}
		}
		if extended {
			result.ExtendedCount += 1
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	var cursor *operator.Id
	for {
		networkIds, err := model.ComputeCreditClosedNetworks(env, ctx, anyone != ComputeSpendableNo, cursor, settings.CreditExpiryBatchCount)
		if err != nil {
			return result, err
		}
		next := make(chan operator.Id)
		var workers sync.WaitGroup
		for range max(1, settings.CreditClosedWorkerCount) {
			workers.Go(func() {
				for networkId := range next {
					track(networkId)
				}
			})
		}
		for _, networkId := range networkIds {
			next <- networkId
		}
		close(next)
		workers.Wait()
		if len(networkIds) < settings.CreditExpiryBatchCount || len(networkIds) == 0 {
			return result, firstErr
		}
		cursor = &networkIds[len(networkIds)-1]
	}
}

// Keeps what one check found for networkId at now, in a transaction of its own; whether its credit's end moved.
func computeCreditClosedCheck(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, spendable ComputeSpendable, now time.Time) (bool, error) {
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	extended := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		var closed *model.ComputeCreditClosed
		var err error
		closed, extended, err = computeCreditClosedNowInTx(env, ctx, tx, settings, networkId, now)
		if err != nil {
			return err
		}
		goesOn := closed != nil && closed.EndTime == nil
		switch {
		case spendable == ComputeSpendableYes && goesOn:
			extended, err = computeCreditClosedEndInTx(env, ctx, tx, settings, closed, now)
			return err
		case spendable == ComputeSpendableNo && goesOn:
			closed.SeenTime = now
			return model.ComputeCreditClosedSetInTx(env, ctx, tx, closed)
		case spendable == ComputeSpendableNo:
			start := now.Add(-settings.CreditClosedInterval)
			if closed != nil && start.Before(*closed.EndTime) {
				// no moment counts twice
				start = *closed.EndTime
			}
			return model.ComputeCreditClosedSetInTx(env, ctx, tx, &model.ComputeCreditClosed{NetworkId: networkId, StartTime: start, SeenTime: now})
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	return err == nil && extended, err
}

// networkId's last time as it stands at now, nil for none: one that nobody has seen for CreditClosedUnseenMax ends
// there first. Whether that moved the end of its credit. The caller holds the network's fence.
func computeCreditClosedNowInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id, now time.Time) (closed *model.ComputeCreditClosed, extended bool, err error) {
	closed, err = model.ComputeCreditClosedLastInTx(env, ctx, tx, networkId)
	if err != nil || closed == nil || closed.EndTime != nil {
		return closed, false, err
	}
	unseen := closed.SeenTime.Add(settings.CreditClosedUnseenMax)
	if now.Before(unseen) {
		return closed, false, nil
	}
	extended, err = computeCreditClosedEndInTx(env, ctx, tx, settings, closed, unseen)
	if err != nil {
		return nil, false, err
	}
	if !extended {
		return nil, false, nil
	}
	return closed, true, nil
}

// Ends closed at end, moving the end of the network's credit by its days, or forgets it where it moves nothing.
func computeCreditClosedEndInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, closed *model.ComputeCreditClosed, end time.Time) (bool, error) {
	account, err := model.ComputeAccountForUpdateInTx(env, ctx, tx, closed.NetworkId, end)
	if err != nil {
		return false, err
	}
	expire := computeCreditExpireTime(settings, account)
	days := computeCreditClosedDays(settings, closed.StartTime, end, expire)
	if days == 0 || account.State == model.ComputeAccountStateClosed {
		return false, model.ComputeCreditClosedDeleteInTx(env, ctx, tx, closed)
	}
	if _, err := model.ComputeAccountCreditExpireMoveInTx(env, ctx, tx, closed.NetworkId, expire.AddDate(0, 0, days)); err != nil {
		return false, err
	}
	closed.EndTime, closed.ExtendedDayCount = &end, days
	return true, model.ComputeCreditClosedSetInTx(env, ctx, tx, closed)
}

// The end of an account's credit: the date in force, or while the rule is off the stored one, nil for none.
func computeCreditExpireTime(settings *model.ComputeLedgerSettings, account *model.ComputeAccount) *time.Time {
	if expire := settings.CreditExpireTimeOf(account.CreditExpireTime); expire != nil {
		return expire
	}
	return account.CreditExpireTime
}

// The days by which a time from start to end moves credit that ends at expire: none for credit that had ended when it
// began, or that couldn't be spent for less than CreditClosedLeast.
func computeCreditClosedDays(settings *model.ComputeLedgerSettings, start time.Time, end time.Time, expire *time.Time) int {
	if expire == nil || !start.Before(*expire) {
		return 0
	}
	// its last credit was added a lifetime before its end, or earlier where an end moved before
	if added := expire.AddDate(0, -settings.CreditLifetimeMonthCount, 0); start.Before(added) {
		start = added
	}
	closed := end.Sub(start)
	if closed < settings.CreditClosedLeast {
		return 0
	}
	const day = 24 * time.Hour
	return int((closed + day - 1) / day)
}

// The end of credit that ends at expire, as a page shows it at now: with the days that closed, the network's last time,
// has moved it by so far where it goes on.
func computeCreditClosedExpire(settings *model.ComputeLedgerSettings, closed *model.ComputeCreditClosed, expire time.Time, now time.Time) *time.Time {
	if closed != nil && closed.EndTime == nil {
		end := closed.SeenTime.Add(settings.CreditClosedUnseenMax)
		if now.Before(end) {
			end = now
		}
		expire = expire.AddDate(0, 0, computeCreditClosedDays(settings, closed.StartTime, end, &expire))
	}
	return &expire
}

// Whether the network's credit, which ends at expire, waits for a time that goes on at now to end: it doesn't lapse
// before. The caller holds the network's fence and has settled what ended.
func computeCreditClosedHolds(closed *model.ComputeCreditClosed, expire time.Time) bool {
	return closed != nil && closed.EndTime == nil && closed.StartTime.Before(expire)
}
