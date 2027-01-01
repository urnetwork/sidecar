// An enclave's month reserve (DESIGN-SECOND-PASS.md §48.13, §48.17's compute_reserve kind 1; D-TIER-6, D-TIER-15;
// Q-TIER-6; CO-119; entry 23's items 10, 17, 18 and 22; tier-month-reserve-shapes), built before the second pass folds
// it in as DESIGN-COMPUTE §48.13, where it replaces §9.9's 7-day indexer reserve, which was never built (BAL-M14-02):
//
//	reserve   starting an enclave, a create or a start, or turning the reserve on later (POST api/compute/reserve),
//	          moves its shape's hourly price for the next 30 days (MonthReserveTime), or on a tier for the tier's
//	          period, from the balance into a month: $4.32 on cpu-1 today, 720 hours at $0.006. It is made only where
//	          available, the open holds left out, covers it whole; otherwise nothing moves and the answer says so,
//	          which the device turns into the upsell sheet (§48.15), the start going on without a month only if the
//	          person turns it off (ComputeEnclaveReserveMonth). One open month an enclave: a second ask answers the open
//	          one, so nothing is reserved twice. One month a period too: an ask in the interval a month began in, after
//	          that month ended, opens the same month again, a stop and a start within one interval being one month, and
//	          takes from the balance only what the end returned (computeEnclaveReserveAgain)
//	draw      compute_settle's booking of an enclave_run or enclave_disk charge of that enclave, whose interval started
//	          within the month's period, draws the month (computeEnclaveReserveBookInTx): only that enclave's charges,
//	          whatever their incarnation (§11.4), so a restart keeps drawing it and a move to a pricier seller or shape
//	          draws it faster; model calls, searches and other enclaves never do. A month spent before its period's
//	          end leaves its enclave on the balance, as one with no month is
//	hold      an interval is held from the balance as before; where the balance refuses it, an enclave with an open
//	          month is held again against what the month has left beyond its other unbooked intervals first, and
//	          against the balance and the floor only for the rest (ComputeHoldInterval), so its enclave runs on while
//	          model calls are refused at zero; at suspension a running enclave's interval is held only from its month,
//	          the network's indexer enclave's also from its 72 hours of grace past the floor (§9.9). A hold the balance
//	          took counts against it until the account's next version, when the projection adds it back; a running
//	          interval the balance cut short, not refused, is not held again from the month
//	end       a stop, a failure of an enclave that does not renew its month, or a removal ends the month at that
//	          moment and returns what it hasn't paid for to the balance, as credits, never to a card: running time is
//	          charged by the second (D-BAL-4), so the return is exact to the second once the enclave's last interval
//	          is booked, which draws the month first; what that interval leaves is returned at its booking
//	          (ComputeEnclaveReserveEnd)
//	renew     at the period's end the month ends, returning what it has left, and a month that renews begins the next
//	          30 days from the balance where available covers them, else none: the enclave runs on the balance as one
//	          with no month. On a tier each renewal reserves the indexer enclave's month from its grant for the tier's
//	          own period (compute_tier_reserve.go), and a month this makes for it within that period ends with it.
//	          MonthReserveWarning (3 days) before, a month that renews and that available can't cover, a renewing
//	          tier's grant counted, owes its notice to the billing contacts once, and a hint to the network's devices, which show "<name>'s
//	          next month needs $4.32" with the upsell sheet behind it (ComputeEnclaveReserveRenewRun)
//	defaults  on for the network's indexer enclave and an enclave with a keeper, off for an agents' enclave started for
//	          a task; the caller that prepares a start decides, and the start's approval (kind 19) names it
//	          (ComputeEnclaveReserveDefault)
//	choice    the person's, at a signed start or by the route since, is kept with the enclave (compute_enclave's
//	          month_off), apart from any month: off, no renewal reserves one until they turn it on
//	          (ComputeEnclaveReserveOff); a stop, a failure or a suspension ends a month and leaves the choice, and an
//	          on that available can't cover is still an on, which a tier's next period reserves. It waits for a change
//	          of the enclave under way before it takes the fence (model.ComputeEnclaveMonthOffWait)
//	cut       a chargeback's suspension (§9.11) takes what the balance lacks below zero from what isn't reserved first,
//	          then from the reserves: the other enclaves' months, the hosted store's retention reserve, and the
//	          network's indexer enclave's month last of all; a month the cut reaches runs on what is left of it, its
//	          cut part gone, neither drawn nor returned (computeChargebackCutInTx)
//
// An enclave in the person's own cloud keeps no month, its cloud billing the person (D-BAL-16): such an enclave is
// never brokered, so no interval of its draws one.

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// A month a request cannot make: no enclave or price, a period that does not end after it starts.
var ErrComputeEnclaveReserveArgs = errors.New("compute enclave reserve: arguments refused")

// One ask for an enclave's month.
type ComputeEnclaveReserveRequest struct {
	NetworkId operator.Id
	EnclaveId operator.Id
	// The enclave's pinned retail price of an hour: its shape's at its seller, the markup in.
	PricePerHourNanoUsd int64
	// On a tier, the tier's period's end, the mail enclave's month renewing with it (§48.13's "On a tier"); nil for
	// MonthReserveTime from now.
	PeriodEnd *time.Time
	// Who made it: the person (a start, a create, `ur enclave reserve`), a tier's renewal, or a renewal from the
	// balance.
	Source model.ComputeReserveSource
	// Whether it renews at its period's end.
	Renew bool
	// When its period starts from: a start's, its incarnation's created time, so the first interval, held at that
	// time's slot, draws it; zero for now. No later than now and no earlier than MonthReserveTime before it.
	At time.Time
}

// What an ask for a month came to.
type ComputeEnclaveReserveAnswer struct {
	// The month as it stands: the one made now or the one open before; nil where none was made.
	Reserve *model.ComputeReserve
	// The month was made by this ask; false where one stood open, which is answered as it stands.
	Made bool
	// available could not cover the month: nothing moved, and the device opens the upsell sheet (§48.15).
	Unfunded bool
	// What the month sets aside, or would have.
	NeedNanoUsd int64
	// available as the ask read it, the open holds left out.
	AvailableNanoUsd int64
	// The projection took the account; where it did not, a booking's drop or a rebuild brings it.
	Projected bool
}

// What ComputeEnclaveReserveDefault decides from.
type ComputeEnclaveReserveDefaultArgs struct {
	// The network's indexer enclave.
	Indexer bool
	// An enclave with a keeper (§11.7).
	Kept bool
}

// Whether a start reserves its month unless the person says otherwise (§48.13's "Defaults"): on for the network's
// indexer enclave and an enclave with a keeper, off for an agents' enclave started for a task.
func ComputeEnclaveReserveDefault(args ComputeEnclaveReserveDefaultArgs) bool {
	return sidecar.ComputeEnclaveReserveOn(nil, args.Indexer, args.Kept)
}

// The price of a month from periodStart to periodEnd at pricePerHourNanoUsd: the hour's price for every second of
// it, rounded up to the nano-USD, as running time is charged (D-BAL-4).
func ComputeEnclaveReserveAmount(pricePerHourNanoUsd int64, periodStart time.Time, periodEnd time.Time) (int64, error) {
	if pricePerHourNanoUsd <= 0 || !periodStart.Before(periodEnd) {
		return 0, fmt.Errorf("%w: a month needs a price and a period that ends after it starts", ErrComputeEnclaveReserveArgs)
	}
	seconds := int64(periodEnd.Sub(periodStart) / time.Second)
	return computeEnclaveUnitPrice(pricePerHourNanoUsd, seconds, int64(time.Hour/time.Second))
}

// The period of a month asked at now: from the start of the enclave interval now falls in, so the interval running at
// the ask draws it, to periodEnd, or MonthReserveTime on from that start.
func computeEnclaveReservePeriod(settings *model.ComputeLedgerSettings, now time.Time, periodEnd *time.Time) (time.Time, time.Time) {
	start := now.UTC()
	if 0 < settings.EnclaveInterval {
		start = start.Truncate(settings.EnclaveInterval)
	}
	end := start.Add(settings.MonthReserveTime)
	if periodEnd != nil {
		end = periodEnd.UTC()
	}
	return start, end
}

// available as a month's ask reads it in tx: the balance the states read less the open holds, the part of the months
// those holds stand on added back (model.ComputeAccountBalance.ReserveHeldNanoUsd).
func computeEnclaveReserveAvailableInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id) (int64, error) {
	balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
	if err != nil {
		return 0, err
	}
	if balance.Account == nil {
		return 0, nil
	}
	held, err := model.ComputeHeldInTx(env, ctx, tx, settings, networkId, nil)
	if err != nil {
		return 0, err
	}
	return balance.BalanceNanoUsd - held + balance.ReserveHeldNanoUsd, nil
}

// Makes request's month (see the file header): in one transaction under the network's fence, its account's version
// raised so the projection leaves the month out, then the projection and §9.9's states. A month open already is
// answered as it stands; an unfunded ask moves nothing.
func ComputeEnclaveReserveMonth(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeEnclaveReserveRequest) (*ComputeEnclaveReserveAnswer, error) {
	if request == nil || request.NetworkId == (operator.Id{}) || request.EnclaveId == (operator.Id{}) || request.PricePerHourNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: a month names its network, its enclave and its price", ErrComputeEnclaveReserveArgs)
	}
	switch request.Source {
	case model.ComputeReserveSourcePerson, model.ComputeReserveSourceTierRenewal, model.ComputeReserveSourceBalanceRenewal:
	default:
		return nil, fmt.Errorf("%w: %s makes no enclave's month", ErrComputeEnclaveReserveArgs, request.Source)
	}
	if request.Source == model.ComputeReserveSourcePerson {
		if err := model.ComputeEnclaveMonthOffWait(env, ctx, settings.MonthReserveChoiceWait, request.NetworkId, request.EnclaveId, false); err != nil {
			return nil, err
		}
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
	at := now
	if !request.At.IsZero() {
		if now.Before(request.At) || request.At.Before(now.Add(-settings.MonthReserveTime)) {
			return nil, fmt.Errorf("%w: a month starts from a time no later than now and within a month of it", ErrComputeEnclaveReserveArgs)
		}
		at = request.At
	}
	start, end := computeEnclaveReservePeriod(settings, at, request.PeriodEnd)
	amount, err := ComputeEnclaveReserveAmount(request.PricePerHourNanoUsd, start, end)
	if err != nil {
		return nil, err
	}
	answer := &ComputeEnclaveReserveAnswer{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*answer = ComputeEnclaveReserveAnswer{NeedNanoUsd: amount}
		if err := model.ComputeFenceInTx(env, ctx, tx, request.NetworkId); err != nil {
			return err
		}
		if request.Source == model.ComputeReserveSourcePerson {
			if err := model.ComputeEnclaveMonthOffSetInTx(ctx, tx, request.NetworkId, request.EnclaveId, false); err != nil {
				return err
			}
		}
		open, err := model.ComputeEnclaveReserveOpenInTx(env, ctx, tx, request.NetworkId, request.EnclaveId, true)
		if err != nil {
			return err
		}
		if open != nil {
			answer.Reserve = open
			answer.NeedNanoUsd = open.AmountNanoUsd
			return nil
		}
		return computeEnclaveReserveFundInTx(env, ctx, tx, settings, request, start, end, now, answer)
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if answer.Unfunded {
		retry, err := ComputeCreditForWork(ctx, &ComputeCreditNeed{
			NetworkId: request.NetworkId, NeedNanoUsd: answer.NeedNanoUsd, AvailableNanoUsd: &answer.AvailableNanoUsd,
		})
		if err != nil {
			return nil, err
		}
		if retry {
			return ComputeEnclaveReserveMonth(env, WithComputeInlineCredit(ctx, nil), settings, request)
		}
	}
	if answer.Made {
		answer.Projected = computeProjectionRefresh(env, ctx, settings, request.NetworkId, now, true)
		computeStateReview(env, ctx, settings, request.NetworkId)
	}
	return answer, nil
}

// Fund one priced period while holding the network fence after checking or ending the previous open month.
// A failed renewal must roll back the end as well so the next pass can find and retry it.
func computeEnclaveReserveFundInTx(
	env operator.Env,
	ctx context.Context,
	tx operator.DbTx,
	settings *model.ComputeLedgerSettings,
	request *ComputeEnclaveReserveRequest,
	start, end, now time.Time,
	answer *ComputeEnclaveReserveAnswer,
) error {
	available, err := computeEnclaveReserveAvailableInTx(env, ctx, tx, settings, request.NetworkId)
	if err != nil {
		return err
	}
	answer.AvailableNanoUsd = available
	enclaveId := request.EnclaveId
	reserve := &model.ComputeReserve{
		ReserveId: sidecar.NewId(), Kind: model.ComputeReserveKindEnclaveMonth, EnclaveId: &enclaveId,
		PeriodStart: start, NetworkId: request.NetworkId, PeriodEnd: &end, AmountNanoUsd: answer.NeedNanoUsd,
		Source: request.Source, Renew: request.Renew,
	}
	ended, err := model.ComputeEnclaveReserveStartingInTx(ctx, tx, request.NetworkId, enclaveId, start)
	if err != nil {
		return err
	}
	if ended != nil {
		if reserve, answer.NeedNanoUsd, err = computeEnclaveReserveAgain(ended, reserve); err != nil {
			return err
		}
	}
	if available < answer.NeedNanoUsd {
		answer.Unfunded = true
		return nil
	}
	if ended != nil {
		err = model.ComputeEnclaveReserveReopenInTx(ctx, tx, reserve)
	} else {
		err = model.ComputeEnclaveReserveInsertInTx(env, ctx, tx, reserve)
	}
	if err != nil {
		return err
	}
	// settled does not move: the version alone, so the projection takes the month out of what it admits on
	if _, err := model.ComputeAccountMoveInTx(env, ctx, tx, request.NetworkId, 0, nil, now); err != nil {
		return err
	}
	answer.Reserve = reserve
	answer.Made = true
	return nil
}

// The month asked, whose period ended already began: ended again as asked, at asked's price, period's end, source and
// renewal, keeping what its charges drew and with nothing returned; and what the balance gives for it, beyond what
// ended paid and still owes its unbooked intervals. An ended that is still open is refused.
func computeEnclaveReserveAgain(ended *model.ComputeReserve, asked *model.ComputeReserve) (*model.ComputeReserve, int64, error) {
	if ended.EndTime == nil {
		return nil, 0, fmt.Errorf("%w: month %s is open", ErrComputeEnclaveReserveArgs, ended.ReserveId)
	}
	kept := ended.DrawnNanoUsd + ended.LeftNanoUsd()
	again := *ended
	again.AmountNanoUsd = max(asked.AmountNanoUsd, kept)
	again.PeriodEnd = asked.PeriodEnd
	again.ReturnedNanoUsd = nil
	again.EndTime = nil
	again.Source = asked.Source
	again.Renew = asked.Renew
	return &again, again.AmountNanoUsd - kept, nil
}

// What ending a month came to.
type ComputeEnclaveReserveEndAnswer struct {
	// The month as it ended; nil where the enclave had none open.
	Reserve *model.ComputeReserve
	// What returned to the balance now, as credits.
	ReturnedNanoUsd int64
	// What the enclave's unbooked intervals in the period will still draw at their booking.
	PendingNanoUsd int64
	Projected      bool
}

// Ends networkId's enclaveId's open month at now (see the file header's "end"): what it hasn't paid for, beyond what
// its unbooked intervals will still draw, returned to the balance, under the network's fence, the version raised, then
// the projection and §9.9's states. An enclave with no open month ends nothing. The person's choice stands.
func ComputeEnclaveReserveEnd(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, enclaveId operator.Id) (*ComputeEnclaveReserveEndAnswer, error) {
	return computeEnclaveReserveEnd(env, ctx, settings, networkId, enclaveId, false)
}

// The person's off (see the file header's "choice"): the month ended as ComputeEnclaveReserveEnd does, and, whether or
// not one was open, none reserved again until they turn it on.
func ComputeEnclaveReserveOff(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, enclaveId operator.Id) (*ComputeEnclaveReserveEndAnswer, error) {
	return computeEnclaveReserveEnd(env, ctx, settings, networkId, enclaveId, true)
}

// Both ends of a month, the choice recorded where the person made it.
func computeEnclaveReserveEnd(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, enclaveId operator.Id, off bool) (*ComputeEnclaveReserveEndAnswer, error) {
	if off {
		if err := model.ComputeEnclaveMonthOffWait(env, ctx, settings.MonthReserveChoiceWait, networkId, enclaveId, true); err != nil {
			return nil, err
		}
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
	answer := &ComputeEnclaveReserveEndAnswer{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*answer = ComputeEnclaveReserveEndAnswer{}
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		if off {
			if err := model.ComputeEnclaveMonthOffSetInTx(ctx, tx, networkId, enclaveId, true); err != nil {
				return err
			}
		}
		reserve, err := model.ComputeEnclaveReserveOpenInTx(env, ctx, tx, networkId, enclaveId, true)
		if err != nil {
			return err
		}
		if reserve == nil {
			// A release during the unfunded gap cancels the retry without refunding anything twice.
			waiting, err := model.ComputeEnclaveAwaitingRenewalInTx(ctx, tx, networkId, enclaveId)
			if err != nil || waiting == nil {
				return err
			}
			return model.ComputeEnclaveReserveRenewSetInTx(env, ctx, tx, waiting.ReserveId, false)
		}
		if reserve.Renew {
			if err := model.ComputeEnclaveReserveRenewSetInTx(env, ctx, tx, reserve.ReserveId, false); err != nil {
				return err
			}
			reserve.Renew = false
		}
		returned, pending, err := computeEnclaveReserveEndInTx(env, ctx, tx, reserve, now)
		if err != nil {
			return err
		}
		answer.Reserve = reserve
		answer.ReturnedNanoUsd = returned
		answer.PendingNanoUsd = pending
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if answer.Reserve != nil {
		answer.Projected = computeProjectionRefresh(env, ctx, settings, networkId, now, false)
		// a return lifts the balance, which may return the account to active or low at once (§9.9)
		computeStateReview(env, ctx, settings, networkId)
	}
	return answer, nil
}

// Ends reserve, open and locked, at endTime in tx: what it has left beyond its enclave's unbooked intervals in the
// period returned, the version raised. What returned and what stays pending; reserve as it stands after.
func computeEnclaveReserveEndInTx(env operator.Env, ctx context.Context, tx operator.DbTx, reserve *model.ComputeReserve, endTime time.Time) (int64, int64, error) {
	// only the intervals started before the end stay pending: a later one never draws this month, and its rest would wait
	// for a booking that never comes
	settled, open, err := model.ComputeEnclaveReserveEndPendingInTx(env, ctx, tx, reserve, endTime)
	if err != nil {
		return 0, 0, err
	}
	pending := min(reserve.LeftNanoUsd(), max(0, settled)+max(0, open))
	returned := reserve.LeftNanoUsd() - pending
	ended, err := model.ComputeEnclaveReserveEndInTx(env, ctx, tx, reserve.ReserveId, endTime, returned)
	if err != nil {
		return 0, 0, err
	}
	if !ended {
		return 0, 0, fmt.Errorf("%w: month %s did not end", ErrComputeEnclaveReserveArgs, reserve.ReserveId)
	}
	end := endTime.UTC()
	reserve.EndTime = &end
	if 0 < returned {
		total := returned
		if reserve.ReturnedNanoUsd != nil {
			total += *reserve.ReturnedNanoUsd
		}
		reserve.ReturnedNanoUsd = &total
	}
	if _, err := model.ComputeAccountMoveInTx(env, ctx, tx, reserve.NetworkId, 0, nil, endTime); err != nil {
		return 0, 0, err
	}
	return returned, pending, nil
}

// The booking's step for networkId's booked charges (see the file header's "draw"), in the booking's transaction
// after its rows moved to applied and its account was booked, whose version that booking raised: each positive
// enclave_run or enclave_disk charge drawn from its enclave's month covering its start, no more than the month has
// left; and a month that has ended, once its last unbooked interval is booked, returns what it still has.
func computeEnclaveReserveBookInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, booked []*model.ComputeCharge) error {
	ended := map[operator.Id]*model.ComputeReserve{}
	for _, charge := range booked {
		if charge.AmountNanoUsd <= 0 || charge.EnclaveId == nil ||
			(charge.Kind != model.ComputeChargeKindEnclaveRun && charge.Kind != model.ComputeChargeKindEnclaveDisk) {
			continue
		}
		reserve, err := model.ComputeEnclaveReserveCoveringInTx(env, ctx, tx, networkId, *charge.EnclaveId, charge.StartTime)
		if err != nil {
			return err
		}
		if reserve == nil {
			continue
		}
		draw := min(charge.AmountNanoUsd, reserve.LeftNanoUsd())
		if draw <= 0 {
			continue
		}
		if err := model.ComputeEnclaveReserveDrawInTx(env, ctx, tx, reserve.ReserveId, draw); err != nil {
			return err
		}
		reserve.DrawnNanoUsd += draw
		computeReserveDrawRecorded(reserve, charge, draw)
		if reserve.EndTime != nil {
			ended[reserve.ReserveId] = reserve
		}
	}
	for _, reserve := range ended {
		settled, open, err := model.ComputeEnclaveReservePendingInTx(env, ctx, tx, reserve)
		if err != nil {
			return err
		}
		if 0 < settled || 0 < open {
			continue
		}
		if rest := reserve.LeftNanoUsd(); 0 < rest {
			if _, err := model.ComputeEnclaveReserveReturnInTx(env, ctx, tx, reserve.ReserveId, rest); err != nil {
				return err
			}
		}
	}
	return nil
}

// What a month's open-hold room is for an interval of its enclave started at start, in tx: what the month covering it
// has left beyond its enclave's other unbooked intervals in the period, the interval's own key left out. Zero where no
// open month covers it.
func computeEnclaveReserveRoomInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id, start time.Time, opKey operator.Id) (int64, error) {
	reserve, err := model.ComputeEnclaveReserveOpenInTx(env, ctx, tx, networkId, enclaveId, false)
	if err != nil || reserve == nil || reserve.PeriodEnd == nil ||
		start.Before(reserve.PeriodStart) || !start.Before(*reserve.PeriodEnd) {
		return 0, err
	}
	settled, open, err := model.ComputeEnclaveReservePendingInTx(env, ctx, tx, reserve)
	if err != nil {
		return 0, err
	}
	own, err := model.ComputeOpGetInTx(env, ctx, tx, networkId, opKey)
	if err == nil && own != nil {
		switch own.State {
		case model.ComputeOpStateOpen:
			open -= own.ReserveNanoUsd
		case model.ComputeOpStateSettled:
			if own.Outcome != nil {
				settled -= own.Outcome.AmountNanoUsd
			}
		}
	} else if err != nil && !errors.Is(err, model.ErrComputeOpNotFound) {
		return 0, err
	}
	return max(0, reserve.LeftNanoUsd()-max(0, settled)-max(0, open)), nil
}

// What an interval of the enclave may hold beyond the balance, read once before its hold: its month's room and, for
// the network's indexer enclave, its grace once the balance is spent.
type computeIntervalReserveRoom struct {
	reserveNanoUsd int64
	graceNanoUsd   int64
}

// The room an interval hold of source at start may take beyond the balance (see the file header's "hold"), read in
// one transaction; zero where the ledger cannot read it, which holds against the balance alone, as an enclave with no
// month is held.
func computeIntervalReserveRoomOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, source ComputeEnclaveChargeSource, start time.Time, opKey operator.Id, pricePerHourNanoUsd int64, indexer bool) computeIntervalReserveRoom {
	room := computeIntervalReserveRoom{}
	db, err := env.Db()
	if err != nil {
		return room
	}
	readCtx, cancel := context.WithTimeout(ctx, settings.OpRowWriteMaxTime)
	defer cancel()
	err = db.Tx(readCtx, func(tx operator.DbTx) error {
		reserve, err := computeEnclaveReserveRoomInTx(env, readCtx, tx, source.NetworkId, source.EnclaveId, start, opKey)
		if err != nil {
			return err
		}
		room.reserveNanoUsd = reserve
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		room.reserveNanoUsd = 0
	}
	if indexer && 0 < settings.IndexerGraceTime && 0 < pricePerHourNanoUsd {
		grace, err := computeEnclaveUnitPrice(pricePerHourNanoUsd, int64(settings.IndexerGraceTime/time.Second), int64(time.Hour/time.Second))
		if err == nil {
			room.graceNanoUsd = grace
		}
	}
	return room
}

// What one run of the renewal did.
type ComputeEnclaveReserveRenewResult struct {
	// Months whose period ended, ended by the run.
	EndedCount int
	// Of them, the ones a new month followed from the balance, and the ones the balance could not cover.
	RenewedCount  int
	UnfundedCount int
	// Months that end within the warning, whose next month available can't cover: their notice owed.
	WarnedCount int
	// What the ended months returned to the balance.
	ReturnedNanoUsd int64
}

// One run of the months' renewal at the clock's now (see the file header's "renew"), a page of
// settings.StorageSamplePageSize at a time: each open month whose period ended is ended and, where it renews and its
// enclave still stands, followed by the next from the balance; each that ends within MonthReserveWarning and renews,
// whose next month available can't cover, owes its notice once. A month whose step fails is left for the next run.
func ComputeEnclaveReserveRenewRun(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings) (*ComputeEnclaveReserveRenewResult, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	result := &ComputeEnclaveReserveRenewResult{}
	var stepErrors []error
	var after *model.ComputeReserve
	pageSize := max(1, settings.StorageSamplePageSize)
	for {
		if err := ctx.Err(); err != nil {
			return result, errors.Join(append(stepErrors, err)...)
		}
		page, err := model.ComputeEnclaveReservesDue(env, ctx, now.Add(settings.MonthReserveWarning), after, pageSize)
		if err != nil {
			return result, errors.Join(append(stepErrors, err)...)
		}
		for _, reserve := range page {
			after = reserve
			if reserve.PeriodEnd == nil {
				continue
			}
			if reserve.PeriodEnd.After(now) {
				warned, err := computeEnclaveReserveWarn(env, ctx, settings, reserve)
				if err != nil {
					stepErrors = append(stepErrors, fmt.Errorf("compute enclave reserve: %s: %w", reserve.ReserveId, err))
				} else if warned {
					result.WarnedCount += 1
				}
				continue
			}
			step, err := computeEnclaveReserveRenew(env, ctx, settings, reserve, now)
			if err != nil {
				stepErrors = append(stepErrors, fmt.Errorf("compute enclave reserve: %s: %w", reserve.ReserveId, err))
				continue
			}
			if step.ended {
				result.EndedCount += 1
				result.ReturnedNanoUsd += step.returnedNanoUsd
			}
			if step.renewed {
				result.RenewedCount += 1
			}
			if step.unfunded {
				result.UnfundedCount += 1
			}
		}
		if len(page) < pageSize {
			return result, errors.Join(stepErrors...)
		}
	}
}

// What one month's renewal did.
type computeEnclaveReserveRenewStep struct {
	ended           bool
	returnedNanoUsd int64
	renewed         bool
	unfunded        bool
}

// Whether the enclave ENC holds still stands to run on a next month: not removed, and not stopped, failed or deleted.
func computeEnclaveReserveStands(facts *model.ComputeEnclaveReserveFacts) bool {
	if facts == nil || facts.Removed {
		return false
	}
	// ENC's state numbers (protocol's EnclaveState): stopping 7, stopped 8, deleting 9, deleted 10, failed 11
	return facts.State < 7
}

// Whether a renewal reserves the enclave's next month: it still stands, and its person hasn't turned the month off.
func computeEnclaveReserveNextWanted(facts *model.ComputeEnclaveReserveFacts) bool {
	return computeEnclaveReserveStands(facts) && !facts.MonthOff
}

// End the due reserve and fund its successor in the same fenced transaction. Only publish the final balance,
// so a competing hold cannot spend a transient refund and a stopped enclave cannot be renewed by a stale run.
func computeEnclaveReserveRenew(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, reserve *model.ComputeReserve, now time.Time) (*computeEnclaveReserveRenewStep, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	step := &computeEnclaveReserveRenewStep{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*step = computeEnclaveReserveRenewStep{}
		if err := model.ComputeFenceInTx(env, ctx, tx, reserve.NetworkId); err != nil {
			return err
		}
		var current *model.ComputeReserve
		var err error
		if reserve.EndTime == nil {
			current, err = model.ComputeEnclaveReserveOpenInTx(env, ctx, tx, reserve.NetworkId, *reserve.EnclaveId, true)
		} else {
			current, err = model.ComputeEnclaveAwaitingRenewalInTx(ctx, tx, reserve.NetworkId, *reserve.EnclaveId)
		}
		if err != nil || current == nil || current.ReserveId != reserve.ReserveId || current.PeriodEnd == nil || current.PeriodEnd.After(now) {
			return err
		}
		if current.EndTime == nil {
			returned, _, err := computeEnclaveReserveEndInTx(env, ctx, tx, current, *current.PeriodEnd)
			if err != nil {
				return err
			}
			step.ended = true
			step.returnedNanoUsd = returned
		}
		if !current.Renew {
			return nil
		}
		facts, err := model.ComputeEnclaveReserveFactsInTx(env, ctx, tx, current.NetworkId, *current.EnclaveId)
		if err != nil {
			return err
		}
		if !computeEnclaveReserveNextWanted(facts) {
			return model.ComputeEnclaveReserveRenewSetInTx(env, ctx, tx, current.ReserveId, false)
		}
		// Retry from the top-up's interval. The gap has already drawn from the ordinary balance.
		at := *current.PeriodEnd
		if reserve.EndTime != nil || !at.After(now.Add(-settings.MonthReserveTime)) {
			at = now
		}
		var periodEnd *time.Time
		if facts.Indexer() {
			// within a tier's period the mail enclave's month ends with it, so the next renewal's grant takes it over
			tier, err := model.ComputeTierGetInTx(env, ctx, tx, current.NetworkId, false)
			if err != nil {
				return err
			}
			periodEnd = computeTierMonthEnd(settings, tier, at)
		}
		start, end := computeEnclaveReservePeriod(settings, at, periodEnd)
		amount, err := ComputeEnclaveReserveAmount(facts.PricePerHourNanoUsd, start, end)
		if err != nil {
			return err
		}
		answer := &ComputeEnclaveReserveAnswer{NeedNanoUsd: amount}
		request := &ComputeEnclaveReserveRequest{
			NetworkId: current.NetworkId, EnclaveId: *current.EnclaveId, PricePerHourNanoUsd: facts.PricePerHourNanoUsd,
			Source: model.ComputeReserveSourceBalanceRenewal, Renew: true,
		}
		if err := computeEnclaveReserveFundInTx(env, ctx, tx, settings, request, start, end, now, answer); err != nil {
			return err
		}
		step.renewed, step.unfunded = answer.Made, answer.Unfunded
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if step.ended || step.renewed {
		computeProjectionRefresh(env, ctx, settings, reserve.NetworkId, now, step.renewed)
		computeStateReview(env, ctx, settings, reserve.NetworkId)
	}
	return step, nil
}

// reserve's warning, MonthReserveWarning before its period's end: where it renews, its enclave stands and available
// can't cover its next month at the enclave's current price, the notice owed to the billing contacts once, by the
// month's key, and the network's devices hinted. Whether a notice was owed.
func computeEnclaveReserveWarn(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, reserve *model.ComputeReserve) (bool, error) {
	if !reserve.Renew || reserve.EnclaveId == nil || reserve.PeriodEnd == nil {
		return false, nil
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	renewal, err := computeTierRenewalBy(env, ctx, settings, reserve.NetworkId, *reserve.PeriodEnd)
	if err != nil {
		return false, err
	}
	owed := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		owed = false
		if err := model.ComputeFenceInTx(env, ctx, tx, reserve.NetworkId); err != nil {
			return err
		}
		open, err := model.ComputeEnclaveReserveOpenInTx(env, ctx, tx, reserve.NetworkId, *reserve.EnclaveId, true)
		if err != nil || open == nil || open.ReserveId != reserve.ReserveId || !open.Renew {
			return err
		}
		available, err := computeEnclaveReserveAvailableInTx(env, ctx, tx, settings, reserve.NetworkId)
		if err != nil {
			return err
		}
		month, err := computeEnclaveReserveNextInTx(env, ctx, tx, settings, open, available, renewal)
		if err != nil || month == nil {
			return err
		}
		if err := computeNoticeInTx(env, ctx, tx, &ComputeNotice{
			NetworkId: reserve.NetworkId, Kind: ComputeNoticeMonthReserveDue,
			Key:              string(ComputeNoticeMonthReserveDue) + "/" + reserve.ReserveId.String(),
			AmountNanoUsd:    month.NeedNanoUsd,
			BalanceNanoUsd:   available,
			RetryTime:        &month.PeriodEnd,
			AtRiskEnclaveIds: []operator.Id{*reserve.EnclaveId},
			Indexer:          month.Indexer,
		}); err != nil {
			return err
		}
		owed = true
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return false, err
	}
	if owed {
		computeHintDevices(env, ctx, reserve.NetworkId)
	}
	return owed, nil
}

// A chargeback's cut of the reserves in tx (see the file header's "cut"), after the reversal moved account, under the
// network's fence: where the balance, every reserve left out, is below zero, the months of the network's other enclaves,
// then its hosted store's retention reserve, then its indexer enclave's month are cut, oldest first, until the lack is
// covered or none is left. A month the cut reaches keeps running on what is left of it, its cut part gone, neither
// drawn nor returned: its enclave stops once that runs out at suspension, the indexer then on its grace (§48.13). What
// was cut.
func computeChargebackCutInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id) (int64, error) {
	balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
	if err != nil || balance.Account == nil || 0 <= balance.BalanceNanoUsd {
		return 0, err
	}
	lack := -balance.BalanceNanoUsd
	months, err := model.ComputeEnclaveReservesOfNetworkInTx(env, ctx, tx, networkId)
	if err != nil {
		return 0, err
	}
	indexer := map[operator.Id]bool{}
	for _, month := range months {
		facts, err := model.ComputeEnclaveReserveFactsInTx(env, ctx, tx, networkId, *month.EnclaveId)
		if err != nil {
			return 0, err
		}
		indexer[month.ReserveId] = facts != nil && facts.Indexer()
	}
	slices.SortStableFunc(months, func(a *model.ComputeReserve, b *model.ComputeReserve) int {
		switch {
		case indexer[a.ReserveId] == indexer[b.ReserveId]:
			return 0
		case indexer[a.ReserveId]:
			return 1
		default:
			return -1
		}
	})
	cut := int64(0)
	storageDone := false
	cutStorage := func() error {
		storageDone = true
		reserve, err := model.ComputeStorageReserveForUpdateInTx(env, ctx, tx, networkId)
		if err != nil || reserve == nil || reserve.AmountNanoUsd <= 0 || lack <= 0 {
			return err
		}
		take := min(lack, reserve.AmountNanoUsd)
		reserve.AmountNanoUsd -= take
		if err := model.ComputeStorageReserveWriteInTx(env, ctx, tx, reserve, false); err != nil {
			return err
		}
		lack -= take
		cut += take
		return nil
	}
	for _, month := range months {
		if lack <= 0 {
			break
		}
		if indexer[month.ReserveId] && !storageDone {
			if err := cutStorage(); err != nil {
				return cut, err
			}
			if lack <= 0 {
				break
			}
		}
		settled, _, err := model.ComputeEnclaveReservePendingInTx(env, ctx, tx, month)
		if err != nil {
			return cut, err
		}
		// what its settled intervals will draw is already counted against the balance through unsettled
		cuttable := max(0, month.LeftNanoUsd()-max(0, settled))
		take := min(lack, cuttable)
		if take <= 0 {
			continue
		}
		if err := computeEnclaveReserveCutInTx(ctx, tx, month, take); err != nil {
			return cut, err
		}
		lack -= take
		cut += take
	}
	if !storageDone && 0 < lack {
		if err := cutStorage(); err != nil {
			return cut, err
		}
	}
	return cut, nil
}

// Cuts take from month in tx: its amount falls by take, which no charge draws and nothing returns, so the money set
// aside for it now counts toward the chargeback's debt.
func computeEnclaveReserveCutInTx(ctx context.Context, tx operator.DbTx, month *model.ComputeReserve, take int64) error {
	tag, err := tx.Exec(ctx, `
		UPDATE compute_reserve SET amount_nano_usd = amount_nano_usd - $2
		WHERE reserve_id = $1 AND kind = $3 AND drawn_nano_usd + coalesce(returned_nano_usd, 0) + $2 <= amount_nano_usd
	`, month.ReserveId, take, int16(model.ComputeReserveKindEnclaveMonth))
	if err != nil {
		return err
	}
	if tag.RowsAffected != 1 {
		return fmt.Errorf("%w: month %s cannot be cut by %d", ErrComputeEnclaveReserveArgs, month.ReserveId, take)
	}
	return nil
}

// A recorder of each month's draws, which a test installs to see every booking's draw (FakeEnclaveProvider's harness,
// TIER-9 to TIER-11); nil records nothing.
type ComputeReserveDrawRecorder func(reserve *model.ComputeReserve, charge *model.ComputeCharge, drawNanoUsd int64)

var computeReserveDrawRecorder atomic.Pointer[ComputeReserveDrawRecorder]

// Installs recorder for the process, nil removing it; a test's alone, never a host's, since a booking calls it inside
// its transaction.
func SetComputeReserveDrawRecorder(recorder ComputeReserveDrawRecorder) {
	if recorder == nil {
		computeReserveDrawRecorder.Store(nil)
		return
	}
	computeReserveDrawRecorder.Store(&recorder)
}

// Forward the draw to the current observer when one is installed.
func computeReserveDrawRecorded(reserve *model.ComputeReserve, charge *model.ComputeCharge, draw int64) {
	if recorder := computeReserveDrawRecorder.Load(); recorder != nil {
		(*recorder)(reserve, charge, draw)
	}
}

// networkId's enclaveId's open month, nil where it has none: what a stop's hook reads to keep a renewing month for a
// keeper's next incarnation.
func ComputeEnclaveReserveOpen(env operator.Env, ctx context.Context, networkId operator.Id, enclaveId operator.Id) (*model.ComputeReserve, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var reserve *model.ComputeReserve
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		reserve, err = model.ComputeEnclaveReserveOpenInTx(env, ctx, tx, networkId, enclaveId, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return reserve, err
}

// networkId's enclaveId's newest incarnation as a month reads it, nil where ENC holds none, in a read-only transaction.
func ComputeEnclaveReserveFacts(env operator.Env, ctx context.Context, networkId operator.Id, enclaveId operator.Id) (*model.ComputeEnclaveReserveFacts, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var facts *model.ComputeEnclaveReserveFacts
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		facts, err = model.ComputeEnclaveReserveFactsInTx(env, ctx, tx, networkId, enclaveId)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return facts, err
}
