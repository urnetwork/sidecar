// GET api/compute/balance's figures (DESIGN-COMPUTE §9.7, §9.9, §14.3; BAL-M12-15): a network's balance as its
// PostgreSQL ledger holds it, read in one REPEATABLE READ snapshot, so the figures are of one moment:
//
//	available   settled less unsettled charges less open holds: what admission reads (§9.7)
//	held        the open operations' holds, a running enclave's current interval among them, shown apart (§9.13)
//	balance     settled less unsettled charges less the running enclaves' time accrued in their current interval,
//	            holds left out: what auto-renew and §9.9's states read (D-BAL-9); accrued is BAL-M14-01's, zero until
//	            it lands
//	promo       the unexpired promotional credit left, which pays no search (§9.11)
//	state       §9.9's, as compute_suspend last set it; a network with no account reads active, version 0
//	state_time  when the account entered that state, nil where no change set it: what a member's device sets an
//	            enclave's stop against (§11.11), since its own reads may be days apart
//	storage_delete_time  while the account is suspended, the earliest its hosted store, where it holds one, may be
//	            deleted (DESIGN-SECOND-PASS.md §48.11, Q-TIER-22; ComputeStorageDeleteTime), from which a device counts
//	            the days left and asks an Owner or Billing admin to add credit or move the data to local islands; the
//	            device shows it where its quota limits name hosted bytes. nil outside a suspension, and while nobody can
//	            bring a hosted store home, since it then stays (owner decision 1203)
//	storage     the hosted store's retention reserve (DESIGN-SECOND-PASS.md §48.11, §48.18): what it holds, the held
//	            bytes its last hourly recompute covered and its target then, and whether the balance funded it; nil for
//	            a network whose hosted store never held bytes on credits. available and balance leave it out, and the
//	            enclaves' months too (§48.13), whose open interval holds held counts but available leaves to the month
//	            (model.ComputeAccountBalance.ReserveHeldNanoUsd); GET api/compute/reserve answers the months
//	period      only where a caller asks for it and may see the network's spend (§9.10): what was used since the day the
//	            compute plan last renewed, or in the last 30 UTC days without one, and what is set aside of the rest: the
//	            holds and the reserves together. Used, set aside and available are then all the credit there was to use
//	            in the period, which the apps' compute bar draws. It costs one row by its key and the day rows of the
//	            period, by the network and the day, never a read of the charges
//	expires     the date the free balance lapses, a year after the last credit added, or a lifetime past the
//	            terms' effective time for credit added before them (DESIGN-SECOND-PASS.md §48.7, D-TIER-39); none
//	            while the rule is off or the network has no account
//
// From low on, §9.9's notice also names the enclaves a suspension would stop and the days the network's indexer
// enclave's reserve and grace leave, which ENC's rates give (ComputeEnclaveRates); none registered names none.
//
// The figures come from PostgreSQL, not the projection: the projection admits, while this answers a person, and a
// committed row is the record of a hold or a charge (§9.7). An unconfirmed hold the projection holds in its first
// moments is not here yet; its row commits before its call is forwarded.

package controller

import (
	"context"
	"slices"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// A network's balance as the route answers it.
type ComputeBalanceState struct {
	AvailableNanoUsd int64
	HeldNanoUsd      int64
	BalanceNanoUsd   int64
	PromoNanoUsd     int64
	State            model.ComputeAccountState
	// The account's version, which orders two reads; 0 before the network's first booking or credit.
	Version int64
	// When the account entered State; nil where no change of a state set it.
	StateTime *time.Time
	// The account's update_time: the settlement the figures are exact to; zero before any.
	UpdateTime time.Time
	// From low on: the enclaves a suspension would stop, and whole days the indexer enclave's reserve and grace leave,
	// nil where it has none (§9.9).
	AtRiskEnclaveIds []operator.Id
	IndexerDaysLeft  *int64
	// The months that end within MonthReserveWarning and whose next available can't cover (§48.13).
	MonthsDue []*ComputeMonthDue
	// While the account is suspended: the earliest its hosted store may be deleted (§48.11); nil otherwise, and for a
	// store that stays (compute_storage_suspend.go).
	StorageDeleteTime *time.Time
	// The hosted store's retention reserve; nil where the network has none.
	StorageReserve *ComputeStorageReserveState
	// When the free balance expires (§48.7); nil while the rule is off or the network has no account.
	CreditExpireTime *time.Time
	// The period under way; nil where it was not asked for.
	Period *ComputePeriodState
}

// What a network used and set aside in its period under way.
type ComputePeriodState struct {
	// The first UTC day counted.
	StartTime time.Time
	// The period is the compute plan's; false for the last days without one.
	Plan bool
	// The charges counted to its days, net of refunds and with those not booked yet, never below zero.
	UsedNanoUsd int64
	// The open holds and what the reserves have left, together: the balance but for what is available.
	SetAsideNanoUsd int64
}

// The first UTC day of the period under way at now, and whether it is the plan's: a plan counts from its last renewal
// while it runs, and everybody else from the dayCount days that end today, as the spend view does.
func computePeriodStart(tier *model.ComputeTier, now time.Time, dayCount int) (time.Time, bool) {
	if tier != nil && tier.State != model.ComputeTierStateEnded && !now.Before(tier.PeriodStart) && now.Before(tier.PeriodEnd) {
		return model.ComputeUtcDay(tier.PeriodStart), true
	}
	return model.ComputeUtcDay(now).AddDate(0, 0, 1-max(dayCount, 1)), false
}

// A network's storage retention reserve as the balance route answers it (§48.11, §48.18): T7's "Reserved for storage
// retention", ST3's reserve and the estimate before a large write read it.
type ComputeStorageReserveState struct {
	// What the reserve holds now.
	AmountNanoUsd int64
	// The held bytes, live and retained, that the last hourly recompute covered, and its target for them.
	HeldBytes     int64
	TargetNanoUsd int64
	// The balance funded the target at that recompute; false puts the network's payload-adding writes on evs's
	// over-limit list until a recompute funds it.
	Funded bool
}

// The route's state of reserve.
func computeStorageReserveStateOf(reserve *model.ComputeReserve) *ComputeStorageReserveState {
	state := &ComputeStorageReserveState{AmountNanoUsd: reserve.AmountNanoUsd}
	if reserve.HeldBytes != nil {
		state.HeldBytes = *reserve.HeldBytes
	}
	if reserve.TargetNanoUsd != nil {
		state.TargetNanoUsd = *reserve.TargetNanoUsd
	}
	state.Funded = state.TargetNanoUsd <= state.AmountNanoUsd
	return state
}

// networkId's balance now (see the file header).
func ComputeBalanceOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (*ComputeBalanceState, error) {
	return computeBalanceOf(env, ctx, settings, networkId, false)
}

// networkId's balance now with its period under way, of the same snapshot. For a caller who sees the network's spend.
func ComputeBalanceWithPeriodOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (*ComputeBalanceState, error) {
	return computeBalanceOf(env, ctx, settings, networkId, true)
}

// What a network can spend of balance with heldNanoUsd in open holds: a hold that stands on an enclave's month, which the
// balance leaves out already, isn't taken away twice.
func computeAvailableOf(balance *model.ComputeAccountBalance, heldNanoUsd int64) int64 {
	return balance.BalanceNanoUsd - heldNanoUsd + balance.ReserveHeldNanoUsd
}

// What networkId can spend in tx, as ComputeBalanceOf answers it.
func computeAvailableInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, networkId operator.Id) (int64, error) {
	balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
	if err != nil {
		return 0, err
	}
	held, err := model.ComputeHeldInTx(env, ctx, tx, settings, networkId, nil)
	if err != nil {
		return 0, err
	}
	return computeAvailableOf(balance, held), nil
}

func computeBalanceOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, withPeriod bool) (*ComputeBalanceState, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	renewal, err := computeTierRenewalBy(env, ctx, settings, networkId, now.Add(settings.MonthReserveWarning))
	if err != nil {
		return nil, err
	}
	state := &ComputeBalanceState{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*state = ComputeBalanceState{State: model.ComputeAccountStateActive}
		balance, err := model.ComputeAccountBalanceInTx(env, ctx, tx, settings, networkId)
		if err != nil {
			return err
		}
		held, err := model.ComputeHeldInTx(env, ctx, tx, settings, networkId, nil)
		if err != nil {
			return err
		}
		projection, err := model.ComputeAccountProjectionInTx(env, ctx, tx, networkId, now)
		if err != nil {
			return err
		}
		reserve, err := model.ComputeStorageReserveInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		if reserve != nil {
			state.StorageReserve = computeStorageReserveStateOf(reserve)
		}
		state.HeldNanoUsd = held
		state.BalanceNanoUsd = balance.BalanceNanoUsd
		state.AvailableNanoUsd = computeAvailableOf(balance, held)
		state.PromoNanoUsd = projection.PromoNanoUsd
		if withPeriod {
			tier, err := model.ComputeTierGetInTx(env, ctx, tx, networkId, false)
			if err != nil {
				return err
			}
			start, plan := computePeriodStart(tier, now, settings.SpendRequestMaxDayCount())
			used, err := model.ComputeUsedSinceInTx(env, ctx, tx, networkId, start)
			if err != nil {
				return err
			}
			state.Period = &ComputePeriodState{
				StartTime: start, Plan: plan,
				UsedNanoUsd:     max(0, used+balance.UnsettledNanoUsd),
				SetAsideNanoUsd: max(0, balance.SettledNanoUsd-balance.UnsettledNanoUsd-state.AvailableNanoUsd),
			}
		}
		if account := balance.Account; account != nil {
			state.State = account.State
			state.Version = account.Version
			state.UpdateTime = account.UpdateTime
			if expire := settings.CreditExpireTimeOf(account.CreditExpireTime); expire != nil {
				closed, err := model.ComputeCreditClosedLastInTx(env, ctx, tx, networkId)
				if err != nil {
					return err
				}
				state.CreditExpireTime = computeCreditClosedExpire(settings, closed, *expire, now)
			}
			if state.StateTime, err = model.ComputeAccountStateTimeInTx(env, ctx, tx, networkId); err != nil {
				return err
			}
		}
		if state.MonthsDue, err = computeMonthsDueInTx(env, ctx, tx, settings, networkId, state.AvailableNanoUsd, renewal, now); err != nil {
			return err
		}
		if state.State == model.ComputeAccountStateSuspended {
			suspended, err := model.ComputeStorageSuspendedInTx(env, ctx, tx, networkId, false)
			if err != nil {
				return err
			}
			if suspended != nil {
				if deleteTime := ComputeStorageDeleteTime(settings, suspended, now); !deleteTime.IsZero() {
					state.StorageDeleteTime = &deleteTime
				}
			}
		}
		return nil
	}, operator.DbIsolationRepeatableRead, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	state.AtRiskEnclaveIds = []operator.Id{}
	if state.State != model.ComputeAccountStateActive {
		// ENC's rates, read after the transaction so no snapshot waits on them
		rates, err := computeRatesOf(env, ctx, networkId)
		if err != nil {
			return nil, err
		}
		state.AtRiskEnclaveIds = slices.Clone(rates.StoppableEnclaveIds)
		if state.AtRiskEnclaveIds == nil {
			state.AtRiskEnclaveIds = []operator.Id{}
		}
		if rates.IndexerDaysLeft != nil {
			days := max(0, *rates.IndexerDaysLeft)
			state.IndexerDaysLeft = &days
		}
	}
	return state, nil
}
