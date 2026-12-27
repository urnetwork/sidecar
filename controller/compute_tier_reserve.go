// A compute tier's period and the mail enclave's month (DESIGN-COMPUTE §48.5, §48.13's "On a tier"; D-TIER-12,
// D-TIER-15): each period a tier begins, its first, a renewal's or a store's upgrade's, reserves the month of the
// network's indexer enclave first, from the month's grant, its period the tier's own, so the two renew together:
//
//	when      in the transaction that writes the period into compute_tier, after the grant where that transaction
//	          credits it (Stripe) or once the store's grant is credited (ComputeMonthlyStoreReport), so nothing else
//	          is admitted on the grant first; the same period again, a replay or an upgrade within it, reserves nothing
//	which     the network's newest standing indexer enclave, at its pinned price; none, and the whole grant is credit
//	          (Q-TIER-2). A month its person turned off, at the start or since, stays off; one that a stop, a failure or a
//	          suspension ended is reserved again once its enclave runs
//	before    a month that ended with the last period is ended at its end and followed from there; one still running,
//	          made by a person within the period or by the renewal job before the invoice came, ends at the interval
//	          running now, what it hasn't paid for returned, and the tier's takes over from that interval
//	short     where the balance, the returned rest counted, can't cover the period, nothing moves: the open month, or
//	          the balance, keeps the enclave as §48.13 says, and the renewal job goes on asking
//
// A month the renewal job makes for that enclave within a tier's period ends with it too (compute_enclave_reserve.go),
// and what its next month still needs counts the grant a tier that renews first brings (compute_enclave_reserve_next.go).

package controller

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// The end of tier's period for a month of the mail enclave starting at at: nil where the network has no tier whose
// period covers at, or where less than an interval of it is left, which the next period's month takes.
func computeTierMonthEnd(settings *model.ComputeLedgerSettings, tier *model.ComputeTier, at time.Time) *time.Time {
	if tier == nil || tier.State == model.ComputeTierStateEnded || at.Before(tier.PeriodStart) ||
		tier.PeriodEnd.Before(at.Add(max(settings.EnclaveInterval, time.Nanosecond))) {
		return nil
	}
	end := tier.PeriodEnd.UTC()
	return &end
}

// Writes change in tx (computeTierChangeInTx) and, where it begins a period, reserves the mail enclave's month for it
// (see the file header), under the network's fence. Whether a month was made, which lowers what the projection admits on.
func computeTierPeriodInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, change *ComputeTierChange, now time.Time) (bool, error) {
	before, err := model.ComputeTierGetInTx(env, ctx, tx, change.NetworkId, true)
	if err != nil {
		return false, err
	}
	if err := computeTierChangeInTx(env, ctx, tx, settings, change, now); err != nil {
		return false, err
	}
	tier, err := model.ComputeTierGetInTx(env, ctx, tx, change.NetworkId, true)
	if err != nil || tier == nil || (before != nil && before.PeriodEnd.Equal(tier.PeriodEnd)) {
		return false, err
	}
	return computeTierMonthInTx(env, ctx, tx, settings, tier, now)
}

// Reserves the mail enclave's month for tier's period in tx (see the file header). Whether it made one.
func computeTierMonthInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, tier *model.ComputeTier, now time.Time) (bool, error) {
	periodEnd := computeTierMonthEnd(settings, tier, now)
	if periodEnd == nil {
		return false, nil
	}
	enclaves, err := model.ComputeIndexerEnclavesInTx(ctx, tx, tier.NetworkId)
	if err != nil {
		return false, err
	}
	var facts *model.ComputeEnclaveReserveFacts
	for _, enclave := range enclaves {
		if computeEnclaveReserveStands(enclave) {
			facts = enclave
			break
		}
	}
	if facts == nil || facts.MonthOff {
		return false, nil
	}
	latest, err := model.ComputeEnclaveReserveLatestInTx(ctx, tx, tier.NetworkId, facts.EnclaveId)
	if err != nil {
		return false, err
	}
	start, end := computeEnclaveReservePeriod(settings, now, periodEnd)
	open := latest != nil && latest.EndTime == nil && latest.PeriodEnd != nil
	endTime := start
	if open && !latest.PeriodEnd.After(now) {
		// it ended with the last period: the tier's follows it with no gap
		endTime = *latest.PeriodEnd
		from := endTime
		if from.Before(tier.PeriodStart) {
			from = tier.PeriodStart
		}
		start, end = computeEnclaveReservePeriod(settings, from, periodEnd)
	}
	if latest != nil && !start.After(latest.PeriodStart) {
		// one month a start: a month made in the interval running now keeps that interval, the tier's starts with the
		// next
		start = latest.PeriodStart.Add(settings.EnclaveInterval)
		endTime = now
	}
	if !start.Before(end) {
		return false, nil
	}
	amount, err := ComputeEnclaveReserveAmount(facts.PricePerHourNanoUsd, start, end)
	if err != nil {
		return false, err
	}
	available, err := computeEnclaveReserveAvailableInTx(env, ctx, tx, settings, tier.NetworkId)
	if err != nil {
		return false, err
	}
	if open {
		settled, held, err := model.ComputeEnclaveReservePendingInTx(env, ctx, tx, latest)
		if err != nil {
			return false, err
		}
		available += max(0, latest.LeftNanoUsd()-max(0, settled)-max(0, held))
	}
	if available < amount {
		return false, nil
	}
	if open {
		if _, _, err := computeEnclaveReserveEndInTx(env, ctx, tx, latest, endTime); err != nil {
			return false, err
		}
	}
	answer := &ComputeEnclaveReserveAnswer{NeedNanoUsd: amount}
	err = computeEnclaveReserveFundInTx(env, ctx, tx, settings, &ComputeEnclaveReserveRequest{
		NetworkId: tier.NetworkId, EnclaveId: facts.EnclaveId, PricePerHourNanoUsd: facts.PricePerHourNanoUsd,
		Source: model.ComputeReserveSourceTierRenewal, Renew: true,
	}, start, end, now, answer)
	if err == nil && open && answer.Unfunded {
		// a hold taken since the check: nothing of this commits, the open month stands, and the period is sent again
		err = errors.New("compute tier reserve: the balance moved under the month")
	}
	return answer.Made, err
}

// A tier's next renewal, whose grant the mail enclave's next month is reserved from first.
type computeTierRenewal struct {
	Time         time.Time
	GrantNanoUsd int64
}

// networkId's tier renewal by until, nil where no tier renews by then. Read before a month's transaction, since the
// grant reads the catalog.
func computeTierRenewalBy(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, until time.Time) (*computeTierRenewal, error) {
	tier, err := model.ComputeTierGet(env, ctx, networkId)
	if err != nil || tier == nil || tier.State != model.ComputeTierStateActive || tier.PeriodEnd.After(until) {
		return nil, err
	}
	product, ok := computeTierProduct(settings, ComputeTierOfLevel(tier.Tier))
	if !ok {
		return nil, nil
	}
	grant, err := ComputeTierGrant(env, ctx, settings, nil, nil, product)
	if err != nil {
		return nil, err
	}
	return &computeTierRenewal{Time: tier.PeriodEnd, GrantNanoUsd: grant.GrantNanoUsd}, nil
}
