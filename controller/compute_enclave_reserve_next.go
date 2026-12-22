// The next month of an enclave whose reserve renews (§48.13, TIER-10): what it needs, and whether the balance covers it.
// The warning and the balance's answer read it the same way. For the mail enclave on a tier, that month ends with the
// tier's period, and a tier that renews by the month's start brings its grant first (compute_tier_reserve.go).

package controller

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// An enclave's next month that available can't cover, within MonthReserveWarning of its start.
type ComputeMonthDue struct {
	EnclaveId   operator.Id
	NeedNanoUsd int64
	// The end of the month it runs on now.
	PeriodEnd time.Time
	// Whether it is the network's mail indexer.
	Indexer bool
}

// What reserve's next month needs at its enclave's current price, given what is available and the network's tier renewal
// by then, nil for none. Nil where the month does not renew, its enclave no longer stands or its person turned the month
// off, or they cover it.
func computeEnclaveReserveNextInTx(
	env operator.Env,
	ctx context.Context,
	tx operator.DbTx,
	settings *model.ComputeLedgerSettings,
	reserve *model.ComputeReserve,
	available int64,
	renewal *computeTierRenewal,
) (*ComputeMonthDue, error) {
	if !reserve.Renew || reserve.EnclaveId == nil || reserve.PeriodEnd == nil {
		return nil, nil
	}
	facts, err := model.ComputeEnclaveReserveFactsInTx(env, ctx, tx, reserve.NetworkId, *reserve.EnclaveId)
	if err != nil || !computeEnclaveReserveNextWanted(facts) {
		return nil, err
	}
	next := reserve.PeriodEnd.Add(settings.MonthReserveTime)
	if facts.Indexer() {
		tier, err := model.ComputeTierGetInTx(env, ctx, tx, reserve.NetworkId, false)
		if err != nil {
			return nil, err
		}
		if end := computeTierMonthEnd(settings, tier, *reserve.PeriodEnd); end != nil {
			next = *end
		}
		if renewal != nil && !reserve.PeriodEnd.Before(renewal.Time) {
			available += renewal.GrantNanoUsd
		}
	}
	need, err := ComputeEnclaveReserveAmount(facts.PricePerHourNanoUsd, *reserve.PeriodEnd, next)
	if err != nil || need <= available {
		return nil, err
	}
	return &ComputeMonthDue{
		EnclaveId: *reserve.EnclaveId, NeedNanoUsd: need, PeriodEnd: *reserve.PeriodEnd, Indexer: facts.Indexer(),
	}, nil
}

// Each of networkId's months due at now that available does not cover, by the time its month ends. A month that ended
// is the renewal's, no longer a warning.
func computeMonthsDueInTx(
	env operator.Env,
	ctx context.Context,
	tx operator.DbTx,
	settings *model.ComputeLedgerSettings,
	networkId operator.Id,
	available int64,
	renewal *computeTierRenewal,
	now time.Time,
) ([]*ComputeMonthDue, error) {
	reserves, err := model.ComputeEnclaveReservesEndingInTx(ctx, tx, networkId, now, now.Add(settings.MonthReserveWarning))
	if err != nil {
		return nil, err
	}
	due := []*ComputeMonthDue{}
	for _, reserve := range reserves {
		month, err := computeEnclaveReserveNextInTx(env, ctx, tx, settings, reserve, available, renewal)
		if err != nil {
			return nil, err
		}
		if month != nil {
			due = append(due, month)
		}
	}
	return due, nil
}
