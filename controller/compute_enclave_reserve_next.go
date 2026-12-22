// The next month of an enclave whose reserve renews (§48.13, TIER-10): what it needs, and whether the balance covers it.
// The warning and the balance's answer read it the same way.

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
}

// What reserve's next month needs at its enclave's current price, given what is available. Nil where the month does
// not renew, its enclave no longer stands, or available covers it.
func computeEnclaveReserveNextInTx(
	env operator.Env,
	ctx context.Context,
	tx operator.DbTx,
	settings *model.ComputeLedgerSettings,
	reserve *model.ComputeReserve,
	available int64,
) (*ComputeMonthDue, error) {
	if !reserve.Renew || reserve.EnclaveId == nil || reserve.PeriodEnd == nil {
		return nil, nil
	}
	facts, err := model.ComputeEnclaveReserveFactsInTx(env, ctx, tx, reserve.NetworkId, *reserve.EnclaveId)
	if err != nil || !computeEnclaveReserveStands(facts) {
		return nil, err
	}
	next := reserve.PeriodEnd.Add(settings.MonthReserveTime)
	need, err := ComputeEnclaveReserveAmount(facts.PricePerHourNanoUsd, *reserve.PeriodEnd, next)
	if err != nil || need <= available {
		return nil, err
	}
	return &ComputeMonthDue{EnclaveId: *reserve.EnclaveId, NeedNanoUsd: need, PeriodEnd: *reserve.PeriodEnd}, nil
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
	now time.Time,
) ([]*ComputeMonthDue, error) {
	reserves, err := model.ComputeEnclaveReservesEndingInTx(ctx, tx, networkId, now, now.Add(settings.MonthReserveWarning))
	if err != nil {
		return nil, err
	}
	due := []*ComputeMonthDue{}
	for _, reserve := range reserves {
		month, err := computeEnclaveReserveNextInTx(env, ctx, tx, settings, reserve, available)
		if err != nil {
			return nil, err
		}
		if month != nil {
			due = append(due, month)
		}
	}
	return due, nil
}
