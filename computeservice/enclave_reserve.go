// The orchestrator's half of an enclave's month reserve (DESIGN-SECOND-PASS.md §48.13; D-TIER-6, D-TIER-15;
// tier-month-reserve-shapes): EnclaveMonthReserveAccounting, the EnclaveMonthReserve a broker gives its orchestrator,
// over BAL's ledger (sidecar/controller's compute_enclave_reserve.go):
//
//	Reserve  a start that asked for its month reserves it at the incarnation's pinned price before its first interval,
//	         which is then held from it; a month already open for the enclave, a restart's, is kept, so nothing is
//	         reserved twice. available that can't cover it refuses the start (ErrEnclaveReserveUnfunded)
//	Ended    a stop or a removal ends the enclave's open month, returning what it hasn't paid for; a failure does too,
//	         unless the incarnation ran and its month renews, since an enclave with a keeper starts a new incarnation
//	         that keeps drawing it (§11.4); the renewal job ends a month whose enclave no longer stands at its period's
//	         end. Only the enclave's newest incarnation ends its month: an older one's cleanup, which a reconcile may
//	         repeat, leaves the month its successor draws

package computeservice

import (
	"context"
	"fmt"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// EnclaveMonthReserve over the ledger.
type EnclaveMonthReserveAccounting struct {
	env      operator.Env
	settings *model.ComputeLedgerSettings
}

// The accounting over the orchestrator's granted Env and the ledger's settings.
func NewEnclaveMonthReserveAccounting(env operator.Env, settings *model.ComputeLedgerSettings) (*EnclaveMonthReserveAccounting, error) {
	if env == nil || settings == nil {
		return nil, ErrEnclaveInvalid
	}
	return &EnclaveMonthReserveAccounting{env: env, settings: settings}, nil
}

// See EnclaveMonthReserve.
func (self *EnclaveMonthReserveAccounting) Reserve(ctx context.Context, record *EnclaveRecord) error {
	if record == nil || record.PricePerHourNanoUsd <= 0 {
		return ErrEnclaveInvalid
	}
	answer, err := controller.ComputeEnclaveReserveMonth(self.env, ctx, self.settings, &controller.ComputeEnclaveReserveRequest{
		NetworkId: record.Ref.NetworkId, EnclaveId: record.Ref.EnclaveId, PricePerHourNanoUsd: record.PricePerHourNanoUsd,
		Source: model.ComputeReserveSourcePerson, Renew: true, At: record.CreatedTime,
	})
	if err != nil {
		return err
	}
	if answer.Unfunded {
		return fmt.Errorf("%w: the month needs %d nano-USD, available %d", ErrEnclaveReserveUnfunded, answer.NeedNanoUsd, answer.AvailableNanoUsd)
	}
	return nil
}

// See EnclaveMonthReserve.
func (self *EnclaveMonthReserveAccounting) Ended(ctx context.Context, record *EnclaveRecord) error {
	if record == nil {
		return ErrEnclaveInvalid
	}
	switch record.State {
	case enclaveStopping, enclaveStopped, enclaveDeleting, enclaveDeleted, enclaveFailed:
	default:
		return nil
	}
	facts, err := controller.ComputeEnclaveReserveFacts(self.env, ctx, record.Ref.NetworkId, record.Ref.EnclaveId)
	if err != nil {
		return err
	}
	if facts != nil && uint64(max(0, facts.Incarnation)) != record.Ref.Incarnation {
		return nil
	}
	switch record.State {
	case enclaveFailed:
		if !record.LastSeenTime.IsZero() {
			open, err := controller.ComputeEnclaveReserveOpen(self.env, ctx, record.Ref.NetworkId, record.Ref.EnclaveId)
			if err != nil {
				return err
			}
			if open != nil && open.Renew {
				// the keeper's next incarnation keeps drawing it
				return nil
			}
		}
	}
	_, err = controller.ComputeEnclaveReserveEnd(self.env, ctx, self.settings, record.Ref.NetworkId, record.Ref.EnclaveId)
	return err
}
