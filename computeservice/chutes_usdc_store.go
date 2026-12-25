// The Chutes account's durable store over the engine's Env. The model owns each transaction. Capacity and
// reconciliation callbacks use the account and billing records held by that transaction.

package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The prepaid balance and liability in GAMMA's MG-C2 rows (QD-1793). The clock and Env are supplied by the engine.
// Safe for concurrent use. A deployment can supply the store once the Chutes authorities and account are configured.
type computeChutesUsdcPostgresStore struct {
	env operator.Env
	now func() time.Time
}

var _ computeChutesUsdcStore = (*computeChutesUsdcPostgresStore)(nil)

// Turns a provider slug into the treasury's fixed code. The model refuses an unknown code or missing identity.
func computeChutesUsdcModelAccount(account computeUsdcAccountRef) model.ComputeUsdcAccountRef {
	code, _ := ComputeProviderCodeOf(account.provider)
	return model.ComputeUsdcAccountRef{Provider: int16(code), AccountId: account.accountId, UnitId: account.unitId}
}

// Keeps the account's established refusal reasons at the store boundary.
func computeChutesUsdcStoreError(err error) error {
	switch {
	case errors.Is(err, model.ErrComputeUsdcInput):
		return errComputeUsdcInput
	case errors.Is(err, model.ErrComputeUsdcRequestReserved):
		return errComputeUsdcRequestReserved
	case errors.Is(err, model.ErrComputeUsdcRequestNotReserved):
		return errComputeUsdcRequestNotReserved
	case errors.Is(err, model.ErrComputeUsdcNetworkShare):
		return errComputeUsdcNetworkShare
	default:
		return err
	}
}

// Runs the check against the account state locked for admission.
func (self *computeChutesUsdcPostgresStore) reserve(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id,
	units computeUsdcUnits, share *model.ComputeUsdcNetworkShare, check func(*computeUsdcBalance, computeUsdcExposure) error) error {
	if self.now == nil || check == nil {
		return errComputeUsdcInput
	}
	barrierKey := sidecar.EvsKeyId(requestId)
	testHookBarrier(BarrierComputeChutesUsdcReserveBefore, barrierKey)
	defer testHookBarrier(BarrierComputeChutesUsdcReserveAfter, barrierKey)
	err := model.ComputeUsdcReserveWithin(self.env, ctx, computeChutesUsdcModelAccount(account), requestId, int64(units), self.now(), share,
		func(state model.ComputeUsdcAccountState) error {
			var balance *computeUsdcBalance
			if state.Balance != nil {
				balance = &computeUsdcBalance{account: account, units: computeUsdcUnits(state.Balance.Units), observedAt: state.Balance.ReadTime}
			}
			return check(balance, computeUsdcExposure{
				account:          account,
				heldUnits:        computeUsdcUnits(state.HeldUnits),
				unreflectedUnits: computeUsdcUnits(state.UnreflectedUnits),
			})
		})
	return computeChutesUsdcStoreError(err)
}

// Reads the network's open reservations without reserving.
func (self *computeChutesUsdcPostgresStore) networkFull(ctx context.Context, account computeUsdcAccountRef, share *model.ComputeUsdcNetworkShare,
	units computeUsdcUnits) (bool, error) {
	full, err := model.ComputeUsdcNetworkFull(self.env, ctx, computeChutesUsdcModelAccount(account), share, int64(units))
	return full, computeChutesUsdcStoreError(err)
}

// Supplies the durable billing-id lookup to reconciliation and returns the outcome after the transaction.
func (self *computeChutesUsdcPostgresStore) settle(ctx context.Context, charge computeUsdcRequestCharge,
	reconcile func(func(computeUsdcBillingKey) (operator.Id, error)) computeUsdcReconcileResult) (computeUsdcReconcileResult, error) {
	if self.now == nil || reconcile == nil {
		return computeUsdcReconcileUnavailable, errComputeUsdcInput
	}
	barrierKey := sidecar.EvsKeyId(charge.key.requestId)
	testHookBarrier(BarrierComputeChutesUsdcSettleBefore, barrierKey)
	defer testHookBarrier(BarrierComputeChutesUsdcSettleAfter, barrierKey)
	modelCharge := model.ComputeUsdcCharge{
		Account:           computeChutesUsdcModelAccount(charge.key.account),
		RequestId:         charge.key.requestId,
		BillingScope:      charge.key.railId,
		ProviderRequestId: charge.key.providerRequestId,
		Units:             int64(charge.units),
	}
	result := computeUsdcReconcileUnavailable
	matched, replayed, err := model.ComputeUsdcSettle(self.env, ctx, modelCharge, self.now(),
		func(billingRequest func(string, string) (operator.Id, error)) bool {
			result = reconcile(func(key computeUsdcBillingKey) (operator.Id, error) {
				if key.provider != charge.key.account.provider || key.accountId != charge.key.account.accountId {
					return operator.Id{}, errComputeUsdcInput
				}
				return billingRequest(key.railId, key.providerRequestId)
			})
			return result == computeUsdcReconcileMatched
		})
	if err != nil {
		return computeUsdcReconcileUnavailable, computeChutesUsdcStoreError(err)
	}
	if matched {
		return computeUsdcReconcileMatched, nil
	}
	if replayed || result == computeUsdcReconcileMatched {
		return computeUsdcReconcileMismatch, nil
	}
	return result, nil
}

// Releases an open hold without a provider charge.
func (self *computeChutesUsdcPostgresStore) release(ctx context.Context, account computeUsdcAccountRef, requestId operator.Id) error {
	if self.now == nil {
		return errComputeUsdcInput
	}
	barrierKey := sidecar.EvsKeyId(requestId)
	testHookBarrier(BarrierComputeChutesUsdcReleaseBefore, barrierKey)
	defer testHookBarrier(BarrierComputeChutesUsdcReleaseAfter, barrierKey)
	return computeChutesUsdcStoreError(model.ComputeUsdcRelease(self.env, ctx, computeChutesUsdcModelAccount(account),
		requestId, self.now()))
}

// Records an observation and reflects only the settled calls the account authority names.
func (self *computeChutesUsdcPostgresStore) observeBalance(ctx context.Context, balance computeUsdcBalance, reflectedRequestIds []operator.Id) error {
	testHookBarrier(BarrierComputeChutesUsdcBalanceBefore, computeBarrierEngineKey)
	defer testHookBarrier(BarrierComputeChutesUsdcBalanceAfter, computeBarrierEngineKey)
	return computeChutesUsdcStoreError(model.ComputeUsdcObserveBalance(self.env, ctx, computeChutesUsdcModelAccount(balance.account),
		model.ComputeUsdcBalance{Units: int64(balance.units), ReadTime: balance.observedAt}, reflectedRequestIds))
}

// A durable release receipt. Never infer a release from a missing reservation.
func (self *computeChutesUsdcPostgresStore) disposition(ctx context.Context, account computeUsdcAccountRef, requestId sidecar.Id) (computeTeeReservation, error) {
	units, released, err := model.ComputeUsdcReservation(self.env, ctx, computeChutesUsdcModelAccount(account), requestId)
	if err != nil {
		return computeTeeReservation{}, computeChutesUsdcStoreError(err)
	}
	state := computeTeeReservationHeld
	if released {
		state = computeTeeReservationReleased
	}
	return computeTeeReservation{account: account, requestId: requestId, reserveUnits: computeUsdcUnits(units), state: state}, nil
}
