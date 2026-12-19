// The broker and hourly treasury task share the primary's direct-dollar rows
// (QD-1797). The store knows no customer, network or sidecar identity.
package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// A process's approved provider account and stop reader. Without both the
// broker refuses calls. Payment comes from the configured provider registry.
type ComputeDirectUsdInstallation struct {
	Settings       *ComputeDirectUsdSettings
	PaymentStopped func(context.Context) (bool, error)
}

// The primary for all transitions, including release acknowledgements.
type computeDirectUsdPostgresStore struct {
	env operator.Env
	now func() time.Time
}

// Use the stable provider code on the primary.
func (self computeDirectUsdAccountRef) stored() model.ComputeDirectUsdAccountRef {
	code, _ := ComputeProviderCodeOf(self.provider)
	return model.ComputeDirectUsdAccountRef{Provider: int16(code), AccountId: self.accountId}
}

// Map controller decisions back into the broker's admission vocabulary.
func (self *computeDirectUsdPostgresStore) hold(ctx context.Context, account computeDirectUsdAccountRef, key operator.Id, amount int64,
	check func(computeDirectUsdAccountState) error) error {
	err := model.ComputeDirectUsdHold(self.env, ctx, account.stored(), key, amount, self.now, func(row *model.ComputeDirectUsdState, _ time.Time) error {
		state := computeDirectUsdAccountState{exposure: computeDirectUsdExposure{
			account: account, heldNanoUsd: row.HeldNanoUsd, unreflectedNanoUsd: row.UnreflectedNanoUsd}}
		if row.BalanceReadTime != nil {
			state.balance = &computeDirectUsdBalance{account: account, nanoUsd: *row.BalanceNanoUsd, observedAt: *row.BalanceReadTime}
		}
		if row.PauseTime != nil {
			state.pause = &computeDirectUsdPause{since: *row.PauseTime}
			if row.PausePaymentId != nil {
				state.pause.paymentId = *row.PausePaymentId
			}
		}
		return check(state)
	})
	switch {
	case errors.Is(err, model.ErrComputeDirectUsdRequestHeld):
		return errComputeDirectUsdRequestHeld
	case errors.Is(err, model.ErrComputeDirectUsdRequestNotHeld):
		return errComputeDirectUsdBalanceUnavailable
	default:
		return err
	}
}

// An exact cost replay succeeds. A conflicting repeat leaves the first amount intact.
func (self *computeDirectUsdPostgresStore) settle(ctx context.Context, account computeDirectUsdAccountRef, key operator.Id, served int64, at time.Time) error {
	err := model.ComputeDirectUsdFinish(self.env, ctx, account.stored(), key, &served, at)
	switch {
	case errors.Is(err, model.ErrComputeDirectUsdRequestNotHeld):
		return errComputeDirectUsdRequestNotHeld
	case errors.Is(err, model.ErrComputeDirectUsdRequestSettled):
		return errComputeDirectUsdRequestSettled
	default:
		return err
	}
}

// No cost is recorded for an unserved request.
func (self *computeDirectUsdPostgresStore) release(ctx context.Context, account computeDirectUsdAccountRef, key operator.Id) error {
	err := model.ComputeDirectUsdFinish(self.env, ctx, account.stored(), key, nil, self.now())
	if errors.Is(err, model.ErrComputeDirectUsdRequestNotHeld) {
		return errComputeDirectUsdRequestNotHeld
	}
	return err
}

// The provider's newest read, keeping recent settlements exposed.
func (self *computeDirectUsdPostgresStore) observeBalance(ctx context.Context, balance computeDirectUsdBalance, before time.Time) error {
	return model.ComputeDirectUsdObserve(self.env, ctx, balance.account.stored(), balance.nanoUsd, balance.observedAt, before)
}

// Preserve a pause caused by an incomplete read without inventing a transfer.
func (self *computeDirectUsdPostgresStore) setPause(ctx context.Context, account computeDirectUsdAccountRef, pause *computeDirectUsdPause) error {
	var since *time.Time
	var paymentId *operator.Id
	if pause != nil {
		since = &pause.since
		if pause.paymentId != (operator.Id{}) {
			paymentId = &pause.paymentId
		}
	}
	return model.ComputeDirectUsdSetPause(self.env, ctx, account.stored(), paymentId, since)
}
