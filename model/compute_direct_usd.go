// The directly paid provider's account (QD-1797). Every change is serialized
// on (provider, account_id) before examining a request. Only the opaque request
// id crosses the customer and treasury ledgers. Amounts are always nano-USD.
package model

import (
	"context"
	"errors"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Admission and reconciliation need to distinguish duplicates from storage errors.
var (
	ErrComputeDirectUsdInput          = errors.New("compute direct usd: invalid account, request or amount")
	ErrComputeDirectUsdRequestHeld    = errors.New("compute direct usd: request already held")
	ErrComputeDirectUsdRequestNotHeld = errors.New("compute direct usd: no open hold")
	ErrComputeDirectUsdRequestSettled = errors.New("compute direct usd: different settled amount")
)

// A single provider account, separate from the fallback USDC rail.
type ComputeDirectUsdAccountRef struct {
	Provider  int16
	AccountId string
}

// The committed account state a hold examines under lock. A pause can have no
// payment id when the payment history could not be read.
type ComputeDirectUsdState struct {
	BalanceNanoUsd     *int64
	BalanceReadTime    *time.Time
	HeldNanoUsd        int64
	UnreflectedNanoUsd int64
	PausePaymentId     *operator.Id
	PauseTime          *time.Time
}

// The account lock serializes the capacity check and the debit, including the
// first observation or pause. Only a balance read or pause creates an account.
func (self ComputeDirectUsdAccountRef) locked(env operator.Env, ctx context.Context, create bool, run func(operator.DbTx, *ComputeDirectUsdState) error) error {
	if env == nil || self.Provider <= 0 || strings.TrimSpace(self.AccountId) == "" {
		return ErrComputeDirectUsdInput
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		if create {
			if _, err := tx.Exec(ctx, `
				INSERT INTO compute_direct_usd_account (provider,account_id) VALUES ($1,$2)
				ON CONFLICT (provider,account_id) DO NOTHING
			`, self.Provider, self.AccountId); err != nil {
				return err
			}
		}
		state := &ComputeDirectUsdState{}
		found, err := computeUsdcQueryOne(ctx, tx, []any{&state.BalanceNanoUsd, &state.BalanceReadTime, &state.HeldNanoUsd,
			&state.UnreflectedNanoUsd, &state.PausePaymentId, &state.PauseTime}, `
			SELECT balance_nano_usd,balance_read_time,held_nano_usd,unreflected_nano_usd,pause_payment_id,pause_time
			FROM compute_direct_usd_account WHERE provider=$1 AND account_id=$2 FOR UPDATE
		`, self.Provider, self.AccountId)
		if err != nil {
			return err
		}
		if !found {
			return ErrComputeDirectUsdRequestNotHeld
		}
		return run(tx, state)
	}, operator.DbIsolationReadCommitted)
}

// Reserve once. A duplicate, stale or unavailable balance, pause or refusal rolls back
// both the claim and any exposure change. The check may run again on a database retry.
func ComputeDirectUsdHold(env operator.Env, ctx context.Context, account ComputeDirectUsdAccountRef, requestId operator.Id,
	amount int64, now func() time.Time, check func(*ComputeDirectUsdState, time.Time) error) error {
	if requestId == (operator.Id{}) || amount <= 0 || now == nil || check == nil {
		return ErrComputeDirectUsdInput
	}
	return account.locked(env, ctx, false, func(tx operator.DbTx, state *ComputeDirectUsdState) error {
		at := now().UTC()
		if at.IsZero() {
			return ErrComputeDirectUsdInput
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO compute_direct_usd_request (request_id,provider,account_id,held_nano_usd,state,hold_time)
			VALUES ($1,$2,$3,$4,1,$5) ON CONFLICT (request_id) DO NOTHING
		`, requestId, account.Provider, account.AccountId, amount, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected != 1 {
			return ErrComputeDirectUsdRequestHeld
		}
		if err := check(state, at); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE compute_direct_usd_account SET held_nano_usd=held_nano_usd+$3 WHERE provider=$1 AND account_id=$2
		`, account.Provider, account.AccountId, amount)
		return err
	})
}

// Finish once at the exact served cost. A nil cost is a release. A paid call
// can never be released, even after its cost has appeared in a later balance.
func ComputeDirectUsdFinish(env operator.Env, ctx context.Context, account ComputeDirectUsdAccountRef, requestId operator.Id,
	servedNanoUsd *int64, at time.Time) error {
	if requestId == (operator.Id{}) || at.IsZero() || servedNanoUsd != nil && *servedNanoUsd < 0 {
		return ErrComputeDirectUsdInput
	}
	return account.locked(env, ctx, false, func(tx operator.DbTx, _ *ComputeDirectUsdState) error {
		var state int16
		var held, served int64
		found, err := computeUsdcQueryOne(ctx, tx, []any{&state, &held, &served}, `
			SELECT state,held_nano_usd,served_nano_usd FROM compute_direct_usd_request
			WHERE provider=$1 AND account_id=$2 AND request_id=$3 FOR UPDATE
		`, account.Provider, account.AccountId, requestId)
		if err != nil {
			return err
		}
		if found && state == 2 && servedNanoUsd != nil {
			if served == *servedNanoUsd {
				return nil
			}
			return ErrComputeDirectUsdRequestSettled
		}
		if !found || state != 1 {
			return ErrComputeDirectUsdRequestNotHeld
		}
		state = 3
		if servedNanoUsd != nil {
			state, served = 2, *servedNanoUsd
		}
		if _, err := tx.Exec(ctx, `
			UPDATE compute_direct_usd_request SET state=$2,served_nano_usd=$3,settle_time=$4 WHERE request_id=$1
		`, requestId, state, served, at.UTC()); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE compute_direct_usd_account SET held_nano_usd=held_nano_usd-$3,
				unreflected_nano_usd=unreflected_nano_usd+$4 WHERE provider=$1 AND account_id=$2
		`, account.Provider, account.AccountId, held, served)
		return err
	})
}

// Keep the latest observation. The strict cutoff keeps every call on the
// boundary in exposure. Rows reflected once cannot reduce exposure again.
func ComputeDirectUsdObserve(env operator.Env, ctx context.Context, account ComputeDirectUsdAccountRef,
	balance int64, readTime, reflectedBefore time.Time) error {
	if balance < 0 || readTime.IsZero() || reflectedBefore.IsZero() || reflectedBefore.After(readTime) {
		return ErrComputeDirectUsdInput
	}
	return account.locked(env, ctx, true, func(tx operator.DbTx, state *ComputeDirectUsdState) error {
		if state.BalanceReadTime != nil && !state.BalanceReadTime.Before(readTime.Truncate(time.Microsecond)) {
			return nil
		}
		_, err := tx.Exec(ctx, `
			WITH reflected AS (
				UPDATE compute_direct_usd_request SET reflected_time=$4
				WHERE provider=$1 AND account_id=$2 AND state=2 AND reflected_time IS NULL AND settle_time<$5
				RETURNING served_nano_usd
			)
			UPDATE compute_direct_usd_account SET balance_nano_usd=$3,balance_read_time=$4,
				unreflected_nano_usd=unreflected_nano_usd-(SELECT COALESCE(SUM(served_nano_usd),0) FROM reflected)
			WHERE provider=$1 AND account_id=$2
		`, account.Provider, account.AccountId, balance, readTime.UTC(), reflectedBefore.UTC())
		return err
	})
}

// A missing since clears the pause. A pause without a payment id records an
// incomplete history read, which blocks new calls just like a late transfer.
func ComputeDirectUsdSetPause(env operator.Env, ctx context.Context, account ComputeDirectUsdAccountRef, paymentId *operator.Id, since *time.Time) error {
	if since != nil && since.IsZero() || paymentId != nil && (since == nil || *paymentId == (operator.Id{})) {
		return ErrComputeDirectUsdInput
	}
	return account.locked(env, ctx, true, func(tx operator.DbTx, _ *ComputeDirectUsdState) error {
		_, err := tx.Exec(ctx, `
			UPDATE compute_direct_usd_account SET pause_payment_id=$3,pause_time=$4 WHERE provider=$1 AND account_id=$2
		`, account.Provider, account.AccountId, paymentId, since)
		return err
	})
}

// Delete a bounded batch of terminal receipts past compute-1's retention.
// A hold or a cost still needed to account for exposure must survive pruning.
func ComputeDirectUsdPrune(env operator.Env, ctx context.Context, before time.Time, maxRowCount int) (int64, error) {
	if env == nil || before.IsZero() || maxRowCount <= 0 {
		return 0, ErrComputeDirectUsdInput
	}
	db, err := env.Db()
	if err != nil {
		return 0, err
	}
	var deleted int64
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		result, err := tx.Exec(ctx, `
			DELETE FROM compute_direct_usd_request WHERE request_id IN (
				SELECT request_id FROM compute_direct_usd_request
				WHERE settle_time<$1 AND (state=3 OR reflected_time IS NOT NULL)
				ORDER BY settle_time,request_id LIMIT $2
			)
		`, before.UTC(), maxRowCount)
		if err != nil {
			return err
		}
		deleted = result.RowsAffected
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return 0, err
	}
	return deleted, nil
}
