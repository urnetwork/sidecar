// The prepaid account and request rows in GAMMA's part of MG-C2 (QD-1793). Admission, settlement, release and
// observation serialize on the provider's account row. Numbers are in the account's own unit.

package model

import (
	"context"
	"errors"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

var (
	ErrComputeUsdcInput              = errors.New("compute usdc: invalid account, unit or request")
	ErrComputeUsdcRequestReserved    = errors.New("compute usdc: the request is reserved already")
	ErrComputeUsdcRequestNotReserved = errors.New("compute usdc: no reservation stands for the request")
	ErrComputeUsdcNetworkShare       = errors.New("compute usdc: the network's open reservations fill its share of the account")
)

// The provider's fixed code and the deployment's opaque account and unit identifiers.
type ComputeUsdcAccountRef struct {
	Provider  int16
	AccountId string
	UnitId    string
}

// Whether each part of the account identity is named.
func (self ComputeUsdcAccountRef) valid() bool {
	return self.Provider > 0 && strings.TrimSpace(self.AccountId) != "" && strings.TrimSpace(self.UnitId) != ""
}

// An authoritative balance read in the account's units.
type ComputeUsdcBalance struct {
	Units    int64
	ReadTime time.Time
}

// A locked account's newest balance and exposure. Balance is nil until an observation arrives.
type ComputeUsdcAccountState struct {
	Balance          *ComputeUsdcBalance
	HeldUnits        int64
	UnreflectedUnits int64
}

// The expected charge in the account's unit, with the provider's billing identity for that request.
type ComputeUsdcCharge struct {
	Account           ComputeUsdcAccountRef
	RequestId         operator.Id
	BillingScope      string
	ProviderRequestId string
	Units             int64
}

// The stored request states.
const (
	computeUsdcHeld     int16 = 1
	computeUsdcServed   int16 = 2
	computeUsdcReleased int16 = 3
)

// Scans one row of a query whose keys identify at most one row. A missing row returns false.
func computeUsdcQueryOne(ctx context.Context, tx operator.DbTx, dest []any, sql string, args ...any) (bool, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	if err := rows.Scan(dest...); err != nil {
		return false, err
	}
	rows.Close()
	return true, rows.Err()
}

// Locks the account by provider and account id. An unexpected unit refuses every write on that account.
func computeUsdcAccountForUpdate(ctx context.Context, tx operator.DbTx, account ComputeUsdcAccountRef) (*ComputeUsdcAccountState, error) {
	var unitId string
	var balanceUnits *int64
	var readTime *time.Time
	state := &ComputeUsdcAccountState{}
	found, err := computeUsdcQueryOne(ctx, tx, []any{&unitId, &balanceUnits, &readTime, &state.HeldUnits, &state.UnreflectedUnits}, `
		SELECT unit_id, balance_units, balance_read_time, held_units, unreflected_units
		FROM compute_usdc_account
		WHERE provider = $1 AND account_id = $2
		FOR UPDATE
	`, account.Provider, account.AccountId)
	if err != nil || !found {
		return nil, err
	}
	if unitId != account.UnitId {
		return nil, ErrComputeUsdcInput
	}
	if readTime != nil {
		state.Balance = &ComputeUsdcBalance{Units: *balanceUnits, ReadTime: readTime.UTC()}
	}
	return state, nil
}

// Runs an operation under its account's row lock. A reservation or observation may create the row if it is absent.
// Read committed lets a lock waiter see the last committed balance and exposure before it runs its own check.
func computeUsdcAccountTx(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, create bool,
	run func(operator.DbTx, *ComputeUsdcAccountState) error) error {
	if env == nil || !account.valid() {
		return ErrComputeUsdcInput
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		state, err := computeUsdcAccountForUpdate(ctx, tx, account)
		if err != nil {
			return err
		}
		if state == nil && create {
			if _, err := tx.Exec(ctx, `
				INSERT INTO compute_usdc_account (provider, account_id, unit_id) VALUES ($1, $2, $3)
				ON CONFLICT (provider, account_id) DO NOTHING
			`, account.Provider, account.AccountId, account.UnitId); err != nil {
				return err
			}
			state, err = computeUsdcAccountForUpdate(ctx, tx, account)
			if err != nil {
				return err
			}
		}
		if state == nil {
			return ErrComputeUsdcRequestNotReserved
		}
		return run(tx, state)
	}, operator.DbIsolationReadCommitted)
}

// Adjusts the locked account's exposure. The row's constraints make invalid totals roll back with the request.
func computeUsdcMoveExposure(ctx context.Context, tx operator.DbTx, account ComputeUsdcAccountRef, heldDelta int64, unreflectedDelta int64) error {
	_, err := tx.Exec(ctx, `
		UPDATE compute_usdc_account SET held_units = held_units + $4, unreflected_units = unreflected_units + $5
		WHERE provider = $1 AND account_id = $2 AND unit_id = $3
	`, account.Provider, account.AccountId, account.UnitId, heldDelta, unreflectedDelta)
	return err
}

// The most one network's open reservations on an account may come to, in the account's unit (owner decision 1266).
type ComputeUsdcNetworkShare struct {
	NetworkId operator.Id
	OpenUnits int64
}

// Whether the share names its network and a bound.
func (self *ComputeUsdcNetworkShare) valid() bool {
	return self.NetworkId != (operator.Id{}) && self.OpenUnits > 0
}

// Whether units more would take the network's open reservations past its share. A network with none open always gets
// one, whatever it costs. A reservation is its network's by the operation it was made under.
func (self *ComputeUsdcNetworkShare) full(ctx context.Context, tx operator.DbTx, account ComputeUsdcAccountRef, units int64) (bool, error) {
	var openUnits int64
	// the state is written out, computeUsdcHeld, so that every plan can take compute_usdc_request_held
	if _, err := computeUsdcQueryOne(ctx, tx, []any{&openUnits}, `
		SELECT coalesce(sum(request.held_units), 0)::bigint
		FROM compute_usdc_request AS request
		JOIN compute_op AS op ON op.op_key = request.request_id
		WHERE request.state = 1 AND op.network_id = $4
			AND request.provider = $1 AND request.account_id = $2 AND request.unit_id = $3
	`, account.Provider, account.AccountId, account.UnitId, self.NetworkId); err != nil {
		return false, err
	}
	return 0 < openUnits && self.OpenUnits-openUnits < units, nil
}

// Whether share leaves no room for units more on account now. It reserves nothing: only ComputeUsdcReserveWithin,
// which asks again under the account's lock, decides.
func ComputeUsdcNetworkFull(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, share *ComputeUsdcNetworkShare,
	units int64) (bool, error) {
	if env == nil || !account.valid() || share == nil || !share.valid() || units <= 0 {
		return false, ErrComputeUsdcInput
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	var full bool
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		full, err = share.full(ctx, tx, account, units)
		return err
	}, operator.DbIsolationReadCommitted)
	return full, err
}

// Checks the locked balance and exposure before putting a hold under requestId. The database may retry the
// transaction, so check must keep its effects inside the callback.
func ComputeUsdcReserve(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, requestId operator.Id,
	units int64, now time.Time, check func(ComputeUsdcAccountState) error) error {
	return ComputeUsdcReserveWithin(env, ctx, account, requestId, units, now, nil, check)
}

// ComputeUsdcReserve within share, nil for no share: ErrComputeUsdcNetworkShare where the network's open reservations
// leave no room for units more. Reservations on an account go one after the other, so two of one network at once never
// both take its last room.
func ComputeUsdcReserveWithin(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, requestId operator.Id,
	units int64, now time.Time, share *ComputeUsdcNetworkShare, check func(ComputeUsdcAccountState) error) error {
	if requestId == (operator.Id{}) || units <= 0 || now.IsZero() || check == nil || (share != nil && !share.valid()) {
		return ErrComputeUsdcInput
	}
	return computeUsdcAccountTx(env, ctx, account, true, func(tx operator.DbTx, state *ComputeUsdcAccountState) error {
		var existingId operator.Id
		found, err := computeUsdcQueryOne(ctx, tx, []any{&existingId}, `
			SELECT request_id FROM compute_usdc_request WHERE request_id = $1
		`, requestId)
		if err != nil {
			return err
		}
		if found {
			return ErrComputeUsdcRequestReserved
		}
		if err := check(*state); err != nil {
			return err
		}
		if share != nil {
			full, err := share.full(ctx, tx, account, units)
			if err != nil {
				return err
			}
			if full {
				return ErrComputeUsdcNetworkShare
			}
		}
		inserted, err := tx.Exec(ctx, `
			INSERT INTO compute_usdc_request (request_id, provider, account_id, unit_id, held_units, state, reserve_time)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (request_id) DO NOTHING
		`, requestId, account.Provider, account.AccountId, account.UnitId, units, computeUsdcHeld, now.UTC())
		if err != nil {
			return err
		}
		if inserted.RowsAffected == 0 {
			// Another account could have reserved the same request id since the read.
			return ErrComputeUsdcRequestReserved
		}
		return computeUsdcMoveExposure(ctx, tx, account, units, 0)
	})
}

// Compares a settled replay with its durable charge. For a fresh charge, reconcile uses the transaction's billing
// lookup and its acceptance replaces the hold with served units once. Reconcile may run on a transaction retry.
func ComputeUsdcSettle(env operator.Env, ctx context.Context, charge ComputeUsdcCharge, now time.Time,
	reconcile func(billingRequest func(scope string, providerRequestId string) (operator.Id, error)) bool) (matched bool, replayed bool, err error) {
	if now.IsZero() || reconcile == nil {
		return false, false, ErrComputeUsdcInput
	}
	account := charge.Account
	err = computeUsdcAccountTx(env, ctx, account, false, func(tx operator.DbTx, _ *ComputeUsdcAccountState) error {
		matched = false
		replayed = false
		var state int16
		var heldUnits, servedUnits int64
		var scope, providerRequestId string
		found, err := computeUsdcQueryOne(ctx, tx, []any{&state, &heldUnits, &servedUnits, &scope, &providerRequestId}, `
			SELECT state, held_units, served_units, coalesce(billing_scope, ''), coalesce(provider_request_id, '')
			FROM compute_usdc_request
			WHERE request_id = $1 AND provider = $2 AND account_id = $3 AND unit_id = $4
		`, charge.RequestId, account.Provider, account.AccountId, account.UnitId)
		if err != nil {
			return err
		}
		if found && state == computeUsdcServed {
			replayed = true
			matched = servedUnits == charge.Units && scope == charge.BillingScope && providerRequestId == charge.ProviderRequestId
			return nil
		}
		var lookupErr error
		accepted := reconcile(func(scope string, providerRequestId string) (operator.Id, error) {
			var requestId operator.Id
			if lookupErr == nil {
				_, lookupErr = computeUsdcQueryOne(ctx, tx, []any{&requestId}, `
					SELECT request_id FROM compute_usdc_request
					WHERE provider = $1 AND account_id = $2 AND billing_scope = $3 AND provider_request_id = $4
				`, account.Provider, account.AccountId, scope, providerRequestId)
			}
			return requestId, lookupErr
		})
		if lookupErr != nil || !accepted {
			return lookupErr
		}
		if charge.RequestId == (operator.Id{}) || charge.Units < 0 ||
			strings.TrimSpace(charge.BillingScope) == "" || strings.TrimSpace(charge.ProviderRequestId) == "" {
			return ErrComputeUsdcInput
		}
		if !found || state == computeUsdcReleased {
			return ErrComputeUsdcRequestNotReserved
		}
		if heldUnits < charge.Units {
			return nil
		}
		updated, err := tx.Exec(ctx, `
			UPDATE compute_usdc_request AS request
			SET state = $2, served_units = $3, settle_time = $4, billing_scope = $5, provider_request_id = $6
			WHERE request.request_id = $1 AND NOT EXISTS (
				SELECT 1 FROM compute_usdc_request AS claimed
				WHERE claimed.provider = request.provider AND claimed.account_id = request.account_id
					AND claimed.billing_scope = $5 AND claimed.provider_request_id = $6
			)
		`, charge.RequestId, computeUsdcServed, charge.Units, now.UTC(), charge.BillingScope, charge.ProviderRequestId)
		if err != nil || updated.RowsAffected == 0 {
			return err
		}
		if err := computeUsdcMoveExposure(ctx, tx, account, -heldUnits, charge.Units); err != nil {
			return err
		}
		matched = true
		return nil
	})
	if err != nil {
		return false, false, err
	}
	return matched, replayed, nil
}

// What requestId holds open on account, and what the account has spent since the instant since: every hold still open,
// requestId's with it, and what was served and settled from then on. A hold opened earlier counts whole, so a day's
// spend never reads as less than it is. ErrComputeUsdcRequestNotReserved where no hold of requestId is open.
func ComputeUsdcSpend(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, requestId operator.Id, since time.Time) (heldUnits int64, spentUnits int64, err error) {
	if env == nil || !account.valid() || requestId == (operator.Id{}) || since.IsZero() {
		return 0, 0, ErrComputeUsdcInput
	}
	db, err := env.Db()
	if err != nil {
		return 0, 0, err
	}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		found, err := computeUsdcQueryOne(ctx, tx, []any{&heldUnits, &spentUnits}, `
			SELECT request.held_units, account.held_units + coalesce((
				SELECT sum(settled.served_units) FROM compute_usdc_request AS settled
				WHERE settled.settle_time >= $5 AND settled.provider = $1 AND settled.account_id = $2 AND settled.unit_id = $3
			), 0)::bigint
			FROM compute_usdc_request AS request
			JOIN compute_usdc_account AS account USING (provider, account_id, unit_id)
			WHERE request.request_id = $4 AND request.state = $6 AND provider = $1 AND account_id = $2 AND unit_id = $3
		`, account.Provider, account.AccountId, account.UnitId, requestId, since.UTC(), computeUsdcHeld)
		if err == nil && !found {
			return ErrComputeUsdcRequestNotReserved
		}
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return 0, 0, err
	}
	return heldUnits, spentUnits, nil
}

// Frees an open hold and keeps its released request id for duplicate detection.
func ComputeUsdcRelease(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, requestId operator.Id, now time.Time) error {
	if requestId == (operator.Id{}) || now.IsZero() {
		return ErrComputeUsdcInput
	}
	return computeUsdcAccountTx(env, ctx, account, false, func(tx operator.DbTx, _ *ComputeUsdcAccountState) error {
		var heldUnits int64
		found, err := computeUsdcQueryOne(ctx, tx, []any{&heldUnits}, `
			UPDATE compute_usdc_request SET state = $5, settle_time = $7
			WHERE request_id = $1 AND provider = $2 AND account_id = $3 AND unit_id = $4 AND state = $6
			RETURNING held_units
		`, requestId, account.Provider, account.AccountId, account.UnitId, computeUsdcReleased, computeUsdcHeld, now.UTC())
		if err != nil {
			return err
		}
		if !found {
			return ErrComputeUsdcRequestNotReserved
		}
		return computeUsdcMoveExposure(ctx, tx, account, -heldUnits, 0)
	})
}

// Deletes at most maxRowCount request rows, oldest first, whose settlement or release is older than before:
// compute-1's ttl, 90 days after settlement or release, as charge rows are kept (QD-1793), so the caller passes its
// ledger settings' ChargeRetention before now. A served request no balance has reflected yet stays whatever its age:
// its cost is still in its account's exposure, and its row is what a later balance takes that cost out by. An open
// hold stays too. Neither kind of row deleted counts in an account's exposure, so no account row is locked or
// changed. Answers the rows deleted. No job runs it yet (see the track's report).
func ComputeUsdcRequestPrune(env operator.Env, ctx context.Context, before time.Time, maxRowCount int) (int64, error) {
	if env == nil || before.IsZero() || maxRowCount <= 0 {
		return 0, ErrComputeUsdcInput
	}
	db, err := env.Db()
	if err != nil {
		return 0, err
	}
	var deleted int64
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		result, err := tx.Exec(ctx, `
			DELETE FROM compute_usdc_request
			WHERE request_id IN (
				SELECT request_id FROM compute_usdc_request
				WHERE state <> $2 AND settle_time < $1 AND (state = $3 OR reflected_time IS NOT NULL)
				ORDER BY settle_time
				LIMIT $4
			)
		`, before.UTC(), computeUsdcHeld, computeUsdcReleased, maxRowCount)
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

// Records the newest balance and marks served requests reflected once. An earlier observation can confirm that a
// cost was already reflected, while the newest balance remains standing.
func ComputeUsdcObserveBalance(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, balance ComputeUsdcBalance,
	reflectedRequestIds []operator.Id) error {
	if balance.Units < 0 || balance.ReadTime.IsZero() {
		return ErrComputeUsdcInput
	}
	return computeUsdcAccountTx(env, ctx, account, true, func(tx operator.DbTx, _ *ComputeUsdcAccountState) error {
		_, err := tx.Exec(ctx, `
			WITH reflected AS (
				UPDATE compute_usdc_request SET reflected_time = $5
				WHERE provider = $1 AND account_id = $2 AND unit_id = $3 AND state = $6
					AND reflected_time IS NULL AND request_id = ANY($7::uuid[])
				RETURNING served_units
			), exposure AS (
				SELECT coalesce(sum(served_units), 0)::bigint AS reflected_units FROM reflected
			)
			UPDATE compute_usdc_account
			SET balance_units = CASE WHEN balance_read_time IS NULL OR balance_read_time < $5 THEN $4 ELSE balance_units END,
				balance_read_time = greatest(balance_read_time, $5),
				unreflected_units = unreflected_units - exposure.reflected_units
			FROM exposure
			WHERE provider = $1 AND account_id = $2 AND unit_id = $3
				AND (balance_read_time IS NULL OR balance_read_time < $5 OR exposure.reflected_units > 0)
		`, account.Provider, account.AccountId, account.UnitId, balance.Units, balance.ReadTime.UTC(), computeUsdcServed,
			computeIdTexts(reflectedRequestIds))
		return err
	})
}

// The account's newest balance, nil before its first read. ErrComputeUsdcInput where the account has another unit.
func ComputeUsdcNewestBalance(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef) (*ComputeUsdcBalance, error) {
	if env == nil || !account.valid() {
		return nil, ErrComputeUsdcInput
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var balance *ComputeUsdcBalance
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		balance = nil
		var unitId string
		var units *int64
		var readTime *time.Time
		found, err := computeUsdcQueryOne(ctx, tx, []any{&unitId, &units, &readTime}, `
			SELECT unit_id, balance_units, balance_read_time FROM compute_usdc_account WHERE provider = $1 AND account_id = $2
		`, account.Provider, account.AccountId)
		if err != nil || !found {
			return err
		}
		if unitId != account.UnitId {
			return ErrComputeUsdcInput
		}
		if units != nil && readTime != nil {
			balance = &ComputeUsdcBalance{Units: *units, ReadTime: readTime.UTC()}
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return balance, nil
}

// The requests of account settled before before whose cost no balance has taken in yet, oldest first, at most
// maxRowCount.
func ComputeUsdcUnreflected(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, before time.Time, maxRowCount int) ([]operator.Id, error) {
	if env == nil || !account.valid() || before.IsZero() || maxRowCount <= 0 {
		return nil, ErrComputeUsdcInput
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var requestIds []operator.Id
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		requestIds = nil
		rows, err := tx.Query(ctx, `
			SELECT request_id FROM compute_usdc_request
			WHERE state = $4 AND reflected_time IS NULL AND provider = $1 AND account_id = $2 AND unit_id = $3 AND settle_time < $5
			ORDER BY settle_time, request_id
			LIMIT $6
		`, account.Provider, account.AccountId, account.UnitId, computeUsdcServed, before.UTC(), maxRowCount)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var requestId operator.Id
			if err := rows.Scan(&requestId); err != nil {
				return err
			}
			requestIds = append(requestIds, requestId)
		}
		return rows.Err()
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return requestIds, nil
}

// The original reserve and current disposition read from the primary. A served or absent row
// cannot prove that a release succeeded (QD-1966).
func ComputeUsdcReservation(env operator.Env, ctx context.Context, account ComputeUsdcAccountRef, requestId operator.Id) (int64, bool, error) {
	var units int64
	var state int16
	err := computeUsdcAccountTx(env, ctx, account, false, func(tx operator.DbTx, _ *ComputeUsdcAccountState) error {
		found, err := computeUsdcQueryOne(ctx, tx, []any{&units, &state}, `
            SELECT held_units, state FROM compute_usdc_request
            WHERE request_id = $1 AND provider = $2 AND account_id = $3 AND unit_id = $4
        `, requestId, account.Provider, account.AccountId, account.UnitId)
		if err != nil {
			return err
		}
		if !found || (state != computeUsdcHeld && state != computeUsdcReleased) {
			return ErrComputeUsdcRequestNotReserved
		}
		return nil
	})
	return units, state == computeUsdcReleased, err
}
