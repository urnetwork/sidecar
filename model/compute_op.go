// compute_op's queries (DESIGN-COMPUTE §9.4, §9.7, D-BAL-13, D-BAL-14; BAL-M12-03): one row a billable operation, from
// before its liability arises until it is booked, keyed by its operation key, which is its charge's charge_id, and
// fixing its charge's start_time. Every move is conditional on the state before it, so a repeated receipt, report or
// interval changes nothing and one whose row is gone books nothing:
//
//	ComputeOpInsertOpen     an admission's row, open, before anything binds URnetwork to a provider for it
//	ComputeOpSettle         open to settled, with its outcome, a kind held at its worst case never past its hold and a
//	                        direct call charged whole, past its budget reservation where it runs over, nothing absorbed
//	                        (BAL-M12-21; Q-BAL-16 by the owner, QD-1678)
//	ComputeOpVoid           open to void: released at no charge
//	ComputeOpInsertSettled  a host egress hour's, a refund's or an adjustment's row, written already settled, its key
//	                        claiming its subject once
//	ComputeOpGet            one row as it stands
//	ComputeOpListOpen       the rows open past an age, oldest first, which compute_op_recover works through
//	ComputeOpCheck          what an admission checks of its row before it takes a hold
//
// compute_book.go moves settled rows to applied and deletes booked ones (BAL-M12-04). A row holds ids, amounts, units,
// codes and times, never a prompt, an output, a file or a query (R-BAL-6): the two strings it keeps are a catalog id,
// held to the settings' bound and to printable ASCII without spaces, and a TEE call's provider reference, held the
// same way and cleared once the row settles (compute-1).
//
// Each function takes the Env first (owner decision 594) and runs its own statements, a transaction where it reads
// before it writes; none is called inside another's transaction.

package model

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

var (
	// An operation's row the ledger cannot take: a field out of range or a string that is no id.
	ErrComputeOpArgs = errors.New("compute op: arguments refused")
	// No row of the key in the network: never admitted, or booked and deleted, or another network's.
	ErrComputeOpNotFound = errors.New("compute op: no row of this key")
)

// compute_op's columns, in the order computeOpScan reads them.
const computeOpColumns = `op_key, network_id, shard, state, kind, subject_ref, attempt, sidecar_id, agent_id, member_id,
	enclave_id, catalog_id, catalog_version, provider, price_read, provider_ref, hold_nano_usd, reserve_nano_usd,
	costliest_nano_usd, start_time, outcome::text, projection_dropped IS TRUE, binding_budget`

// One compute_op row from rows, in computeOpColumns' order.
func computeOpScan(rows operator.DbRows) (*ComputeOp, error) {
	op := &ComputeOp{}
	var shard, state, kind, provider int16
	var outcome *string
	err := rows.Scan(
		&op.OpKey, &op.NetworkId, &shard, &state, &kind, &op.SubjectRef, &op.Attempt, &op.SidecarId, &op.AgentId,
		&op.MemberId, &op.EnclaveId, &op.CatalogId, &op.CatalogVersion, &provider, &op.PriceRead, &op.ProviderRef,
		&op.HoldNanoUsd, &op.ReserveNanoUsd, &op.CostliestNanoUsd, &op.StartTime, &outcome, &op.ProjectionDropped, &op.BindingBudget,
	)
	if err != nil {
		return nil, err
	}
	op.Shard = shard
	op.State = ComputeOpState(state)
	op.Kind = ComputeChargeKind(kind)
	op.Provider = provider
	op.StartTime = op.StartTime.UTC()
	if outcome != nil {
		parsed, err := ParseComputeOpOutcome([]byte(*outcome))
		if err != nil {
			return nil, err
		}
		op.Outcome = parsed
	}
	return op, nil
}

// The rows a query selects, each scanned.
func computeOpQuery(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) ([]*ComputeOp, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ops := []*ComputeOp{}
	for rows.Next() {
		op, err := computeOpScan(rows)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	return ops, rows.Err()
}

// The one row a query selects, or ErrComputeOpNotFound.
func computeOpQueryOne(ctx context.Context, querier operator.DbQuerier, sql string, args ...any) (*ComputeOp, error) {
	ops, err := computeOpQuery(ctx, querier, sql, args...)
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, ErrComputeOpNotFound
	}
	return ops[0], nil
}

// Whether text may stand in a row's string column: printable ASCII without spaces, within bound. Such a string is an
// id, never words a person or a model wrote.
func computeOpTokenValid(text string, bound int) bool {
	if text == "" || bound < len(text) {
		return false
	}
	for i := 0; i < len(text); i += 1 {
		if text[i] <= ' ' || '~' < text[i] {
			return false
		}
	}
	return true
}

// Checks op as a row the ledger takes: a kind it writes, a provider code, amounts in range, strings that are ids. An
// admission checks its row before it takes a hold, so a row the ledger would refuse holds nothing.
func ComputeOpCheck(settings *ComputeLedgerSettings, op *ComputeOp) error {
	if !op.Kind.Written() {
		return fmt.Errorf("%w: kind %s is not written", ErrComputeOpArgs, op.Kind)
	}
	if op.Provider < 0 {
		return fmt.Errorf("%w: a negative provider code", ErrComputeOpArgs)
	}
	if op.HoldNanoUsd < 0 || op.ReserveNanoUsd < 0 || computeLuaMaxExactInteger < op.HoldNanoUsd || computeLuaMaxExactInteger < op.ReserveNanoUsd {
		return fmt.Errorf("%w: a hold or reservation out of range", ErrComputeOpArgs)
	}
	if costliest := op.CostliestNanoUsd; costliest != nil {
		// a direct call's reservation covers its declared model's worst case and passes no costliest worst case
		if op.Kind != ComputeChargeKindInference || computeLuaMaxExactInteger < *costliest || op.ReserveNanoUsd < op.HoldNanoUsd ||
			*costliest < op.ReserveNanoUsd {
			return fmt.Errorf("%w: a direct call's reservation lies between its hold and its costliest worst case", ErrComputeOpArgs)
		}
		if op.ProviderRef != nil {
			return fmt.Errorf("%w: a direct call keeps no provider reference, its nonce and hash staying in Redis", ErrComputeOpArgs)
		}
	}
	if op.CatalogId != nil && !computeOpTokenValid(*op.CatalogId, settings.CatalogIdMaxByteCount) {
		return fmt.Errorf("%w: the catalog id is no id within %d bytes", ErrComputeOpArgs, settings.CatalogIdMaxByteCount)
	}
	if op.ProviderRef != nil && !computeOpTokenValid(*op.ProviderRef, settings.ProviderRefMaxByteCount) {
		return fmt.Errorf("%w: the provider reference is no id within %d bytes", ErrComputeOpArgs, settings.ProviderRefMaxByteCount)
	}
	if op.StartTime.IsZero() {
		return fmt.Errorf("%w: no start time", ErrComputeOpArgs)
	}
	return nil
}

// The statement that inserts a row, skipping one whose key stands.
const computeOpInsertSql = `
	INSERT INTO compute_op (op_key, network_id, shard, state, kind, subject_ref, attempt, sidecar_id, agent_id, member_id,
		enclave_id, catalog_id, catalog_version, provider, price_read, provider_ref, hold_nano_usd, reserve_nano_usd,
		costliest_nano_usd, start_time, outcome, binding_budget)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21::jsonb, $22)
	ON CONFLICT (op_key) DO NOTHING
`

// The insert's args for op, its outcome as JSON or NULL.
func computeOpInsertArgs(settings *ComputeLedgerSettings, op *ComputeOp) ([]any, error) {
	var outcome *string
	if op.Outcome != nil {
		data, err := op.Outcome.Json()
		if err != nil {
			return nil, err
		}
		text := string(data)
		outcome = &text
	}
	return []any{
		op.OpKey, op.NetworkId, ComputeOpShard(settings, op.NetworkId), int16(op.State), int16(op.Kind), op.SubjectRef,
		op.Attempt, op.SidecarId, op.AgentId, op.MemberId, op.EnclaveId, op.CatalogId, op.CatalogVersion, op.Provider,
		op.PriceRead, op.ProviderRef, op.HoldNanoUsd, op.ReserveNanoUsd, op.CostliestNanoUsd, op.StartTime.UTC(), outcome, op.BindingBudget,
	}, nil
}

// Inserts op's row open (§9.7's handoff): what an admission commits before anything reaches a provider. A row of its
// key that already stands is left as it is: inserted is false and the row answered is that one, a derived key's
// first admission.
func ComputeOpInsertOpen(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, op *ComputeOp) (inserted bool, stands *ComputeOp, returnErr error) {
	if op.State != ComputeOpStateOpen || op.Outcome != nil {
		return false, nil, fmt.Errorf("%w: an admission's row is open, with no outcome", ErrComputeOpArgs)
	}
	if err := ComputeOpCheck(settings, op); err != nil {
		return false, nil, err
	}
	return computeOpInsert(env, ctx, settings, op)
}

// Inserts op's row already settled, with its outcome (§9.7): a host egress hour's, a refund's or an adjustment's. The
// key claims its subject once: a row of its key that stands is left as it is, inserted is false, and the row answered
// is the claim's. An outcome naming absorbed_nano_usd is refused, as a settlement's is: URnetwork absorbs nothing
// (QD-1678).
func ComputeOpInsertSettled(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, op *ComputeOp) (inserted bool, stands *ComputeOp, returnErr error) {
	if op.State != ComputeOpStateSettled || op.Outcome == nil {
		return false, nil, fmt.Errorf("%w: a row written settled carries its outcome", ErrComputeOpArgs)
	}
	if op.Outcome.AbsorbedNanoUsd != 0 {
		return false, nil, fmt.Errorf("%w: a settled write absorbs nothing (QD-1678)", ErrComputeOpArgs)
	}
	if op.Kind == ComputeChargeKindEnclaveHostEgress && computeLuaMaxExactInteger < op.Outcome.AmountNanoUsd {
		return false, nil, fmt.Errorf("%w: a host egress charge exceeds the projection's amount range", ErrComputeOpArgs)
	}
	if err := ComputeOpCheck(settings, op); err != nil {
		return false, nil, err
	}
	return computeOpInsert(env, ctx, settings, op)
}

// Claims a canceled interval that has no operation row or booked charge. If an operation stands, the caller
// can release its open row through ComputeOpVoid.
func ComputeOpInsertEnclaveVoid(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, op *ComputeOp) (bool, *ComputeOp, error) {
	if op.Kind != ComputeChargeKindEnclaveRun || op.State != ComputeOpStateVoid || op.Outcome != nil ||
		op.HoldNanoUsd != 0 || op.ReserveNanoUsd != 0 {
		return false, nil, fmt.Errorf("%w: a canceled interval starts with a void row and no reservation", ErrComputeOpArgs)
	}
	if err := ComputeOpCheck(settings, op); err != nil {
		return false, nil, err
	}
	return computeOpInsert(env, ctx, settings, op)
}

// The insert and, where the key stood, a read of the row that stands, in one transaction.
func computeOpInsert(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, op *ComputeOp) (bool, *ComputeOp, error) {
	enclaveClaim := (op.Kind == ComputeChargeKindEnclaveRun || op.Kind == ComputeChargeKindEnclaveHostEgress) &&
		(op.Outcome == nil || op.Outcome.AmountNanoUsd >= 0)
	var clock operator.Clock
	if enclaveClaim {
		var err error
		clock, err = env.Clock()
		if err != nil {
			return false, nil, err
		}
		if settings.ChargeRetention <= 0 || op.StartTime.Before(clock.Now().Add(-settings.ChargeRetention)) {
			return false, nil, fmt.Errorf("%w: an enclave claim is past charge retention", ErrComputeOpArgs)
		}
	}
	db, err := env.Db()
	if err != nil {
		return false, nil, err
	}
	args, err := computeOpInsertArgs(settings, op)
	if err != nil {
		return false, nil, err
	}
	inserted := false
	var stands *ComputeOp
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		inserted = false
		stands = nil
		if enclaveClaim {
			var err error
			stands, err = computeEnclaveOpClaimInTx(env, ctx, tx, op)
			if err != nil || stands != nil {
				return err
			}
			// A cancellation marker or booked charge may have aged out during this attempt.
			if settings.ChargeRetention <= 0 || op.StartTime.Before(clock.Now().Add(-settings.ChargeRetention)) {
				return fmt.Errorf("%w: an enclave claim is past charge retention", ErrComputeOpArgs)
			}
		}
		result, err := tx.Exec(ctx, computeOpInsertSql, args...)
		if err != nil {
			return err
		}
		if result.RowsAffected == 1 {
			if err := computeAgentOpenInTx(ctx, tx, op); err != nil {
				return err
			}
			inserted = true
			return nil
		}
		stands, err = computeOpQueryOne(ctx, tx, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = $1`, op.OpKey)
		if errors.Is(err, ErrComputeOpNotFound) {
			// deleted between the two statements: ask for a rerun, which inserts it
			return operator.ErrDbRerun
		}
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return false, nil, err
	}
	if stands != nil && stands.NetworkId != op.NetworkId {
		// a key is unique across networks, so another network's row is no claim of this one's
		return false, nil, fmt.Errorf("%w: the key names another network's operation", ErrComputeOpArgs)
	}
	if enclaveClaim && stands != nil &&
		!computeEnclaveOpMatches(stands, op) {
		return false, nil, fmt.Errorf("%w: the key names another enclave charge", ErrComputeOpArgs)
	}
	return inserted, stands, nil
}

// Checks the stable attribution of an enclave operation and its booked charge.
func computeEnclaveOpMatches(stands *ComputeOp, op *ComputeOp) bool {
	if stands.State == ComputeOpStateOpen {
		sameVersion := func(first, second *int64) bool {
			return first == nil && second == nil || first != nil && second != nil && *first == *second
		}
		if stands.CatalogId == nil || op.CatalogId == nil || *stands.CatalogId != *op.CatalogId ||
			!sameVersion(stands.CatalogVersion, op.CatalogVersion) || !sameVersion(stands.PriceRead, op.PriceRead) {
			return false
		}
	}
	return stands.Kind == op.Kind && stands.SubjectRef == op.SubjectRef && stands.Provider == op.Provider &&
		stands.EnclaveId != nil && op.EnclaveId != nil && *stands.EnclaveId == *op.EnclaveId && stands.StartTime.Equal(op.StartTime)
}

// The operation or its durable booked charge, under the same fence as the booker. Plain reads avoid reversing
// the booker's acquisition order of its operation row locks followed by the fence.
func computeEnclaveOpClaimInTx(env operator.Env, ctx context.Context, tx operator.DbTx, op *ComputeOp) (*ComputeOp, error) {
	if err := ComputeFenceInTx(env, ctx, tx, op.NetworkId); err != nil {
		return nil, err
	}
	stands, err := ComputeOpGetInTx(env, ctx, tx, op.NetworkId, op.OpKey)
	if !errors.Is(err, ErrComputeOpNotFound) {
		return stands, err
	}
	charge, err := ComputeChargeGetInTx(env, ctx, tx, &op.NetworkId, op.OpKey, op.StartTime)
	if charge == nil || err != nil {
		return nil, err
	}
	return &ComputeOp{
		OpKey:      charge.ChargeId,
		NetworkId:  charge.NetworkId,
		Kind:       charge.Kind,
		State:      ComputeOpStateApplied,
		SubjectRef: charge.SubjectRef,
		EnclaveId:  charge.EnclaveId,
		Provider:   charge.Provider,
		StartTime:  charge.StartTime,
		Outcome: &ComputeOpOutcome{
			Units: charge.Units, AmountNanoUsd: charge.AmountNanoUsd, CostNanoUsd: charge.CostNanoUsd,
			EndTime: charge.EndTime, SettleTime: charge.SettleTime,
		},
	}, nil
}

// Checks whether the interval already stands before a balance refusal triggers a possible stop.
func ComputeEnclaveOpClaim(env operator.Env, ctx context.Context, op *ComputeOp) (*ComputeOp, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var stands *ComputeOp
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		stands, err = computeEnclaveOpClaimInTx(env, ctx, tx, op)
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if stands != nil && !computeEnclaveOpMatches(stands, op) {
		return nil, fmt.Errorf("%w: the key names another enclave charge", ErrComputeOpArgs)
	}
	return stands, nil
}

// One row of the network, read without taking a row lock inside a caller's transaction.
func ComputeOpGetInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, opKey operator.Id) (*ComputeOp, error) {
	return computeOpQueryOne(ctx, tx, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = $1 AND network_id = $2`, opKey, networkId)
}

// One row as it stands, in its network.
func ComputeOpGet(env operator.Env, ctx context.Context, networkId operator.Id, opKey operator.Id) (*ComputeOp, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var op *ComputeOp
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		op, err = computeOpQueryOne(ctx, conn, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = $1 AND network_id = $2`, opKey, networkId)
		return err
	})
	return op, err
}

// Reads an operation's accounting state under the caller's network fence. Zero means the row is absent.
func ComputeOpStateInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId, opKey operator.Id) (ComputeOpState, error) {
	rows, err := tx.Query(ctx, `SELECT state FROM compute_op WHERE op_key = $1 AND network_id = $2`, opKey, networkId)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		return 0, rows.Err()
	}
	var stored int16
	if err := rows.Scan(&stored); err != nil {
		return 0, err
	}
	return ComputeOpState(stored), nil
}

// Whether a kind is held at its worst case and so never charged past its hold: every kind with a hold but a direct
// call's, which is charged the provider's whole charge, past its budget reservation where it runs over (§9.7,
// BAL-M12-21; Q-BAL-16 by the owner, QD-1678).
func ComputeOpHeldAtWorstCase(kind ComputeChargeKind, direct bool) bool {
	return !direct && (kind == ComputeChargeKindInference || kind == ComputeChargeKindWebSearch || kind == ComputeChargeKindEnclaveRun)
}

// What a settlement's move did.
type ComputeOpSettleResult struct {
	Overrun ComputeOverrunChange
	// The row moved from open to settled now.
	Moved bool
	// The row as it stands after the call: settled with the outcome committed now, or as it stood (settled, applied
	// or void) where it did not move.
	Op *ComputeOp
}

// Moves opKey's row from open to settled with outcome (§9.7, step 4): the outcome is committed to the row before the
// hold becomes an unsettled charge. A kind held at its worst case (ComputeOpHeldAtWorstCase) is never charged past its
// hold: a usage priced past its model's own worst case is no charge its network owes, cut to the hold, its cost kept
// for §10.7's reconciliation with the provider. A direct call is charged the provider's whole charge at the markup,
// past its budget reservation where it runs over (Q-BAL-16 by the owner, QD-1678): the network pays the overrun, past
// its budgets, and URnetwork absorbs nothing, so no outcome is committed with absorbed_nano_usd above zero and one that
// names it is refused. direct names the path the caller settles by, which must be the row's (a direct call's row
// carries its costliest worst case): a settlement that names another path changes nothing and is refused, so no direct
// call is cut at its hold. A row not open is left as it is and answered; no row answers ErrComputeOpNotFound, and
// nothing is booked for it.
func ComputeOpSettle(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, networkId operator.Id, opKey operator.Id, direct bool, outcome *ComputeOpOutcome) (*ComputeOpSettleResult, error) {
	if outcome.ServedId != "" && (!direct || !computeOpTokenValid(outcome.ServedId, settings.CatalogIdMaxByteCount)) {
		return nil, ErrComputeOpArgs
	}
	if !outcome.Units.Valid() || outcome.AmountNanoUsd < 0 || outcome.CostNanoUsd < 0 {
		return nil, fmt.Errorf("%w: a settlement's outcome is a charge, never a negative amount", ErrComputeOpArgs)
	}
	if outcome.AbsorbedNanoUsd != 0 {
		return nil, fmt.Errorf("%w: a settlement absorbs nothing (QD-1678)", ErrComputeOpArgs)
	}
	if computeLuaMaxExactInteger < outcome.AmountNanoUsd {
		return nil, fmt.Errorf("%w: the charge is out of range", ErrComputeOpArgs)
	}
	if outcome.EndTime.IsZero() || outcome.SettleTime.IsZero() {
		return nil, fmt.Errorf("%w: a settlement's outcome carries its end and settle times", ErrComputeOpArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	result := &ComputeOpSettleResult{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*result = ComputeOpSettleResult{}
		op, err := computeOpQueryOne(ctx, tx, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = $1 AND network_id = $2 FOR UPDATE`, opKey, networkId)
		if err != nil {
			return err
		}
		result.Op = op
		if direct != (op.CostliestNanoUsd != nil) {
			return fmt.Errorf("%w: a settlement by a path that is not its row's", ErrComputeOpArgs)
		}
		if op.State != ComputeOpStateOpen {
			return nil
		}
		committed := *outcome
		committed.EndTime = committed.EndTime.UTC()
		committed.SettleTime = committed.SettleTime.UTC()
		if ComputeOpHeldAtWorstCase(op.Kind, direct) && op.HoldNanoUsd < committed.AmountNanoUsd {
			committed.AmountNanoUsd = op.HoldNanoUsd
		}
		// a direct call's amount stands whole, its reservation's room the most its admission took, never a cap on its
		// charge (QD-1678)
		data, err := committed.Json()
		if err != nil {
			return err
		}
		update, err := tx.Exec(ctx, `
			UPDATE compute_op SET state = $3, outcome = $4::jsonb, provider_ref = NULL
			WHERE op_key = $1 AND network_id = $2 AND state = $5
		`, opKey, networkId, int16(ComputeOpStateSettled), string(data), int16(ComputeOpStateOpen))
		if err != nil {
			return err
		}
		if update.RowsAffected != 1 {
			return fmt.Errorf("compute op: the row locked for its settlement did not move")
		}
		settled := *op
		settled.State = ComputeOpStateSettled
		settled.ProviderRef = nil
		settled.Outcome = &committed
		if err := computeAgentFinishInTx(ctx, tx, &settled); err != nil {
			return err
		}
		result.Moved = true
		result.Op = &settled
		if overrun := ComputeOpOverrunNanoUsd(&settled); overrun > 0 {
			closed, err := computeOverrunClosed(ctx, tx, networkId)
			if err != nil || closed {
				return err
			}
			q, err := computeOverrunLock(ctx, tx, networkId, op.Provider)
			if err != nil {
				return err
			}
			result.Overrun = q.add(committed.SettleTime, overrun, settings.DirectMismatchWindow)
			return q.save(ctx, tx, networkId)
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// What a release's move did.
type ComputeOpVoidResult struct {
	// The row moved from open to void now.
	Moved bool
	// The row as it stands after the call.
	Op *ComputeOp
}

// Moves opKey's row from open to void, released at no charge (§9.7). A row not open is left as it is and answered, so
// a release after a settlement changes nothing; no row answers ErrComputeOpNotFound.
func ComputeOpVoid(env operator.Env, ctx context.Context, networkId operator.Id, opKey operator.Id) (*ComputeOpVoidResult, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	result := &ComputeOpVoidResult{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*result = ComputeOpVoidResult{}
		ops, err := computeOpQuery(ctx, tx, `
			UPDATE compute_op SET state = $3, provider_ref = NULL
			WHERE op_key = $1 AND network_id = $2 AND state = $4
			RETURNING `+computeOpColumns,
			opKey, networkId, int16(ComputeOpStateVoid), int16(ComputeOpStateOpen))
		if err != nil {
			return err
		}
		if len(ops) == 1 {
			result.Moved = true
			result.Op = ops[0]
			return computeAgentFinishInTx(ctx, tx, ops[0])
		}
		result.Op, err = computeOpQueryOne(ctx, tx, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = $1 AND network_id = $2`, opKey, networkId)
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Every network's rows open since before before, oldest first, at most limit: what compute_op_recover works through.
func ComputeOpListOpen(env operator.Env, ctx context.Context, before time.Time, limit int) ([]*ComputeOp, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: a positive limit", ErrComputeOpArgs)
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var ops []*ComputeOp
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		ops, err = computeOpQuery(ctx, conn, `
			SELECT `+computeOpColumns+` FROM compute_op
			WHERE state = $1 AND start_time < $2
			ORDER BY start_time, op_key
			LIMIT $3
		`, int16(ComputeOpStateOpen), before.UTC(), limit)
		return err
	})
	return ops, err
}

// The ids a row names, for its budgets' counters and a script's keys: its sidecar, agent, member, enclave and network.
func (self *ComputeOp) SubjectIds() []operator.Id {
	subjectIds := []operator.Id{self.SidecarId, self.NetworkId}
	for _, id := range []*operator.Id{self.AgentId, self.MemberId, self.EnclaveId} {
		if id != nil {
			subjectIds = append(subjectIds, *id)
		}
	}
	return subjectIds
}
