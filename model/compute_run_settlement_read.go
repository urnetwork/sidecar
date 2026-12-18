package model

import (
	"context"
	"fmt"

	operator "github.com/urnetwork/operator-core"
)

// Reads a candidate settlement for an identity independently bound to an authenticated network
// and the original persisted start. The caller must establish that identity before reading.
func readComputeRunSettlement(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings, expected computeRunSettlementIdentity) (computeRunSettlementObservation, error) {
	empty := computeRunSettlementObservation{}
	if settings == nil || !expected.valid() {
		return empty, fmt.Errorf("%w: incomplete expected direct settlement identity", ErrComputeOpArgs)
	}
	db, err := env.Db()
	if err != nil {
		return empty, err
	}
	var observation computeRunSettlementObservation
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		// The host can rerun the entire callback with a new snapshot.
		observation = empty
		op, outcome, err := readComputeRunSettlementOperation(ctx, tx, expected)
		if err != nil || op == nil {
			return err
		}
		if !op.StartTime.Equal(expected.startTime) {
			return fmt.Errorf("%w: the operation start differs from the admitted start", ErrComputeOpArgs)
		}
		booked, err := readComputeRunSettlementBooking(ctx, tx, expected, op)
		if err != nil {
			return err
		}
		observation, err = observeComputeRunSettlement(settings, expected, op, outcome, booked)
		return err
	}, operator.DbIsolationRepeatableRead, operator.DbReadOnly)
	if err != nil {
		return empty, err
	}
	return observation, nil
}

// Reads the operation with its original nullable JSON, without decoding it into a typed outcome.
func readComputeRunSettlementOperation(ctx context.Context, tx operator.DbTx, expected computeRunSettlementIdentity) (*ComputeOp, []byte, error) {
	rows, err := tx.Query(ctx, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = $1 AND network_id = $2`,
		expected.operationId, expected.networkId)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		// A booked charge cannot supply the original Direct identity on its own.
		return nil, nil, rows.Err()
	}
	op := &ComputeOp{}
	var state, kind int16
	var raw *string
	err = rows.Scan(
		&op.OpKey, &op.NetworkId, &op.Shard, &state, &kind, &op.SubjectRef, &op.Attempt, &op.SidecarId, &op.AgentId,
		&op.MemberId, &op.EnclaveId, &op.CatalogId, &op.CatalogVersion, &op.Provider, &op.PriceRead, &op.ProviderRef,
		&op.HoldNanoUsd, &op.ReserveNanoUsd, &op.CostliestNanoUsd, &op.StartTime, &raw, &op.ProjectionDropped, &op.BindingBudget,
	)
	if err != nil {
		return nil, nil, err
	}
	if rows.Next() {
		return nil, nil, fmt.Errorf("%w: more than one operation for the admitted key", ErrComputeOpArgs)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	op.State = ComputeOpState(state)
	op.Kind = ComputeChargeKind(kind)
	op.StartTime = op.StartTime.UTC()
	var outcome []byte
	if raw != nil {
		outcome = []byte(*raw)
	}
	return op, outcome, nil
}

// Reads only the charge with this operation's exact partition key and authenticated network.
func readComputeRunSettlementBooking(ctx context.Context, tx operator.DbTx, expected computeRunSettlementIdentity, op *ComputeOp) (*ComputeCharge, error) {
	rows, err := tx.Query(ctx, `SELECT `+computeChargeColumns+` FROM compute_charge WHERE charge_id = $1 AND network_id = $2 AND start_time = $3`,
		expected.operationId, expected.networkId, op.StartTime)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	charge := &ComputeCharge{}
	var kind int16
	var units string
	err = rows.Scan(
		&charge.ChargeId, &charge.NetworkId, &kind, &charge.SubjectRef, &charge.SidecarId, &charge.AgentId,
		&charge.MemberId, &charge.EnclaveId, &charge.CatalogId, &charge.Provider, &units, &charge.AmountNanoUsd,
		&charge.CostNanoUsd, &charge.AbsorbedNanoUsd, &charge.OverrunNanoUsd, &charge.StartTime, &charge.EndTime, &charge.SettleTime,
		&charge.DeclaredId, &charge.BindingBudget,
	)
	if err != nil {
		return nil, err
	}
	if rows.Next() {
		return nil, fmt.Errorf("%w: more than one charge for the admitted key", ErrComputeOpArgs)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	charge.Kind = ComputeChargeKind(kind)
	unitsJSON := []byte(units)
	if !validComputeRunSettlementUnitsEncoding(unitsJSON) {
		return nil, fmt.Errorf("%w: invalid booked direct settlement units encoding", ErrComputeOpArgs)
	}
	if charge.Units, err = ParseComputeUnits(unitsJSON); err != nil {
		return nil, fmt.Errorf("%w: invalid booked direct settlement units values", ErrComputeOpArgs)
	}
	return charge, nil
}
