package model

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Whether the first running slot has its reservation, has finished, or needs a retry. Held carries no finding
// about the network's balance.
type ComputeFirstIntervalTransferState string

const (
	ComputeFirstIntervalTransferred ComputeFirstIntervalTransferState = "transferred"
	ComputeFirstIntervalFinished    ComputeFirstIntervalTransferState = "finished"
	ComputeFirstIntervalHeld        ComputeFirstIntervalTransferState = "held"
)

// The destination's durable and projected state.
type ComputeFirstIntervalTransferResult struct {
	State       ComputeFirstIntervalTransferState
	HoldNanoUsd int64
}

var errComputeFirstIntervalHeld = errors.New("compute op: first interval transfer held")

type computeIntervalClaim struct {
	op     *ComputeOp
	booked *ComputeCharge
}

func (self computeIntervalClaim) state() ComputeOpState {
	if self.op != nil {
		return self.op.State
	}
	if self.booked != nil {
		return ComputeOpStateApplied
	}
	return 0
}

func readComputeIntervalClaim(env operator.Env, ctx context.Context, tx operator.DbTx, networkId, key operator.Id, start time.Time) (computeIntervalClaim, error) {
	op, err := ComputeOpGetInTx(env, ctx, tx, networkId, key)
	if !errors.Is(err, ErrComputeOpNotFound) {
		return computeIntervalClaim{op: op}, err
	}
	booked, err := ComputeChargeGetInTx(env, ctx, tx, &networkId, key, start)
	return computeIntervalClaim{booked: booked}, err
}

func computeTransferEqual[T comparable](a, b *T) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func computeIntervalTransferAttribution(op, expected *ComputeOp) bool {
	return op.NetworkId == expected.NetworkId && op.Kind == ComputeChargeKindEnclaveRun &&
		op.EnclaveId != nil && *op.EnclaveId == op.SubjectRef && op.SubjectRef == expected.SubjectRef &&
		computeTransferEqual(op.EnclaveId, expected.EnclaveId) &&
		op.Provider == expected.Provider && op.SidecarId == expected.SidecarId &&
		computeTransferEqual(op.MemberId, expected.MemberId) && computeTransferEqual(op.CatalogId, expected.CatalogId) &&
		computeTransferEqual(op.CatalogVersion, expected.CatalogVersion) && computeTransferEqual(op.PriceRead, expected.PriceRead) &&
		op.Attempt == nil && op.AgentId == nil && op.ProviderRef == nil && op.CostliestNanoUsd == nil
}

func (self computeIntervalClaim) matches(expected *ComputeOp) bool {
	if self.op != nil {
		return self.op.OpKey == expected.OpKey && self.op.StartTime.Equal(expected.StartTime) &&
			computeIntervalTransferAttribution(self.op, expected)
	}
	charge := self.booked
	return charge != nil && charge.ChargeId == expected.OpKey && charge.NetworkId == expected.NetworkId &&
		charge.StartTime.Equal(expected.StartTime) && charge.Kind == ComputeChargeKindEnclaveRun &&
		charge.EnclaveId != nil && *charge.EnclaveId == charge.SubjectRef && charge.SubjectRef == expected.SubjectRef &&
		charge.Provider == expected.Provider && charge.SidecarId == expected.SidecarId && charge.AgentId == nil &&
		computeTransferEqual(charge.MemberId, expected.MemberId) && computeTransferEqual(charge.CatalogId, expected.CatalogId)
}

// Lock only an open source before taking the network fence. Booking locks settled rows before that fence and
// deletes applied rows while holding it. A source that appeared after the lock scan needs a fresh attempt.
func computeIntervalTransferFence(env operator.Env, ctx context.Context, tx operator.DbTx, networkId, sourceKey operator.Id) (bool, error) {
	result, err := tx.Query(ctx, `
		SELECT op_key FROM compute_op WHERE network_id = $1 AND op_key = $2 AND state = $3 FOR UPDATE
	`, networkId, sourceKey, int16(ComputeOpStateOpen))
	if err != nil {
		return false, err
	}
	locked := false
	for result.Next() {
		locked = true
	}
	err = result.Err()
	result.Close()
	if err != nil {
		return false, err
	}
	return locked, ComputeFenceInTx(env, ctx, tx, networkId)
}

// Moves a requested reservation to the exact first running slot supplied by the lifecycle owner. The transfer
// copies the original row's attribution and amount. The first commit stages
// both SQL rows and a marked Redis move. A new fenced read proves that commit before reopening the projection.
func ComputeOpTransferFirstInterval(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings,
	source *ComputeOp, destinationKey operator.Id, destinationStart time.Time) (*ComputeFirstIntervalTransferResult, error) {
	if source == nil || source.Kind != ComputeChargeKindEnclaveRun || source.StartTime.IsZero() || destinationStart.Before(source.StartTime) ||
		(source.OpKey == destinationKey) != source.StartTime.Equal(destinationStart) {
		return nil, fmt.Errorf("%w: first interval transfer slots", ErrComputeOpArgs)
	}
	if source.NetworkId == (operator.Id{}) || source.SidecarId == (operator.Id{}) || source.SubjectRef == (operator.Id{}) ||
		source.EnclaveId == nil || *source.EnclaveId != source.SubjectRef || source.Provider <= 0 || source.CatalogId == nil {
		return nil, fmt.Errorf("%w: first interval transfer attribution", ErrComputeOpArgs)
	}
	if err := ComputeOpCheck(settings, source); err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	destination := *source
	destination.OpKey = destinationKey
	destination.StartTime = destinationStart.UTC()
	var result *ComputeFirstIntervalTransferResult
	for pass := 0; pass < 2; pass++ {
		err := db.Tx(ctx, func(tx operator.DbTx) error {
			result = nil
			locked, err := computeIntervalTransferFence(env, ctx, tx, source.NetworkId, source.OpKey)
			if err != nil {
				return err
			}
			from, err := readComputeIntervalClaim(env, ctx, tx, source.NetworkId, source.OpKey, source.StartTime)
			if err != nil {
				return err
			}
			if from.state() == ComputeOpStateOpen && !locked {
				return operator.ErrDbRerun
			}
			if !from.state().Valid() || !from.matches(source) {
				return fmt.Errorf("%w: the original interval does not match its incarnation", ErrComputeOpArgs)
			}
			if source.OpKey == destinationKey {
				result, err = computeExistingFirstInterval(env, ctx, from)
				return err
			}
			to, err := readComputeIntervalClaim(env, ctx, tx, source.NetworkId, destinationKey, destinationStart)
			if err != nil {
				return err
			}
			switch {
			case from.state() == ComputeOpStateVoid && to.state().Valid() && to.matches(&destination):
				result, err = computeTransferredFirstInterval(env, ctx, tx, settings, from, to, &destination)
				return err
			case from.state() == ComputeOpStateOpen && to.state() == 0:
				if pass != 0 {
					return fmt.Errorf("%w: the committed transfer is missing", ErrComputeOpArgs)
				}
				if settings.ChargeRetention <= 0 || source.StartTime.Before(clock.Now().Add(-settings.ChargeRetention)) {
					return fmt.Errorf("%w: an interval transfer is past charge retention", ErrComputeOpArgs)
				}
				return computeStageFirstInterval(env, ctx, tx, settings, from.op, &destination)
			case from.state() == ComputeOpStateVoid && to.state() == 0:
				if err := computeRepairCanceledFirstInterval(env, ctx, tx, settings, from, &destination); err != nil {
					return err
				}
				return fmt.Errorf("%w: the requested interval was canceled before transfer", ErrComputeOpArgs)
			default:
				return fmt.Errorf("%w: first interval transfer has conflicting durable claims", ErrComputeOpArgs)
			}
		}, operator.DbIsolationReadCommitted)
		if errors.Is(err, errComputeFirstIntervalHeld) {
			return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalHeld}, nil
		}
		if err != nil {
			return nil, err
		}
		if result != nil {
			return result, nil
		}
	}
	return nil, fmt.Errorf("%w: first interval transfer was not verified", ErrComputeOpArgs)
}

func computeStageFirstInterval(env operator.Env, ctx context.Context, tx operator.DbTx, settings *ComputeLedgerSettings,
	source, destination *ComputeOp) error {
	newOp := *source
	newOp.OpKey, newOp.StartTime = destination.OpKey, destination.StartTime
	transfer := &ComputeIntervalTransfer{
		SourceKey: source.OpKey, DestinationKey: newOp.OpKey, SourceStart: source.StartTime,
		DestinationStart: newOp.StartTime, HoldNanoUsd: source.HoldNanoUsd,
	}
	if !transfer.valid() || source.ReserveNanoUsd != source.HoldNanoUsd || source.Outcome != nil {
		return fmt.Errorf("%w: the original interval has no exact reservation", ErrComputeOpArgs)
	}
	projection, err := ComputeProjectionRead(env, ctx, source.NetworkId)
	if err != nil {
		return err
	}
	if !projection.Present {
		return errComputeFirstIntervalHeld
	}
	previous := ""
	if active := projection.IntervalTransfer; active != nil {
		if !active.matchesPair(source, &newOp) || active.HoldNanoUsd != transfer.HoldNanoUsd {
			return errComputeFirstIntervalHeld
		}
		previous = active.rawMarker()
	} else if projection.Marked {
		return errComputeFirstIntervalHeld
	}
	if err := transfer.newGeneration(); err != nil {
		return err
	}
	args, err := computeOpInsertArgs(settings, &newOp)
	if err != nil {
		return err
	}
	insert, err := tx.Exec(ctx, computeOpInsertSql, args...)
	if err != nil {
		return err
	}
	if insert.RowsAffected != 1 {
		return fmt.Errorf("%w: first running slot already claimed", ErrComputeOpArgs)
	}
	update, err := tx.Exec(ctx, `
		UPDATE compute_op SET state = $3
		WHERE network_id = $1 AND op_key = $2 AND state = $4
	`, source.NetworkId, source.OpKey, int16(ComputeOpStateVoid), int16(ComputeOpStateOpen))
	if err != nil {
		return err
	}
	if update.RowsAffected != 1 {
		return fmt.Errorf("%w: the original interval changed during transfer", ErrComputeOpArgs)
	}
	swapped, err := computeProjectionIntervalTransfer(env, ctx, settings, source.NetworkId, transfer, computeProjectionIntervalSwapScript, previous)
	if err == nil && !swapped {
		return errComputeFirstIntervalHeld
	}
	return err
}

func computeExistingFirstInterval(env operator.Env, ctx context.Context, claim computeIntervalClaim) (*ComputeFirstIntervalTransferResult, error) {
	if claim.state() != ComputeOpStateOpen {
		return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalFinished}, nil
	}
	if claim.op.HoldNanoUsd != claim.op.ReserveNanoUsd {
		return nil, fmt.Errorf("%w: the original interval has no exact reservation", ErrComputeOpArgs)
	}
	return computeVerifyOpenFirstInterval(env, ctx, nil, claim.op)
}

func computeVerifyOpenFirstInterval(env operator.Env, ctx context.Context, source, destination *ComputeOp) (*ComputeFirstIntervalTransferResult, error) {
	verified, err := computeProjectionVerifyFirstInterval(env, ctx, source, destination)
	if err != nil {
		return nil, err
	}
	if !verified {
		return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalHeld}, nil
	}
	return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalTransferred, HoldNanoUsd: destination.HoldNanoUsd}, nil
}

func computeTransferredFirstInterval(env operator.Env, ctx context.Context, tx operator.DbTx, settings *ComputeLedgerSettings,
	from, to computeIntervalClaim, destination *ComputeOp) (*ComputeFirstIntervalTransferResult, error) {
	projection, err := ComputeProjectionRead(env, ctx, destination.NetworkId)
	if err != nil {
		return nil, err
	}
	transfer := projection.IntervalTransfer
	if transfer != nil {
		if !transfer.matchesPair(from.op, destination) {
			return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalHeld}, nil
		}
		if err := computeRepairFirstInterval(env, ctx, tx, settings, destination.NetworkId, transfer, from, to); err != nil {
			return nil, err
		}
	} else if to.state() == ComputeOpStateOpen {
		if (from.op.HoldNanoUsd != 0 && from.op.HoldNanoUsd != to.op.HoldNanoUsd) || to.op.ReserveNanoUsd != to.op.HoldNanoUsd {
			return nil, fmt.Errorf("%w: the first running interval's reservation changed", ErrComputeOpArgs)
		}
		return computeVerifyOpenFirstInterval(env, ctx, from.op, to.op)
	}
	if to.state() == ComputeOpStateOpen {
		return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalTransferred, HoldNanoUsd: to.op.HoldNanoUsd}, nil
	}
	return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalFinished}, nil
}

// A canceled source can leave the swapped reservation after SQL rolls back. The direct retry can
// discard that exact staged reservation using the fence it already holds.
func computeRepairCanceledFirstInterval(env operator.Env, ctx context.Context, tx operator.DbTx, settings *ComputeLedgerSettings,
	from computeIntervalClaim, destination *ComputeOp) error {
	projection, err := ComputeProjectionRead(env, ctx, destination.NetworkId)
	if err != nil {
		return err
	}
	transfer := projection.IntervalTransfer
	if transfer == nil || !transfer.matchesPair(from.op, destination) {
		return nil
	}
	return computeRepairFirstInterval(env, ctx, tx, settings, destination.NetworkId, transfer, from, computeIntervalClaim{})
}

// Recovers an abandoned move from the projection's mark. Checks the pair under the same locks as the mover
// and touches only their reservation or committed debit.
func ComputeReconcileIntervalTransfer(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings,
	networkId operator.Id, transfer *ComputeIntervalTransfer) (bool, error) {
	if transfer == nil || !transfer.valid() || transfer.generation == "" {
		return false, fmt.Errorf("%w: invalid interval transfer mark", ErrComputeOpArgs)
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	repaired := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		repaired = false
		locked, err := computeIntervalTransferFence(env, ctx, tx, networkId, transfer.SourceKey)
		if err != nil {
			return err
		}
		projection, err := ComputeProjectionRead(env, ctx, networkId)
		if err != nil || projection.IntervalTransfer == nil || projection.IntervalTransfer.marker() != transfer.marker() {
			return err
		}
		from, err := readComputeIntervalClaim(env, ctx, tx, networkId, transfer.SourceKey, transfer.SourceStart)
		if err != nil {
			return err
		}
		if from.state() == ComputeOpStateOpen && !locked {
			return operator.ErrDbRerun
		}
		to, err := readComputeIntervalClaim(env, ctx, tx, networkId, transfer.DestinationKey, transfer.DestinationStart)
		if err != nil {
			return err
		}
		err = computeRepairFirstInterval(env, ctx, tx, settings, networkId, transfer, from, to)
		repaired = err == nil
		return err
	}, operator.DbIsolationReadCommitted)
	if errors.Is(err, errComputeFirstIntervalHeld) {
		return false, nil
	}
	return repaired && err == nil, err
}

func computeRepairFirstInterval(env operator.Env, ctx context.Context, tx operator.DbTx, settings *ComputeLedgerSettings,
	networkId operator.Id, transfer *ComputeIntervalTransfer, from, to computeIntervalClaim) error {
	if !computeIntervalTransferClaimMatchesMark(networkId, transfer.SourceKey, transfer.SourceStart, transfer.HoldNanoUsd, from) ||
		!computeIntervalTransferClaimMatchesMark(networkId, transfer.DestinationKey, transfer.DestinationStart, transfer.HoldNanoUsd, to) ||
		(to.state() != 0 && (from.state() != ComputeOpStateVoid || from.op == nil)) {
		return fmt.Errorf("%w: incompatible claims under the interval transfer mark", ErrComputeOpArgs)
	}
	if to.state() != 0 {
		expected := *from.op
		expected.OpKey, expected.StartTime = transfer.DestinationKey, transfer.DestinationStart
		if !to.matches(&expected) {
			return fmt.Errorf("%w: the marked destination's incarnation differs", ErrComputeOpArgs)
		}
	}
	action, amount := "discard", int64(0)
	active := to
	if active.state() == 0 {
		active = from
		switch active.state() {
		case ComputeOpStateOpen, ComputeOpStateSettled:
			action = "restore"
		case 0:
			return fmt.Errorf("%w: an interval transfer has no authoritative claim", ErrComputeOpArgs)
		}
	} else {
		switch active.state() {
		case ComputeOpStateOpen:
			action = "open"
		case ComputeOpStateSettled:
			action, amount = "settled", active.op.Outcome.AmountNanoUsd
		case ComputeOpStateVoid:
			action = "void"
		}
	}
	if active.state() == ComputeOpStateApplied {
		if err := computeDropTransferredInterval(env, ctx, tx, settings, networkId, active); err != nil {
			return err
		}
	}
	ok, err := computeProjectionIntervalTransfer(env, ctx, settings, networkId, transfer, computeProjectionIntervalRepairScript,
		action, strconv.FormatInt(amount, 10))
	if err == nil && !ok {
		return errComputeFirstIntervalHeld
	}
	return err
}

func computeIntervalTransferClaimMatchesMark(networkId, key operator.Id, at time.Time, amount int64, claim computeIntervalClaim) bool {
	if op := claim.op; op != nil {
		if op.NetworkId != networkId || op.OpKey != key || !op.StartTime.Equal(at) || op.Kind != ComputeChargeKindEnclaveRun ||
			op.EnclaveId == nil || *op.EnclaveId != op.SubjectRef || op.ReserveNanoUsd != op.HoldNanoUsd {
			return false
		}
		switch op.State {
		case ComputeOpStateOpen:
			return op.HoldNanoUsd == amount && op.Outcome == nil
		case ComputeOpStateSettled, ComputeOpStateApplied:
			return op.HoldNanoUsd == amount && op.Outcome != nil &&
				op.Outcome.AmountNanoUsd >= 0 && op.Outcome.AmountNanoUsd <= amount
		case ComputeOpStateVoid:
			return (op.HoldNanoUsd == amount || op.HoldNanoUsd == 0) && op.Outcome == nil
		}
		return false
	}
	charge := claim.booked
	return charge == nil || (charge.NetworkId == networkId && charge.ChargeId == key && charge.StartTime.Equal(at) &&
		charge.Kind == ComputeChargeKindEnclaveRun && charge.EnclaveId != nil && *charge.EnclaveId == charge.SubjectRef &&
		charge.AmountNanoUsd >= 0 && charge.AmountNanoUsd <= amount)
}

func computeDropTransferredInterval(env operator.Env, ctx context.Context, tx operator.DbTx, settings *ComputeLedgerSettings,
	networkId operator.Id, claim computeIntervalClaim) error {
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	account, err := ComputeAccountProjectionInTx(env, ctx, tx, networkId, clock.Now())
	if err != nil {
		return err
	}
	var drop *ComputeDropOp
	if claim.op != nil {
		drop = &ComputeDropOp{OpKey: claim.op.OpKey, AmountNanoUsd: claim.op.Outcome.AmountNanoUsd}
	} else {
		drop = &ComputeDropOp{OpKey: claim.booked.ChargeId, AmountNanoUsd: claim.booked.AmountNanoUsd}
	}
	_, err = ComputeProjectionDrop(env, ctx, settings, &ComputeDropRequest{
		NetworkId: networkId, Account: account, Ops: []*ComputeDropOp{drop},
	})
	return err
}
