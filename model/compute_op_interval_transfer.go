package model

import (
	"context"
	"crypto/sha256"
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

func readComputeIntervalClaim(ctx context.Context, tx operator.DbTx, key operator.Id, start time.Time) (computeIntervalClaim, error) {
	op, err := computeOpQueryOne(ctx, tx, `SELECT `+computeOpColumns+` FROM compute_op WHERE op_key = $1`, key)
	if err != nil && !errors.Is(err, ErrComputeOpNotFound) {
		return computeIntervalClaim{}, err
	}
	booked, err := computeChargeQueryOne(ctx, tx, `SELECT `+computeChargeColumns+`
		FROM compute_charge WHERE charge_id = $1 AND start_time = $2`, key, start.UTC())
	if err != nil {
		return computeIntervalClaim{}, err
	}
	claim := computeIntervalClaim{op: op, booked: booked}
	if !claim.consistent() {
		return computeIntervalClaim{}, fmt.Errorf("%w: inconsistent durable interval claims", ErrComputeOpArgs)
	}
	return claim, nil
}

func (self computeIntervalClaim) consistent() bool {
	if self.booked != nil && self.booked.AmountNanoUsd < 0 {
		return false
	}
	if self.op == nil {
		return true
	}
	op := self.op
	switch op.State {
	case ComputeOpStateOpen, ComputeOpStateVoid:
		return op.Outcome == nil && self.booked == nil
	case ComputeOpStateSettled:
		return op.Outcome != nil && op.Outcome.AmountNanoUsd >= 0 && self.booked == nil
	case ComputeOpStateApplied:
		return op.Outcome != nil && op.Outcome.AmountNanoUsd >= 0 &&
			(self.booked == nil || op.Outcome.AmountNanoUsd == self.booked.AmountNanoUsd)
	}
	return false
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
	if self.op != nil && (self.op.OpKey != expected.OpKey || !self.op.StartTime.Equal(expected.StartTime) ||
		!computeIntervalTransferAttribution(self.op, expected)) {
		return false
	}
	charge := self.booked
	if charge == nil {
		return self.op != nil
	}
	return charge.ChargeId == expected.OpKey && charge.NetworkId == expected.NetworkId &&
		charge.StartTime.Equal(expected.StartTime) && charge.Kind == ComputeChargeKindEnclaveRun &&
		charge.EnclaveId != nil && *charge.EnclaveId == charge.SubjectRef && charge.SubjectRef == expected.SubjectRef &&
		charge.Provider == expected.Provider && charge.SidecarId == expected.SidecarId && charge.AgentId == nil &&
		computeTransferEqual(charge.MemberId, expected.MemberId) && computeTransferEqual(charge.CatalogId, expected.CatalogId)
}

// Bind what each durable row actually retains before staging the Redis move.
func computeTransferChargeAttribution(network, subject, sidecar operator.Id, member *operator.Id, catalog *string, provider int16) [32]byte {
	memberId, catalogId := "", ""
	if member != nil {
		memberId = member.String()
	}
	if catalog != nil {
		catalogId = *catalog
	}
	return sha256.Sum256([]byte(fmt.Sprintf("%x:%x:%x:%s:%q:%d", network[:], subject[:], sidecar[:], memberId, catalogId, provider)))
}

func computeTransferOpAttribution(op *ComputeOp, charge [32]byte) [32]byte {
	version, price := "", ""
	if op.CatalogVersion != nil {
		version = strconv.FormatInt(*op.CatalogVersion, 10)
	}
	if op.PriceRead != nil {
		price = strconv.FormatInt(*op.PriceRead, 10)
	}
	return sha256.Sum256([]byte(fmt.Sprintf("%x:%s:%s", charge, version, price)))
}

func computeTransferSlotExpired(settings *ComputeLedgerSettings, now, start time.Time) bool {
	return settings.ChargeRetention > 0 && start.Before(now.Add(-settings.ChargeRetention))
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
			from, err := readComputeIntervalClaim(ctx, tx, source.OpKey, source.StartTime)
			if err != nil {
				return err
			}
			now := clock.Now()
			fromExpired := computeTransferSlotExpired(settings, now, source.StartTime)
			if (from.state() == 0 && !fromExpired) || (from.state() != 0 && !from.matches(source)) {
				return fmt.Errorf("%w: the original interval does not match its incarnation", ErrComputeOpArgs)
			}
			if from.state() == ComputeOpStateOpen && !locked {
				return operator.ErrDbRerun
			}
			if source.OpKey == destinationKey {
				if from.state() == 0 {
					return fmt.Errorf("%w: the original interval has no retained claim", ErrComputeOpArgs)
				}
				result, err = computeExistingFirstInterval(env, ctx, from)
				return err
			}
			to, err := readComputeIntervalClaim(ctx, tx, destinationKey, destination.StartTime)
			if err != nil {
				return err
			}
			switch {
			case (from.state() == ComputeOpStateVoid || from.state() == 0) && to.state().Valid() && to.matches(&destination):
				result, err = computeTransferredFirstInterval(env, ctx, tx, settings, source, &destination, from, to)
				return err
			case from.state() == ComputeOpStateOpen && to.state() == 0:
				if pass != 0 {
					return fmt.Errorf("%w: the committed transfer is missing", ErrComputeOpArgs)
				}
				if settings.ChargeRetention <= 0 || fromExpired {
					return fmt.Errorf("%w: an interval transfer is past charge retention", ErrComputeOpArgs)
				}
				return computeStageFirstInterval(env, ctx, tx, settings, from.op, &destination)
			case to.state() == 0:
				projection, err := ComputeProjectionRead(env, ctx, source.NetworkId)
				if err != nil {
					return err
				}
				if transfer := projection.IntervalTransfer; transfer != nil && transfer.matchesPair(source, &destination) {
					if err := computeRepairFirstInterval(env, ctx, tx, settings, source.NetworkId, transfer, from, to); err != nil {
						return err
					}
				}
				return fmt.Errorf("%w: the first running interval has no retained claim", ErrComputeOpArgs)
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
	transfer.chargeAttribution = computeTransferChargeAttribution(source.NetworkId, source.SubjectRef, source.SidecarId,
		source.MemberId, source.CatalogId, source.Provider)
	transfer.opAttribution = computeTransferOpAttribution(source, transfer.chargeAttribution)
	if !transfer.valid(settings) || source.ReserveNanoUsd != source.HoldNanoUsd || source.Outcome != nil {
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
		if !active.matchesPair(source, &newOp) || active.HoldNanoUsd != transfer.HoldNanoUsd ||
			active.opAttribution != transfer.opAttribution || active.chargeAttribution != transfer.chargeAttribution {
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
	if accounts := ComputeAgentAccounts(); accounts != nil {
		if err := accounts.TransferInTx(ctx, tx, source, &newOp); err != nil {
			return err
		}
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
	source, destination *ComputeOp, from, to computeIntervalClaim) (*ComputeFirstIntervalTransferResult, error) {
	projection, err := ComputeProjectionRead(env, ctx, destination.NetworkId)
	if err != nil {
		return nil, err
	}
	transfer := projection.IntervalTransfer
	if transfer != nil {
		if !transfer.matchesPair(source, destination) {
			return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalHeld}, nil
		}
		if err := computeRepairFirstInterval(env, ctx, tx, settings, destination.NetworkId, transfer, from, to); err != nil {
			return nil, err
		}
	} else if to.state() == ComputeOpStateOpen {
		if (from.op != nil && from.op.HoldNanoUsd != 0 && from.op.HoldNanoUsd != to.op.HoldNanoUsd) ||
			to.op.ReserveNanoUsd != to.op.HoldNanoUsd || to.op.Outcome != nil {
			return nil, fmt.Errorf("%w: the first running interval's reservation changed", ErrComputeOpArgs)
		}
		return computeVerifyOpenFirstInterval(env, ctx, source, to.op)
	}
	if to.state() == ComputeOpStateOpen {
		return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalTransferred, HoldNanoUsd: to.op.HoldNanoUsd}, nil
	}
	return &ComputeFirstIntervalTransferResult{State: ComputeFirstIntervalFinished}, nil
}

// Recovers an abandoned move from the projection's mark. Checks the pair under the same locks as the mover
// and touches only their reservation or committed debit.
func ComputeReconcileIntervalTransfer(env operator.Env, ctx context.Context, settings *ComputeLedgerSettings,
	networkId operator.Id, transfer *ComputeIntervalTransfer) (bool, error) {
	if transfer == nil || !transfer.valid(settings) || transfer.generation == "" {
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
		from, err := readComputeIntervalClaim(ctx, tx, transfer.SourceKey, transfer.SourceStart)
		if err != nil {
			return err
		}
		if from.state() == ComputeOpStateOpen && !locked {
			if from.op.NetworkId != networkId {
				return fmt.Errorf("%w: a transfer source belongs to another network", ErrComputeOpArgs)
			}
			return operator.ErrDbRerun
		}
		to, err := readComputeIntervalClaim(ctx, tx, transfer.DestinationKey, transfer.DestinationStart)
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
	if !computeIntervalTransferClaimMatchesMark(networkId, transfer.SourceKey, transfer.SourceStart, transfer, from) ||
		!computeIntervalTransferClaimMatchesMark(networkId, transfer.DestinationKey, transfer.DestinationStart, transfer, to) {
		return fmt.Errorf("%w: incompatible claims under the interval transfer mark", ErrComputeOpArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	now := clock.Now()
	fromExpired := computeTransferSlotExpired(settings, now, transfer.SourceStart)
	toExpired := computeTransferSlotExpired(settings, now, transfer.DestinationStart)
	if from.state() == 0 && !fromExpired {
		return errComputeFirstIntervalHeld
	}
	if to.state() != 0 && from.state() != 0 && from.state() != ComputeOpStateVoid {
		return fmt.Errorf("%w: a transfer destination has a live source claim", ErrComputeOpArgs)
	}
	if from.state() == 0 && to.state() == 0 && !toExpired {
		return errComputeFirstIntervalHeld
	}

	active, target := to, "destination"
	if to.state() == 0 {
		active, target = from, "source"
	}
	var action string
	var amount int64
	switch active.state() {
	case ComputeOpStateOpen:
		action = "open"
	case ComputeOpStateSettled:
		action, amount = "settled", active.op.Outcome.AmountNanoUsd
	case ComputeOpStateVoid:
		action = "void"
		if to.state() == 0 && toExpired {
			// An older destination charge may already have been pruned.
			action = "expired"
		}
	case ComputeOpStateApplied:
		action = "booked"
		if active.op != nil {
			amount = active.op.Outcome.AmountNanoUsd
		} else {
			amount = active.booked.AmountNanoUsd
		}
	case 0:
		action = "expired"
	default:
		return fmt.Errorf("%w: an interval transfer has an invalid claim", ErrComputeOpArgs)
	}
	extra := []string{action, target, strconv.FormatInt(amount, 10)}
	if action == "booked" || action == "expired" {
		account, err := computeAccountProjectionReadInTx(ctx, tx, networkId, now)
		if err != nil {
			return err
		}
		if account == nil {
			return errComputeFirstIntervalHeld
		}
		args, err := account.args()
		if err != nil {
			return err
		}
		extra = append(extra, args...)
	}
	ok, err := computeProjectionIntervalTransfer(env, ctx, settings, networkId, transfer, computeProjectionIntervalRepairScript, extra...)
	if err == nil && !ok {
		return errComputeFirstIntervalHeld
	}
	return err
}

func computeIntervalTransferClaimMatchesMark(networkId, key operator.Id, at time.Time, transfer *ComputeIntervalTransfer, claim computeIntervalClaim) bool {
	amount := transfer.HoldNanoUsd
	if op := claim.op; op != nil {
		if op.NetworkId != networkId || op.OpKey != key || !op.StartTime.Equal(at) || op.Kind != ComputeChargeKindEnclaveRun ||
			op.EnclaveId == nil || *op.EnclaveId != op.SubjectRef || op.Attempt != nil || op.AgentId != nil ||
			op.ProviderRef != nil || op.CostliestNanoUsd != nil || op.ReserveNanoUsd != op.HoldNanoUsd {
			return false
		}
		chargeAttribution := computeTransferChargeAttribution(op.NetworkId, op.SubjectRef, op.SidecarId, op.MemberId, op.CatalogId, op.Provider)
		if chargeAttribution != transfer.chargeAttribution || computeTransferOpAttribution(op, chargeAttribution) != transfer.opAttribution {
			return false
		}
		switch op.State {
		case ComputeOpStateOpen:
			return op.HoldNanoUsd == amount && op.Outcome == nil && claim.booked == nil
		case ComputeOpStateSettled:
			return op.HoldNanoUsd == amount && op.Outcome != nil &&
				op.Outcome.AmountNanoUsd >= 0 && op.Outcome.AmountNanoUsd <= amount && claim.booked == nil
		case ComputeOpStateApplied:
			if op.HoldNanoUsd != amount || op.Outcome == nil || op.Outcome.AmountNanoUsd < 0 ||
				op.Outcome.AmountNanoUsd > amount || claim.booked != nil && op.Outcome.AmountNanoUsd != claim.booked.AmountNanoUsd {
				return false
			}
		case ComputeOpStateVoid:
			return (op.HoldNanoUsd == amount || op.HoldNanoUsd == 0) && op.Outcome == nil && claim.booked == nil
		default:
			return false
		}
	}
	charge := claim.booked
	return charge == nil || (charge.NetworkId == networkId && charge.ChargeId == key && charge.StartTime.Equal(at) &&
		charge.Kind == ComputeChargeKindEnclaveRun && charge.EnclaveId != nil && *charge.EnclaveId == charge.SubjectRef &&
		charge.AgentId == nil && charge.AmountNanoUsd >= 0 && charge.AmountNanoUsd <= amount &&
		computeTransferChargeAttribution(charge.NetworkId, charge.SubjectRef, charge.SidecarId, charge.MemberId, charge.CatalogId, charge.Provider) == transfer.chargeAttribution)
}
