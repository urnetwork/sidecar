// Ledger operations for a brokered enclave incarnation (DESIGN-COMPUTE §9.6, §9.7 and §9.9; BAL-M14-01). ENC
// supplies the committed incarnation, its pinned rate and its billable time. The ledger holds credit and books
// usage. It neither consults the provider nor moves the incarnation's state.

package controller

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Stable billing attribution for one incarnation on the broker's Cathedral path.
type ComputeEnclaveChargeSource struct {
	NetworkId      operator.Id
	EnclaveId      operator.Id
	Incarnation    int64
	SidecarId      operator.Id
	MemberId       *operator.Id
	CatalogId      string
	CatalogVersion *int64
	Provider       int16
	PriceRead      *int64
}

// An interval's lifecycle phase, grid reference time and user price. Budgets is used to rebuild the network's
// existing call and search counters after Redis loss. It supplies no budget lines for the interval.
type ComputeIntervalHoldRequest struct {
	Source              ComputeEnclaveChargeSource
	At                  time.Time
	PricePerHourNanoUsd int64
	Mode                model.ComputeIntervalHoldMode
	Budgets             ComputeBudgetLines
	// The network's indexer enclave, which runs on its 72 hours of grace past the floor once its month and the balance
	// are spent (DESIGN-SECOND-PASS.md §48.13, §9.9).
	Indexer bool
}

// What the ledger reserved for a running interval. BalanceLimited reports confirmed exhaustion, and
// AffordableSeconds tells ENC how much of the interval the reservation covers. The orchestrator chooses the
// stop time from its committed running window. Storage and projection retries never authorize that stop.
type ComputeIntervalHoldAnswer struct {
	*ComputeHoldAnswer
	BalanceLimited    bool
	AffordableSeconds int64
}

// Holds the full first interval from requested or the running interval's available amount.
func ComputeHoldInterval(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeIntervalHoldRequest) (*ComputeIntervalHoldAnswer, error) {
	if request.Mode != model.ComputeIntervalHoldRequested && request.Mode != model.ComputeIntervalHoldRunning {
		return nil, fmt.Errorf("%w: an interval has a requested or running hold", ErrComputeLedgerArgs)
	}
	opKey, start, err := computeEnclaveIntervalKey(settings, request.Source, request.At)
	if err != nil {
		return nil, err
	}
	if err := computeIntervalRetentionCheck(env, settings, start); err != nil {
		return nil, err
	}
	intervalSeconds := int64(settings.EnclaveInterval / time.Second)
	amount, err := computeEnclaveUnitPrice(request.PricePerHourNanoUsd, intervalSeconds, int64(time.Hour/time.Second))
	if err != nil {
		return nil, err
	}
	source := request.Source
	hold := &ComputeHoldRequest{
		NetworkId:      source.NetworkId,
		Kind:           model.ComputeChargeKindEnclaveRun,
		Path:           model.ComputeHoldPathInterval,
		OpKey:          &opKey,
		StartTime:      start,
		SubjectRef:     source.EnclaveId,
		SidecarId:      source.SidecarId,
		MemberId:       source.MemberId,
		EnclaveId:      &source.EnclaveId,
		CatalogId:      &source.CatalogId,
		CatalogVersion: source.CatalogVersion,
		Provider:       source.Provider,
		PriceRead:      source.PriceRead,
		HoldNanoUsd:    amount,
		ReserveNanoUsd: amount,
		Budgets:        request.Budgets,
		intervalMode:   request.Mode,
		// a part of a running interval cuts the enclave off, so none is taken before its month and grace are asked
		intervalWhole: true,
	}
	answer, err := ComputeHold(env, ctx, settings, hold)
	if err != nil {
		return nil, err
	}
	if !answer.Admitted && !answer.Finished && answer.Refusal != nil &&
		(answer.Refusal.Reason == ComputeRefusalBalance || answer.Refusal.Reason == ComputeRefusalHeld) {
		// what the balance can't cover whole, an enclave's month can, and once the balance is spent the indexer's grace:
		// read from PostgreSQL only then, the refused hold having left nothing behind (compute_enclave_reserve.go). With
		// neither, a running interval takes the part the floor still covers, to its last second (TIER-10).
		room := computeIntervalReserveRoomOf(env, ctx, settings, source, start, opKey, request.PricePerHourNanoUsd, request.Indexer)
		part := request.Mode == model.ComputeIntervalHoldRunning && answer.Refusal.Reason == ComputeRefusalBalance
		if 0 < room.reserveNanoUsd || 0 < room.graceNanoUsd || part {
			hold.intervalWhole = false
			hold.intervalReserveNanoUsd = room.reserveNanoUsd
			hold.intervalGraceNanoUsd = room.graceNanoUsd
			answer, err = ComputeHold(env, ctx, settings, hold)
			if err != nil {
				return nil, err
			}
		}
	}
	if request.Mode == model.ComputeIntervalHoldRequested && answer.Refusal != nil && answer.Refusal.Reason == ComputeRefusalBalance {
		need := max(int64(0), amount-hold.intervalReserveNanoUsd-hold.intervalGraceNanoUsd)
		retry, err := ComputeCreditForWork(ctx, &ComputeCreditNeed{NetworkId: source.NetworkId, NeedNanoUsd: need})
		if err != nil {
			return nil, err
		}
		if retry {
			return ComputeHoldInterval(env, WithComputeInlineCredit(ctx, nil), settings, request)
		}
	}
	result := &ComputeIntervalHoldAnswer{ComputeHoldAnswer: answer}
	if answer.Admitted {
		result.AffordableSeconds = intervalSeconds
		if answer.ReserveNanoUsd < amount {
			affordable := new(big.Int).Mul(big.NewInt(answer.ReserveNanoUsd), big.NewInt(int64(time.Hour/time.Second)))
			result.AffordableSeconds = affordable.Quo(affordable, big.NewInt(request.PricePerHourNanoUsd)).Int64()
			result.BalanceLimited = request.Mode == model.ComputeIntervalHoldRunning && !answer.IntervalRowPending
		}
	} else {
		result.BalanceLimited = request.Mode == model.ComputeIntervalHoldRunning &&
			answer.Refusal != nil && answer.Refusal.Reason == ComputeRefusalBalance
	}
	return result, nil
}

// Rejects an expired slot before it can leave a reservation that has no durable claim.
func computeIntervalRetentionCheck(env operator.Env, settings *model.ComputeLedgerSettings, start time.Time) error {
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	if settings.ChargeRetention <= 0 || start.Before(clock.Now().Add(-settings.ChargeRetention)) {
		return fmt.Errorf("%w: the interval is past charge retention", ErrComputeLedgerArgs)
	}
	return nil
}

// Confirms the same amount the row records. Only a durable row being read under the network fence can restore
// a missing or changed reservation.
// reserveNanoUsd is what the enclave's month has left for the interval (computeIntervalReserveRoomOf), which a requested
// interval's room counts beside the balance.
func computeIntervalConfirm(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, mode model.ComputeIntervalHoldMode, op *model.ComputeOp, restore, pending bool, reserveNanoUsd int64) *ComputeHoldAnswer {
	var outcome model.ComputeScriptOutcome
	var err error
	testHookBarrier("compute_ledger.confirm.before", op.OpKey.String())
	if pending {
		outcome, err = model.ComputeProjectionConfirmPendingInterval(env, ctx, settings, op.NetworkId, op.OpKey, op.ReserveNanoUsd, op.StartTime)
	} else {
		outcome, err = model.ComputeProjectionConfirmIntervalReserved(env, ctx, settings, op.NetworkId, op.OpKey, mode, op.ReserveNanoUsd, restore, reserveNanoUsd)
	}
	testHookBarrier("compute_ledger.confirm.after", op.OpKey.String())
	if err != nil {
		return computeHoldRefused(op.OpKey, &ComputeRefusal{Reason: ComputeRefusalCapacity, RetryAfter: settings.CapacityRetry})
	}
	switch outcome {
	case model.ComputeScriptConfirmed:
		return &ComputeHoldAnswer{
			Admitted: true, OpKey: op.OpKey, StartTime: op.StartTime, ReserveNanoUsd: op.ReserveNanoUsd,
			IntervalRowPending: pending,
		}
	case model.ComputeScriptSettled, model.ComputeScriptVoid, model.ComputeScriptDropped:
		return &ComputeHoldAnswer{OpKey: op.OpKey, Finished: true}
	case model.ComputeScriptHeld:
		return computeHoldRefused(op.OpKey, &ComputeRefusal{Reason: ComputeRefusalHeld, RetryAfter: settings.HeldRetry})
	default:
		return computeHoldRefused(op.OpKey, &ComputeRefusal{Reason: ComputeRefusalHeld, RetryAfter: settings.ProjectionRebuildRetry})
	}
}

// Resolves a replay by its SQL row. An open interval is restored under the network fence. Booking's drop
// reconciles an applied interval with the committed account even if a replay took a new hold after memo expiry.
func computeIntervalClaimAnswer(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeHoldRequest, claim *model.ComputeOp) *ComputeHoldAnswer {
	refused := computeHoldRefused(claim.OpKey, &ComputeRefusal{Reason: ComputeRefusalCapacity, RetryAfter: settings.CapacityRetry})
	ctx, cancel := context.WithTimeout(ctx, settings.OpRowWriteMaxTime)
	defer cancel()
	if claim.State == model.ComputeOpStateOpen {
		db, err := env.Db()
		if err != nil {
			return refused
		}
		var current *model.ComputeOp
		var answer *ComputeHoldAnswer
		err = db.Tx(ctx, func(tx operator.DbTx) error {
			answer = nil
			if err := model.ComputeFenceInTx(env, ctx, tx, claim.NetworkId); err != nil {
				return err
			}
			current, err = model.ComputeOpGetInTx(env, ctx, tx, claim.NetworkId, claim.OpKey)
			if err != nil || current.State != model.ComputeOpStateOpen {
				return err
			}
			if current.ReserveNanoUsd != current.HoldNanoUsd || current.HoldNanoUsd > request.HoldNanoUsd ||
				(request.intervalMode == model.ComputeIntervalHoldRequested && current.HoldNanoUsd != request.HoldNanoUsd) {
				return fmt.Errorf("%w: the interval's open row has a different reservation", ErrComputeLedgerArgs)
			}
			answer = computeIntervalConfirm(env, ctx, settings, request.intervalMode, current, true, false, request.intervalReserveNanoUsd)
			return nil
		}, operator.DbIsolationReadCommitted)
		if err != nil {
			return refused
		}
		if answer != nil {
			return answer
		}
		claim = current
	}
	switch claim.State {
	case model.ComputeOpStateVoid:
		outcome, err := computeProjectOpVoid(env, ctx, settings, claim)
		if err != nil || (outcome != model.ComputeScriptVoid && outcome != model.ComputeScriptDropped && outcome != model.ComputeScriptAbsent) {
			return refused
		}
	case model.ComputeOpStateApplied:
		clock, err := env.Clock()
		if err != nil {
			return refused
		}
		if _, err := computeBookDropOps(env, ctx, settings, claim.NetworkId, []*model.ComputeOp{claim}, clock.Now(), false); err != nil {
			return refused
		}
	}
	// A settled row's existing reservation remains in place until its debit is projected.
	return &ComputeHoldAnswer{OpKey: claim.OpKey, Finished: true}
}

// The clipped, committed billable time in one grid interval and the price that its hold carried.
type ComputeIntervalSettleRequest struct {
	Source       ComputeEnclaveChargeSource
	At           time.Time
	RunningFrom  time.Time
	RunningUntil time.Time
	// Resolves the rates of the held operation from the immutable incarnation or the catalog and provider price
	// read it records. Its source must reject an operation it cannot price from that pinned data.
	PinnedRates func(context.Context, *model.ComputeOp) (pricePerHourNanoUsd int64, costPerHourNanoUsd int64, err error)
}

// Settles whole seconds of committed running time in the grid slot. A caller recovering a pending row retries its
// hold before settling. An interval with no billable seconds releases the reservation.
func ComputeSettleInterval(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeIntervalSettleRequest) (*ComputeSettleAnswer, error) {
	opKey, start, err := computeEnclaveIntervalKey(settings, request.Source, request.At)
	if err != nil {
		return nil, err
	}
	if request.RunningFrom.IsZero() || !request.RunningUntil.After(request.RunningFrom) {
		return nil, fmt.Errorf("%w: an enclave settlement has a committed time range", ErrComputeLedgerArgs)
	}
	end := request.RunningUntil.UTC()
	if slotEnd := start.Add(settings.EnclaveInterval); slotEnd.Before(end) {
		end = slotEnd
	}
	first := request.RunningFrom.UTC()
	if first.Before(start) {
		first = start
	}
	seconds := int64(end.Sub(first) / time.Second)
	if seconds <= 0 {
		released, err := ComputeRelease(env, ctx, settings, request.Source.NetworkId, opKey)
		if err != nil {
			return nil, err
		}
		switch released {
		case ComputeReleaseSettled:
			return &ComputeSettleAnswer{State: ComputeSettleRepeat}, nil
		case ComputeReleaseGone:
			return &ComputeSettleAnswer{State: ComputeSettleGone}, nil
		default:
			return &ComputeSettleAnswer{State: ComputeSettleReleased}, nil
		}
	}
	op, err := model.ComputeOpGet(env, ctx, request.Source.NetworkId, opKey)
	if errors.Is(err, model.ErrComputeOpNotFound) {
		return &ComputeSettleAnswer{State: ComputeSettleGone}, nil
	}
	if err != nil {
		return nil, err
	}
	if op.Kind != model.ComputeChargeKindEnclaveRun || op.EnclaveId == nil || *op.EnclaveId != request.Source.EnclaveId ||
		op.Provider != request.Source.Provider || !op.StartTime.Equal(start) {
		return nil, fmt.Errorf("%w: the settlement names another interval", ErrComputeLedgerArgs)
	}
	if op.State == model.ComputeOpStateVoid {
		return &ComputeSettleAnswer{State: ComputeSettleReleased}, nil
	}
	outcome := op.Outcome
	if op.State == model.ComputeOpStateOpen {
		if request.PinnedRates == nil {
			return nil, fmt.Errorf("%w: an enclave settlement requires pinned rates", ErrComputeLedgerArgs)
		}
		var err error
		outcome, err = computeEnclaveIntervalOutcome(env, ctx, request, op, seconds, end)
		if err != nil {
			return nil, err
		}
	}
	return ComputeSettle(env, ctx, settings, &ComputeSettleRequest{
		NetworkId: request.Source.NetworkId,
		OpKey:     opKey,
		Path:      model.ComputeHoldPathInterval,
		Outcome:   outcome,
	})
}

// Prices the committed usage against the identity the open operation pinned.
func computeEnclaveIntervalOutcome(env operator.Env, ctx context.Context, request *ComputeIntervalSettleRequest, op *model.ComputeOp, seconds int64, end time.Time) (*ComputeOutcome, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	if now.Before(end) {
		return nil, fmt.Errorf("%w: an enclave interval has not ended", ErrComputeLedgerArgs)
	}
	pricePerHourNanoUsd, costPerHourNanoUsd, err := request.PinnedRates(ctx, op)
	if err != nil {
		return nil, err
	}
	if pricePerHourNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: an enclave interval has no pinned hourly price", ErrComputeLedgerArgs)
	}
	amount, err := computeEnclaveUnitPrice(pricePerHourNanoUsd, seconds, int64(time.Hour/time.Second))
	if err != nil {
		return nil, err
	}
	cost, err := computeEnclaveUnitPrice(costPerHourNanoUsd, seconds, int64(time.Hour/time.Second))
	if err != nil {
		return nil, err
	}
	return &ComputeOutcome{
		Units: model.ComputeUnits{Seconds: seconds}, AmountNanoUsd: amount, CostNanoUsd: cost,
		EndTime: end, SettleTime: now,
	}, nil
}

// Releases the hold keyed to the incarnation's immutable requested timestamp when it never became ready.
func ComputeReleaseInterval(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, source ComputeEnclaveChargeSource, at time.Time) (ComputeReleaseState, error) {
	opKey, start, err := computeEnclaveIntervalKey(settings, source, at)
	if err != nil {
		return "", err
	}
	op := &model.ComputeOp{
		OpKey:          opKey,
		NetworkId:      source.NetworkId,
		State:          model.ComputeOpStateVoid,
		Kind:           model.ComputeChargeKindEnclaveRun,
		SubjectRef:     source.EnclaveId,
		SidecarId:      source.SidecarId,
		MemberId:       source.MemberId,
		EnclaveId:      &source.EnclaveId,
		CatalogId:      &source.CatalogId,
		CatalogVersion: source.CatalogVersion,
		Provider:       source.Provider,
		PriceRead:      source.PriceRead,
		StartTime:      start,
	}
	_, stands, err := model.ComputeOpInsertEnclaveVoid(env, ctx, settings, op)
	if err != nil {
		return "", err
	}
	if stands != nil {
		switch stands.State {
		case model.ComputeOpStateOpen, model.ComputeOpStateVoid:
			return ComputeRelease(env, ctx, settings, source.NetworkId, opKey)
		default:
			return ComputeReleaseSettled, nil
		}
	}
	// A cancellation may win before the admission writes its row. Any reservation it made is still tentative.
	computeProjectOpVoid(env, ctx, settings, op)
	return ComputeReleaseReleased, nil
}

// The provider's report for a completed hour of direct egress. ProviderBilled is set from the agreed charge
// schedule together with the report. Cathedral's current offering supplies no such charge schedule.
type ComputeEgressHourRequest struct {
	Source             ComputeEnclaveChargeSource
	At                 time.Time
	Mode               sidecar.EnclaveEgressMode
	ProviderBilled     bool
	EgressByteCount    int64
	PricePerGibNanoUsd int64
	CostPerGibNanoUsd  int64
}

// Books an hour once, keyed to the enclave and incarnation. Overlay modes and providers that do not bill direct
// egress have no charge here.
func ComputeWriteEgressHour(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeEgressHourRequest) (*ComputeWriteAnswer, error) {
	if !request.ProviderBilled || request.Mode != sidecar.EnclaveEgressDirect {
		return &ComputeWriteAnswer{}, nil
	}
	if err := computeEnclaveChargeSourceCheck(request.Source); err != nil {
		return nil, err
	}
	opKey, start, err := ComputeOpKeyForEgressHour(settings, request.Source.EnclaveId, request.Source.Incarnation, request.At)
	if err != nil {
		return nil, err
	}
	const bytesPerGib = 1024 * 1024 * 1024
	amount, err := computeEnclaveUnitPrice(request.PricePerGibNanoUsd, request.EgressByteCount, bytesPerGib)
	if err != nil {
		return nil, err
	}
	cost, err := computeEnclaveUnitPrice(request.CostPerGibNanoUsd, request.EgressByteCount, bytesPerGib)
	if err != nil {
		return nil, err
	}
	if request.EgressByteCount == 0 || amount == 0 {
		return &ComputeWriteAnswer{}, nil
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	end, now := start.Add(settings.EnclaveHostEgressInterval), clock.Now()
	if now.Before(end) {
		return nil, fmt.Errorf("%w: a provider's egress hour has not ended", ErrComputeLedgerArgs)
	}
	source := request.Source
	return ComputeWriteSettled(env, ctx, settings, &ComputeSettledWrite{
		NetworkId:  source.NetworkId,
		OpKey:      opKey,
		Kind:       model.ComputeChargeKindEnclaveHostEgress,
		SubjectRef: source.EnclaveId,
		SidecarId:  source.SidecarId,
		MemberId:   source.MemberId,
		EnclaveId:  &source.EnclaveId,
		CatalogId:  &source.CatalogId,
		Provider:   source.Provider,
		StartTime:  start,
		Outcome: &ComputeOutcome{
			Units: model.ComputeUnits{EgressBytes: request.EgressByteCount}, AmountNanoUsd: amount, CostNanoUsd: cost,
			EndTime: end, SettleTime: now,
		},
	})
}

// Validates immutable attribution before touching a store.
func computeEnclaveChargeSourceCheck(source ComputeEnclaveChargeSource) error {
	var zero operator.Id
	if source.NetworkId == zero || source.EnclaveId == zero || source.SidecarId == zero || source.Incarnation <= 0 ||
		source.Provider <= 0 || source.CatalogId == "" {
		return fmt.Errorf("%w: an enclave charge names its network, incarnation, sponsor, shape and provider", ErrComputeLedgerArgs)
	}
	return nil
}

// The UTC grid key for an incarnation.
func computeEnclaveIntervalKey(settings *model.ComputeLedgerSettings, source ComputeEnclaveChargeSource, at time.Time) (operator.Id, time.Time, error) {
	if err := computeEnclaveChargeSourceCheck(source); err != nil {
		return operator.Id{}, time.Time{}, err
	}
	if settings.EnclaveInterval <= 0 || settings.EnclaveInterval%time.Second != 0 {
		return operator.Id{}, time.Time{}, fmt.Errorf("%w: the enclave grid takes positive whole seconds", ErrComputeLedgerArgs)
	}
	return ComputeOpKeyForInterval(settings, source.EnclaveId, source.Incarnation, at)
}

// Multiplication and conversion in integer nano-USD, rounded up to the smallest billable amount.
func computeEnclaveUnitPrice(pricePerUnit int64, count int64, unitsPerPrice int64) (int64, error) {
	if pricePerUnit < 0 || count < 0 || unitsPerPrice <= 0 {
		return 0, fmt.Errorf("%w: an enclave usage price needs nonnegative counts and rates", ErrComputeLedgerArgs)
	}
	price := new(big.Int).Mul(big.NewInt(pricePerUnit), big.NewInt(count))
	price.Add(price, big.NewInt(unitsPerPrice-1))
	price.Quo(price, big.NewInt(unitsPerPrice))
	if !price.IsInt64() {
		return 0, fmt.Errorf("%w: the enclave usage price is out of range", ErrComputeLedgerArgs)
	}
	return price.Int64(), nil
}

// Rechecks the committed outcome under the booking fence before adding an unsettled charge. A delayed producer
// whose booked operation has already been dropped, including past its Redis memo, cannot replay the charge into
// the projection. The operation outcome committed in an earlier transaction is still authoritative.
func computeEnclaveSettleProjection(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, op *model.ComputeOp) bool {
	db, err := env.Db()
	if err != nil {
		return false
	}
	var projected bool
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		projected = false
		if err := model.ComputeFenceInTx(env, ctx, tx, op.NetworkId); err != nil {
			return err
		}
		stands, err := model.ComputeOpGetInTx(env, ctx, tx, op.NetworkId, op.OpKey)
		if err != nil {
			return err
		}
		if stands.State == model.ComputeOpStateSettled {
			projected = computeSettleScript(env, ctx, settings, model.ComputeHoldPathInterval, nil, stands)
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	return err == nil && projected
}
