package controller

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// The incarnation's immutable requested time and first committed running transition. The lifecycle owner
// supplies both from its leased history. It waits for
// transfer before separately holding, settling or releasing the destination, or releasing the requested slot.
type ComputeFirstIntervalTransferRequest struct {
	Source      ComputeEnclaveChargeSource
	RequestedAt time.Time
	RunningFrom time.Time
	Budgets     ComputeBudgetLines
}

// The first running slot. Held requests a storage or projection retry.
type ComputeFirstIntervalTransferAnswer struct {
	model.ComputeFirstIntervalTransferResult
	OpKey      operator.Id
	StartTime  time.Time
	RetryAfter time.Duration
}

// Carries the admitted reservation across the UTC grid without repricing it. Readiness in the same slot
// keeps the same operation. Finished recognizes an exact terminal destination.
func ComputeTransferFirstInterval(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings,
	request *ComputeFirstIntervalTransferRequest) (*ComputeFirstIntervalTransferAnswer, error) {
	if request == nil || request.RequestedAt.IsZero() || request.RunningFrom.Before(request.RequestedAt) {
		return nil, fmt.Errorf("%w: first interval transfer requires ordered lifecycle times", ErrComputeLedgerArgs)
	}
	fromKey, fromStart, err := computeEnclaveIntervalKey(settings, request.Source, request.RequestedAt)
	if err != nil {
		return nil, err
	}
	toKey, toStart, err := computeEnclaveIntervalKey(settings, request.Source, request.RunningFrom)
	if err != nil {
		return nil, err
	}
	if err := computeIntervalRetentionCheck(env, settings, fromStart); err != nil {
		return nil, err
	}
	source := request.Source
	original := &model.ComputeOp{
		OpKey: fromKey, NetworkId: source.NetworkId, Kind: model.ComputeChargeKindEnclaveRun,
		SubjectRef: source.EnclaveId, EnclaveId: &source.EnclaveId, SidecarId: source.SidecarId,
		MemberId: source.MemberId, CatalogId: &source.CatalogId, CatalogVersion: source.CatalogVersion,
		Provider: source.Provider, PriceRead: source.PriceRead, StartTime: fromStart,
	}
	attempt := func() (*model.ComputeFirstIntervalTransferResult, error) {
		rowCtx, cancel := context.WithTimeout(ctx, settings.OpRowWriteMaxTime)
		defer cancel()
		return model.ComputeOpTransferFirstInterval(env, rowCtx, settings, original, toKey, toStart)
	}
	result, err := attempt()
	if err != nil {
		return nil, err
	}
	if result.State == model.ComputeFirstIntervalHeld && request.Budgets != nil {
		projection, err := model.ComputeProjectionRead(env, ctx, source.NetworkId)
		if err == nil && (!projection.Present || projection.Marked) {
			if rebuilt, err := ComputeRebuild(env, ctx, settings, source.NetworkId, request.Budgets); err == nil && rebuilt {
				result, err = attempt()
				if err != nil {
					return nil, err
				}
			}
		}
	}
	answer := &ComputeFirstIntervalTransferAnswer{
		ComputeFirstIntervalTransferResult: *result, OpKey: toKey, StartTime: toStart,
	}
	if result.State == model.ComputeFirstIntervalHeld {
		answer.RetryAfter = settings.HeldRetry
	}
	return answer, nil
}
