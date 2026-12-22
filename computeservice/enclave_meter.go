package computeservice

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// EnclaveFirstIntervalAttribution supplies the verified BAL attribution pinned at admission.
// It must return the same attribution for the exact incarnation and requested time on every
// replay, including when membership or catalog data has changed.
type EnclaveFirstIntervalAttribution func(context.Context, EnclaveIncarnation, time.Time) (controller.ComputeEnclaveChargeSource, error)

// EnclaveFirstIntervalAccounting implements EnclaveFirstHold over the orchestrator's granted Env.
// The first hold rebuilds an absent or marked projection, as a call's hold does: an enclave may be
// the first thing a network's credits pay for, and a refused first hold fails its incarnation.
// A transfer leaves the rebuild to the meter's next hold.
type EnclaveFirstIntervalAccounting struct {
	store       *EnclaveStore
	settings    *model.ComputeLedgerSettings
	attribution EnclaveFirstIntervalAttribution
}

// NewEnclaveFirstIntervalAccounting binds the first hold and transfer to the same ledger settings
// and immutable attribution source.
func NewEnclaveFirstIntervalAccounting(env operator.Env, settings *model.ComputeLedgerSettings, attribution EnclaveFirstIntervalAttribution) (*EnclaveFirstIntervalAccounting, error) {
	if env == nil || settings == nil || attribution == nil {
		return nil, ErrEnclaveInvalid
	}
	return &EnclaveFirstIntervalAccounting{
		store: NewEnclaveStore(env), settings: settings, attribution: attribution,
	}, nil
}

// The ledger's own refusal of a first interval, kept so the broker answers the device with its reason.
type enclaveHoldRefusedError struct {
	refusal *controller.ComputeRefusal
}

// The reason alone, one of the ledger's closed set.
func (self *enclaveHoldRefusedError) Error() string {
	return fmt.Sprintf("%v: %s", ErrEnclaveFirstHold, self.refusal.Reason)
}

// A refused hold is a failed first hold.
func (self *enclaveHoldRefusedError) Unwrap() error {
	return ErrEnclaveFirstHold
}

// Hold reserves the entire first interval before the orchestrator can dispatch the provider call.
func (self *EnclaveFirstIntervalAccounting) Hold(ctx context.Context, record *EnclaveRecord) error {
	window, err := self.readRecordWindow(ctx, record)
	if err != nil {
		return err
	}
	if window.State != enclaveRequested {
		return ErrEnclaveConflict
	}
	source, err := self.chargeSource(ctx, window)
	if err != nil {
		return err
	}
	answer, err := controller.ComputeHoldInterval(self.store.env, ctx, self.settings, &controller.ComputeIntervalHoldRequest{
		Source: source, At: window.CreatedTime, PricePerHourNanoUsd: window.PricePerHourNanoUsd,
		Mode:    model.ComputeIntervalHoldRequested,
		Indexer: record.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER,
		// The interval counts to no budget. A network whose policy names its own has its calls refused, not miscounted.
		Budgets: computeCountedBudgets(self.settings, false),
	})
	if err != nil {
		return err
	}
	if answer != nil && answer.ComputeHoldAnswer != nil && !answer.Admitted && answer.Refusal != nil {
		return &enclaveHoldRefusedError{refusal: answer.Refusal}
	}
	if answer == nil || answer.ComputeHoldAnswer == nil || !answer.Admitted || answer.Finished ||
		answer.IntervalRowPending || answer.AffordableSeconds != int64(self.settings.EnclaveInterval/time.Second) {
		return fmt.Errorf("%w: the requested reservation is unconfirmed", ErrEnclaveFirstHold)
	}
	return nil
}

// Release closes the original key after a committed stop or failure that precedes readiness.
func (self *EnclaveFirstIntervalAccounting) Release(ctx context.Context, record *EnclaveRecord) error {
	window, err := self.readRecordWindow(ctx, record)
	if err != nil {
		return err
	}
	if !window.RunningFrom.IsZero() {
		return ErrEnclaveConflict
	}
	switch window.State {
	case enclaveStopping, enclaveStopped, enclaveDeleting, enclaveDeleted, enclaveFailed:
	default:
		return ErrEnclaveConflict
	}
	source, err := self.chargeSource(ctx, window)
	if err != nil {
		return err
	}
	state, err := controller.ComputeReleaseInterval(self.store.env, ctx, self.settings, source, window.CreatedTime)
	if err != nil {
		return err
	}
	if state != controller.ComputeReleaseReleased {
		return fmt.Errorf("%w: the requested reservation could not be closed", ErrEnclaveConflict)
	}
	return nil
}

func (self *EnclaveFirstIntervalAccounting) readRecordWindow(ctx context.Context, record *EnclaveRecord) (*EnclaveRunWindow, error) {
	if record == nil {
		return nil, ErrEnclaveInvalid
	}
	window, err := self.store.ReadRunWindow(ctx, record.Ref)
	if err != nil {
		return nil, err
	}
	if !window.CreatedTime.Equal(record.CreatedTime) {
		return nil, ErrEnclaveConflict
	}
	return window, nil
}

func (self *EnclaveFirstIntervalAccounting) chargeSource(ctx context.Context, window *EnclaveRunWindow) (controller.ComputeEnclaveChargeSource, error) {
	source, err := self.attribution(ctx, window.Ref, window.CreatedTime)
	if err != nil {
		return controller.ComputeEnclaveChargeSource{}, err
	}
	ref := window.Ref
	if window.Provider != ComputeProviderIdCathedral || source.Provider != int16(ComputeProviderCodeCathedral) ||
		source.NetworkId != ref.NetworkId || source.EnclaveId != ref.EnclaveId || source.Incarnation != int64(ref.Incarnation) ||
		source.SidecarId != window.SponsorSidecarId || source.MemberId == nil || *source.MemberId == (operator.Id{}) ||
		source.CatalogId != window.ShapeId {
		return controller.ComputeEnclaveChargeSource{}, fmt.Errorf("%w: first interval attribution differs from the verified incarnation", ErrEnclaveConflict)
	}
	return source, nil
}

// TransferFirstInterval makes one attempt after committed readiness, including recovery of a stopped
// incarnation. Held requests a retry. Transferred confirms the original reserve at the running slot,
// and Finished recognizes that slot's terminal claim. Retry with the original reference while the
// ledger retains its claims and the ordinary lifecycle lease remains available.
func (self *EnclaveOrchestrator) TransferFirstInterval(ctx context.Context, ref EnclaveIncarnation) (*controller.ComputeFirstIntervalTransferAnswer, error) {
	accounting, ok := self.firstHold.(*EnclaveFirstIntervalAccounting)
	if !ok || accounting == nil {
		return nil, ErrEnclaveFirstHold
	}
	var answer *controller.ComputeFirstIntervalTransferAnswer
	_, err := self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		var err error
		answer, err = accounting.transfer(ctx, lease)
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// Transfers the first reservation after removal using the incarnation's verified closed window.
// Held requests another attempt with the same reference.
func (self *EnclaveOrchestrator) TransferRetainedFirstInterval(ctx context.Context, ref EnclaveIncarnation) (*controller.ComputeFirstIntervalTransferAnswer, error) {
	accounting, ok := self.firstHold.(*EnclaveFirstIntervalAccounting)
	if !ok || accounting == nil {
		return nil, ErrEnclaveFirstHold
	}
	var answer *controller.ComputeFirstIntervalTransferAnswer
	err := self.withRetainedAccounting(ctx, ref, func(ctx context.Context, window EnclaveRunWindow, check func() error) error {
		var err error
		answer, err = accounting.transferWindow(ctx, &window, check)
		return err
	})
	if err != nil {
		return nil, err
	}
	return answer, nil
}

func (self *EnclaveFirstIntervalAccounting) transfer(ctx context.Context, lease *enclaveLease) (*controller.ComputeFirstIntervalTransferAnswer, error) {
	window, err := self.store.ReadRunWindow(ctx, lease.ref)
	if err != nil {
		return nil, err
	}
	check := func() error { return lease.check(ctx) }
	answer, err := self.transferWindow(ctx, window, check)
	if err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	return answer, nil
}

func (self *EnclaveFirstIntervalAccounting) transferWindow(ctx context.Context, window *EnclaveRunWindow, check func() error) (*controller.ComputeFirstIntervalTransferAnswer, error) {
	if window.RunningFrom.IsZero() {
		return nil, ErrEnclaveConflict
	}
	source, err := self.chargeSource(ctx, window)
	if err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	return controller.ComputeTransferFirstInterval(self.store.env, ctx, self.settings, &controller.ComputeFirstIntervalTransferRequest{
		Source: source, RequestedAt: window.CreatedTime, RunningFrom: window.RunningFrom,
	})
}
