// The global enclave meter (§§9.7, 9.9, 11.6 and 14.5). A provider
// observation never starts billing. Only the committed readiness and
// terminal journal entries bound an incarnation's billable time.
package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// ErrEnclaveMeterPending keeps a storage or admission retry separate
// from a positive finding that the balance ran out.
var ErrEnclaveMeterPending = errors.New("enclave meter awaiting ledger confirmation")

// Only the lifecycle owner can supply these witnesses. PinnedRates must
// resolve the original catalog and provider read at creation, never a
// replacement quote. BalanceStopTime returns zero for an uncut window.
// Scheduling preserves the earliest cut even on a later manual stop.
type EnclaveIntervalMeterArgs struct {
	Rooms                 *EnclaveOrchestrator
	PinnedRates           func(context.Context, controller.ComputeEnclaveChargeSource, time.Time) (hourly, cost int64, err error)
	Budgets               controller.ComputeBudgetLines
	BalanceStopTime       func(context.Context, EnclaveIncarnation) (time.Time, error)
	ScheduleBalanceStop   func(context.Context, EnclaveIncarnation, time.Time) error
	ReconcileBalanceStops func(context.Context) error
}

// Use the first hold's ledger and immutable
// attribution for every later slot, including after removal.
type EnclaveIntervalMeter struct {
	args  EnclaveIntervalMeterArgs
	first *EnclaveFirstIntervalAccounting
}

// Require the lifecycle witnesses and the original reservation ledger.
func NewEnclaveIntervalMeter(args *EnclaveIntervalMeterArgs) (*EnclaveIntervalMeter, error) {
	if args == nil || args.Rooms == nil || args.PinnedRates == nil || args.Budgets == nil ||
		args.BalanceStopTime == nil || args.ScheduleBalanceStop == nil || args.ReconcileBalanceStops == nil {
		return nil, ErrEnclaveInvalid
	}
	first, ok := args.Rooms.firstHold.(*EnclaveFirstIntervalAccounting)
	if !ok || first == nil || first.store == nil || first.settings == nil || first.attribution == nil {
		return nil, ErrEnclaveFirstHold
	}
	settings := first.settings
	step := settings.EnclaveInterval
	if step < time.Second || step%time.Second != 0 || settings.OpReleaseAfter <= step ||
		settings.ChargeRetention < settings.OpReleaseAfter || settings.RecoverBatchRowCount <= 0 ||
		int64(settings.OpReleaseAfter/step)+1 > int64(settings.RecoverBatchRowCount) {
		return nil, ErrEnclaveInvalid
	}
	return &EnclaveIntervalMeter{args: *args, first: first}, nil
}

// Fix a cutoff for this pass. An empty page may have a successor.
// A busy incarnation cannot starve the next one. Reconcile once outside
// the leases even when a later page or a different wallet needs a retry.
func (self *EnclaveIntervalMeter) Run(ctx context.Context) error {
	clock, err := self.first.store.env.Clock()
	if err != nil {
		return err
	}
	now := clock.Now().UTC()
	var cursor *EnclaveMeterCandidateCursor
	var firstErr error
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(firstErr, err)
		}
		page, next, err := self.first.store.ListMeterCandidates(ctx, now, self.args.Rooms.settings.SweepMaxCount, cursor)
		if err != nil {
			firstErr = errors.Join(firstErr, err)
			break
		}
		for _, ref := range page {
			if err := self.meter(ctx, ref, now); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if next == nil {
			break
		}
		cursor = next
	}
	return errors.Join(firstErr, self.args.ReconcileBalanceStops(ctx))
}

// Use the ordinary lifecycle lease until removal. Afterwards only the
// retained journal and its separate accounting fence may authorize work.
func (self *EnclaveIntervalMeter) meter(ctx context.Context, ref EnclaveIncarnation, now time.Time) error {
	rooms := self.args.Rooms
	record, err := rooms.Read(ctx, ref)
	if err != nil {
		return err
	}
	if !record.RemovedTime.IsZero() {
		return rooms.withRetainedAccounting(ctx, ref, func(ctx context.Context, window EnclaveRunWindow, check func() error) error {
			return self.meterWindow(ctx, record, &window, now, check)
		})
	}
	_, err = rooms.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		window, err := self.first.store.ReadRunWindow(ctx, ref)
		if err != nil {
			return nil, err
		}
		check := func() error { return lease.check(ctx) }
		return nil, self.meterWindow(ctx, record, window, now, check)
	})
	return err
}

// A verified quote and a single incarnation's durable stop boundary.
// A failed comparison cannot authorize even a replacement hold.
type enclaveMeterRun struct {
	meter   *EnclaveIntervalMeter
	window  *EnclaveRunWindow
	source  controller.ComputeEnclaveChargeSource
	cost    int64
	indexer bool
	check   func() error
}

// Verify the pinned offer and the recorded run window before billing.
func (self *EnclaveIntervalMeter) meterWindow(ctx context.Context, record *EnclaveRecord, window *EnclaveRunWindow, now time.Time, check func() error) error {
	if record == nil || window == nil || record.Ref != window.Ref || !record.CreatedTime.Equal(window.CreatedTime) ||
		record.ShapeId != window.ShapeId || record.Provider != window.Provider || window.RunningFrom.IsZero() ||
		record.SponsorSidecarId != window.SponsorSidecarId || record.PricePerHourNanoUsd != window.PricePerHourNanoUsd ||
		window.RunningFrom.Before(window.CreatedTime) || !window.RunningFrom.Before(now) ||
		record.Role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && record.Role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		return ErrEnclaveConflict
	}
	if !window.RunningUntil.IsZero() && window.RunningUntil.Before(now.Add(-self.first.settings.OpReleaseAfter)) {
		return nil
	}
	source, err := self.first.chargeSource(ctx, window)
	if err != nil {
		return err
	}
	if source.CatalogVersion == nil || source.PriceRead == nil {
		return ErrEnclaveConflict
	}
	// The quote reader receives copies, so it cannot rewrite the evidence being checked.
	member, catalog, read := *source.MemberId, *source.CatalogVersion, *source.PriceRead
	quote := source
	quote.MemberId, quote.CatalogVersion, quote.PriceRead = &member, &catalog, &read
	hourly, cost, err := self.args.PinnedRates(ctx, quote, window.CreatedTime)
	if err != nil {
		return err
	}
	if hourly != window.PricePerHourNanoUsd || cost < 0 {
		return ErrEnclaveConflict
	}
	cut, err := self.args.BalanceStopTime(ctx, window.Ref)
	if err != nil {
		return err
	}
	run := &enclaveMeterRun{
		meter: self, window: window, source: source, cost: cost, check: check,
		indexer: record.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER,
	}
	return run.bill(ctx, now, cut)
}

// Each pass reconsiders the entire recovery horizon. A restarted job
// needs neither a durable page token nor a process-local high-water mark.
type enclaveMeterSlot struct {
	key   operator.Id
	start time.Time
	first bool
}

// Enumerate the UTC intervals intersecting the recovery window.
func enclaveMeterSlots(settings *model.ComputeLedgerSettings, window *EnclaveRunWindow, now, cut time.Time) ([]enclaveMeterSlot, error) {
	if !cut.IsZero() && cut.Before(window.RunningFrom) ||
		!window.RunningUntil.IsZero() && window.RunningUntil.Before(window.RunningFrom) {
		return nil, ErrEnclaveConflict
	}
	ref := window.Ref
	keyAt := func(at time.Time) (operator.Id, time.Time, error) {
		return controller.ComputeOpKeyForInterval(settings, ref.EnclaveId, int64(ref.Incarnation), at)
	}
	_, first, err := keyAt(window.RunningFrom)
	if err != nil {
		return nil, err
	}
	_, expired, err := keyAt(now.Add(-settings.OpReleaseAfter))
	if err != nil {
		return nil, err
	}
	step := settings.EnclaveInterval
	start := maxEnclaveTime(first, expired.Add(step))
	var slots []enclaveMeterSlot
	for !start.After(now) {
		if !start.Equal(first) && (!cut.IsZero() && !start.Before(cut) ||
			!window.RunningUntil.IsZero() && !start.Before(window.RunningUntil)) {
			break
		}
		key, _, err := keyAt(start)
		if err != nil {
			return nil, err
		}
		slots = append(slots, enclaveMeterSlot{key: key, start: start, first: start.Equal(first)})
		start = start.Add(step)
	}
	return slots, nil
}

// The grid boundaries at which the run ended, so the interval that starts
// there is no slot of it. A pass at that instant, or one that crashed between
// persisting a zero-second cut and its release, may have reserved it already.
func enclaveMeterExcluded(settings *model.ComputeLedgerSettings, window *EnclaveRunWindow, now, cut time.Time) []time.Time {
	var boundaries []time.Time
	for _, end := range []time.Time{cut, window.RunningUntil} {
		if end.IsZero() || end.After(now) || !end.After(now.Add(-settings.OpReleaseAfter)) || !end.Equal(end.Truncate(settings.EnclaveInterval)) {
			continue
		}
		if len(boundaries) == 0 || !boundaries[0].Equal(end) {
			boundaries = append(boundaries, end)
		}
	}
	return boundaries
}
