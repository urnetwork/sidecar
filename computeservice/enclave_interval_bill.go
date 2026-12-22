// One incarnation's running intervals, in time order. Each operation uses
// the lifecycle identity and the UTC grid key across repairs and retries.
package computeservice

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// Revisit the running intervals in order and honor the earliest funded cut.
func (self *enclaveMeterRun) bill(ctx context.Context, now, cut time.Time) error {
	first := self.meter.first
	// A crash between persisting a zero-second cut and releasing the
	// reservation must not leave a hold on the excluded grid boundary.
	if !cut.IsZero() && !cut.After(now) && cut.After(now.Add(-first.settings.OpReleaseAfter)) && cut.Equal(cut.Truncate(first.settings.EnclaveInterval)) {
		if err := self.check(); err != nil {
			return err
		}
		key, _, err := controller.ComputeOpKeyForInterval(first.settings, self.source.EnclaveId, self.source.Incarnation, cut)
		if err != nil {
			return err
		}
		if _, err := controller.ComputeRelease(first.store.env, ctx, first.settings, self.source.NetworkId, key); err != nil {
			return err
		}
	}
	slots, err := enclaveMeterSlots(first.settings, self.window, now, cut)
	if err != nil || len(slots) == 0 {
		return err
	}
	keys := make(map[operator.Id]time.Time, len(slots))
	for _, slot := range slots {
		keys[slot.key] = slot.start
	}
	booked, err := model.ComputeBookedEnclaveIntervals(first.store.env, ctx, self.source.NetworkId, keys)
	if err != nil {
		return err
	}
	for _, slot := range slots {
		if booked[slot.key] {
			continue
		}
		if err := self.check(); err != nil {
			return err
		}
		done, limit, err := self.reserve(ctx, slot)
		if err != nil {
			return err
		}
		if done {
			continue
		}
		if !limit.IsZero() && (cut.IsZero() || limit.Before(cut)) {
			cut = limit
			if self.window.RunningUntil.IsZero() || cut.Before(self.window.RunningUntil) {
				if err := self.recordCut(ctx, cut); err != nil {
					return err
				}
			}
		}
		if err := self.check(); err != nil {
			return err
		}
		end := self.end(slot, cut)
		if now.Before(end) {
			// Keep the confirmed reservation until the slot closes.
			return nil
		}
		if err := self.settle(ctx, slot, end); err != nil {
			return err
		}
		if !cut.IsZero() && !cut.After(end) {
			break
		}
	}
	return self.check()
}

// Only the immutable first reservation moves at readiness. A later
// reservation may be clipped, held for retry or already finished.
func (self *enclaveMeterRun) reserve(ctx context.Context, slot enclaveMeterSlot) (bool, time.Time, error) {
	first := self.meter.first
	if slot.first {
		answer, err := controller.ComputeTransferFirstInterval(first.store.env, ctx, first.settings, &controller.ComputeFirstIntervalTransferRequest{
			Source: self.source, RequestedAt: self.window.CreatedTime, RunningFrom: self.window.RunningFrom,
			Budgets: self.meter.args.Budgets,
		})
		if err != nil {
			return false, time.Time{}, err
		}
		if answer == nil || answer.OpKey != slot.key || !answer.StartTime.Equal(slot.start) {
			return false, time.Time{}, ErrEnclaveConflict
		}
		switch answer.State {
		case model.ComputeFirstIntervalTransferred:
			return false, time.Time{}, nil
		case model.ComputeFirstIntervalFinished:
			return true, time.Time{}, nil
		default:
			return false, time.Time{}, ErrEnclaveMeterPending
		}
	}
	answer, err := controller.ComputeHoldInterval(first.store.env, ctx, first.settings, &controller.ComputeIntervalHoldRequest{
		Source: self.source, At: slot.start, PricePerHourNanoUsd: self.window.PricePerHourNanoUsd,
		Mode: model.ComputeIntervalHoldRunning, Indexer: self.indexer, Budgets: self.meter.args.Budgets,
	})
	if err != nil {
		return false, time.Time{}, err
	}
	return enclaveMeterReservation(slot, answer, first.settings.EnclaveInterval)
}

// Validate the hold identity and derive the affordable end of a partial slot.
func enclaveMeterReservation(slot enclaveMeterSlot, answer *controller.ComputeIntervalHoldAnswer, interval time.Duration) (bool, time.Time, error) {
	if answer == nil || answer.ComputeHoldAnswer == nil || answer.IntervalRowPending {
		return false, time.Time{}, ErrEnclaveMeterPending
	}
	if answer.OpKey != slot.key || answer.Admitted && (!answer.StartTime.Equal(slot.start) || answer.Refusal != nil || answer.Finished) {
		return false, time.Time{}, ErrEnclaveConflict
	}
	if answer.Finished {
		return true, time.Time{}, nil
	}
	if answer.BalanceLimited {
		if answer.AffordableSeconds < 0 || answer.AffordableSeconds >= int64(interval/time.Second) ||
			!answer.Admitted && (answer.AffordableSeconds != 0 || answer.Refusal == nil || answer.Refusal.Reason != controller.ComputeRefusalBalance) {
			return false, time.Time{}, ErrEnclaveConflict
		}
		return false, slot.start.Add(time.Duration(answer.AffordableSeconds) * time.Second), nil
	}
	if !answer.Admitted || answer.AffordableSeconds != int64(interval/time.Second) {
		return false, time.Time{}, ErrEnclaveMeterPending
	}
	return false, time.Time{}, nil
}

// The schedule call only persists the deadline. Cleanup and any new
// admission run outside this lease and cannot extend the billed period.
func (self *enclaveMeterRun) recordCut(ctx context.Context, cut time.Time) error {
	if err := self.check(); err != nil {
		return err
	}
	return self.meter.args.ScheduleBalanceStop(ctx, self.window.Ref, cut)
}

// Clip the grid interval at the first confirmed stop or funding deadline.
func (self *enclaveMeterRun) end(slot enclaveMeterSlot, cut time.Time) time.Time {
	end := slot.start.Add(self.meter.first.settings.EnclaveInterval)
	if closed := self.window.RunningUntil; !closed.IsZero() && closed.Before(end) {
		end = closed
	}
	if !cut.IsZero() && cut.Before(end) {
		end = cut
	}
	return end
}

// Check the original offer again against the operation actually being settled.
func (self *enclaveMeterRun) rates(ctx context.Context, op *model.ComputeOp) (int64, int64, error) {
	source := self.source
	if op == nil || op.SubjectRef != source.EnclaveId || op.SidecarId != source.SidecarId ||
		op.NetworkId != source.NetworkId || op.Provider != source.Provider ||
		op.MemberId == nil || *op.MemberId != *source.MemberId || op.CatalogId == nil || *op.CatalogId != source.CatalogId ||
		op.PriceRead == nil || *op.PriceRead != *source.PriceRead ||
		op.CatalogVersion == nil || *op.CatalogVersion != *source.CatalogVersion {
		return 0, 0, ErrEnclaveConflict
	}
	if err := self.check(); err != nil {
		return 0, 0, err
	}
	return self.window.PricePerHourNanoUsd, self.cost, ctx.Err()
}

// Release subsecond holds and settle longer intervals at the pinned rates.
func (self *enclaveMeterRun) settle(ctx context.Context, slot enclaveMeterSlot, end time.Time) error {
	first := self.meter.first
	from := maxEnclaveTime(slot.start, self.window.RunningFrom)
	if end.Sub(from) < time.Second {
		_, err := controller.ComputeReleaseInterval(first.store.env, ctx, first.settings, self.source, slot.start)
		return err
	}
	answer, err := controller.ComputeSettleInterval(first.store.env, ctx, first.settings, &controller.ComputeIntervalSettleRequest{
		Source: self.source, At: slot.start, RunningFrom: from, RunningUntil: end, PinnedRates: self.rates,
	})
	if err != nil {
		return err
	}
	if answer == nil || answer.State == controller.ComputeSettleSettled && !answer.Projected {
		return ErrEnclaveMeterPending
	}
	return nil
}
