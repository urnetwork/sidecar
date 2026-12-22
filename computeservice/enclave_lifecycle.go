// Fenced stop, removal and reconciliation of Cathedral rooms. A stop destroys the room. A response
// that merely accepted deletion leaves the incarnation pending until status confirms it is gone.
package computeservice

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Stops the exact authorized incarnation, preserving its identity for a future start.
func (self *EnclaveOrchestrator) Stop(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	return self.terminate(ctx, ref, enclaveStopping)
}

// Removes the latest authorized incarnation after its room is gone.
func (self *EnclaveOrchestrator) Delete(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	return self.terminate(ctx, ref, enclaveDeleting)
}

// Commits the intent before sending its provider action.
func (self *EnclaveOrchestrator) terminate(ctx context.Context, ref EnclaveIncarnation, to protocol.EnclaveState) (*EnclaveRecord, error) {
	read, err := self.store.Read(ctx, ref)
	if err != nil || !read.RemovedTime.IsZero() {
		return read, err
	}
	record, err := self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		record, err := self.intentionalStop(ctx, lease, func(record *EnclaveRecord) error {
			if to == enclaveStopping && (record.State == enclaveStopped || record.State == enclaveFailed) {
				return nil
			}
			if record.State == enclaveRequested {
				record.VmGone = true
			}
			return self.move(record, to, EnclaveCauseNone)
		})
		if err != nil {
			return record, err
		}
		return self.cleanup(ctx, lease, record)
	})
	if errors.Is(err, ErrEnclaveLease) {
		if store, ok := self.store.(*EnclaveStore); ok {
			if revokeErr := store.withdrawBalanceRestart(ctx, ref, self.settings.ProviderTimeout); revokeErr != nil {
				return record, errors.Join(err, revokeErr)
			}
		}
	}
	return record, err
}

// Rechecks timeouts, an active room's provider status and an unfinished destruction. It has no
// path that creates a room or moves a provider-booted room into running.
func (self *EnclaveOrchestrator) Reconcile(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	read, err := self.store.Read(ctx, ref)
	if err != nil || !read.RemovedTime.IsZero() {
		return read, err
	}
	return self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		reachable := self.installation.reachable(ctx)
		record, err := self.store.change(ctx, lease, func(record *EnclaveRecord) error {
			if expired, err := self.expire(record); expired || err != nil {
				return err
			}
			if record.State < enclaveCreating || enclaveRunning < record.State || record.VmId == "" || record.VmGone {
				return nil
			}
			callCtx, cancel := context.WithTimeout(ctx, self.settings.ProviderTimeout)
			defer cancel()
			if !reachable {
				return ErrEnclaveProvider
			}
			vm, err := self.provider.VmStatus(callCtx, record.VmId)
			if err != nil || vm == nil || vm.VmId != record.VmId {
				return ErrEnclaveProvider
			}
			switch vm.State {
			case ComputeVmCreating, ComputeVmRunning:
				return nil
			case ComputeVmDeleted, ComputeVmLost:
				record.VmGone = true
			case ComputeVmStopped:
				// The provider stopped it without a broker stop. The room may still need destruction.
			default:
				return ErrEnclaveProvider
			}
			return self.move(record, enclaveFailed, EnclaveCauseProviderLost)
		})
		if err != nil {
			return record, err
		}
		return self.cleanup(ctx, lease, record)
	})
}

// Applies the timeout before another provisioning milestone can advance an expired incarnation.
func (self *EnclaveOrchestrator) expire(record *EnclaveRecord) (bool, error) {
	timeout, timed := self.settings.Enclave.StateTimeout(record.State)
	if !timed || self.clock.Now().Before(record.StateTime.Add(timeout)) {
		return false, nil
	}
	if record.State == enclaveRequested {
		record.VmGone = true
	}
	return true, self.move(record, enclaveFailed, EnclaveCauseTimeout)
}

// Whether a stopping room is kept a little longer: it ran, so its incarnation holds an admission, which only it or its
// sponsor's device can revoke, and the grace from its stop has not passed. A removal waits for nothing, since the
// approving device revoked the incarnation first.
func (self *EnclaveOrchestrator) awaitsRevocation(ctx context.Context, record *EnclaveRecord) bool {
	return record.State == enclaveStopping && !record.VmGone && !record.LastSeenTime.IsZero() && self.admitted != nil &&
		self.clock.Now().Before(record.StateTime.Add(self.settings.StopGrace)) && self.admitted(ctx, record.Ref)
}

// Releases a pre-running hold and finishes an already committed destruction intent. The store
// checks the fence while issuing a delete against the immutable room id.
func (self *EnclaveOrchestrator) cleanup(ctx context.Context, lease *enclaveLease, record *EnclaveRecord) (*EnclaveRecord, error) {
	switch record.State {
	case enclaveStopping, enclaveDeleting, enclaveFailed, enclaveStopped:
	default:
		return record, nil
	}

	var releaseErr error
	if record.LastSeenTime.IsZero() {
		releaseErr = self.firstHold.Release(ctx, record)
	}
	if self.monthly != nil {
		// a stop, a removal, or a failure the enclave won't run on from ends its month (§48.13)
		releaseErr = errors.Join(releaseErr, self.monthly.Ended(ctx, record))
	}
	if !record.VmGone && record.VmId == "" {
		return record, errors.Join(ErrEnclaveRoomUnknown, releaseErr)
	}
	if record.VmGone && (record.State == enclaveFailed || record.State == enclaveStopped) {
		return record, releaseErr
	}

	if self.awaitsRevocation(ctx, record) {
		// The next pass over stopping rooms asks again.
		return record, releaseErr
	}
	if !record.VmGone && !self.installation.reachable(ctx) {
		return record, errors.Join(ErrEnclaveProvider, releaseErr)
	}
	cleaned, err := self.store.change(ctx, lease, func(current *EnclaveRecord) error {
		if current.State != record.State || current.VmId != record.VmId {
			return ErrEnclaveConflict
		}
		if !current.VmGone {
			callCtx, cancel := context.WithTimeout(ctx, self.settings.ProviderTimeout)
			defer cancel()
			if err := self.provider.DeleteVm(callCtx, current.VmId); err != nil {
				return ErrEnclaveProvider
			}
			vm, err := self.provider.VmStatus(callCtx, current.VmId)
			if err != nil || vm == nil || vm.VmId != current.VmId {
				return ErrEnclaveProvider
			}
			if vm.State != ComputeVmDeleted && vm.State != ComputeVmLost {
				return nil
			}
			current.VmGone = true
		}
		switch current.State {
		case enclaveStopping:
			return self.move(current, enclaveStopped, EnclaveCauseNone)
		case enclaveDeleting:
			if releaseErr != nil {
				return nil
			}
			if err := self.move(current, enclaveDeleted, EnclaveCauseNone); err != nil {
				return err
			}
			current.RemovedTime = current.StateTime
		}
		return nil
	})
	if cleaned == nil {
		cleaned = record
	}
	return cleaned, errors.Join(releaseErr, err)
}

// Removes an expired batch of already-removed incarnations and their events.
func (self *EnclaveOrchestrator) SweepRemoved(ctx context.Context) (int64, error) {
	before := self.clock.Now().UTC().Add(-self.settings.RemovedRetention)
	limit := self.settings.SweepMaxCount
	from := self.sweepCursor.Load()
	cursor := from
	defer func() { self.sweepCursor.CompareAndSwap(from, cursor) }()

	var count int64
	// Bound each pass to two candidate pages and continue from its last attempt next time.
	for range 2 {
		candidates, err := self.retention.expiredIncarnations(ctx, before, limit, cursor)
		if err != nil {
			return count, err
		}
		if len(candidates) == 0 {
			if cursor == nil {
				break
			}
			cursor = nil
			continue
		}
		for _, candidate := range candidates {
			deleted, err := self.sweepCandidate(ctx, candidate, before)
			if err != nil {
				return count, err
			}
			cursor = &candidate
			if deleted {
				count++
				if count == int64(limit) {
					return count, nil
				}
			}
		}
		if len(candidates) < limit {
			cursor = nil
			break
		}
	}
	return count, nil
}

func (self *EnclaveOrchestrator) sweepCandidate(ctx context.Context, candidate enclaveSweepCandidate, before time.Time) (bool, error) {
	lease, err := self.tryLease(ctx, candidate.ref.EnclaveId)
	if err != nil || lease == nil {
		return false, err
	}
	defer self.releaseLease(ctx, lease)
	return self.retention.sweep(ctx, candidate.ref, lease, before)
}
