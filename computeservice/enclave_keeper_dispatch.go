// Reserve the lifecycle rows without carrying an old installation grant
// or an old payment decision across a lock wait.
package computeservice

import (
	"context"
	"errors"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// Sample the installation and pause state before taking lifecycle locks.
type enclaveDispatchGrant struct {
	allowed bool
	paused  bool
}

// Resolving the current installation and the primary grants can each
// need their own connection. Never do either inside the lifecycle callback.
func (self *EnclaveOrchestrator) sampleDispatch(ctx context.Context, request *EnclaveLaunchRequest, grant *enclaveDispatchGrant) {
	grant.allowed = self.installation.accepts(ctx, request)
	grant.paused = self.paused(ctx)
}

// Use one statement for all three rows, including the case where the
// predecessor is the anchor. A missing row is not a lock conflict.
func lockKeeperDispatch(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation, wait bool) error {
	query := `SELECT incarnation FROM compute_enclave
		WHERE enclave_id=$1 AND network_id=$2 AND incarnation IN (1,$3,$4)
		ORDER BY incarnation FOR UPDATE`
	if !wait {
		query += " NOWAIT"
	}
	locked, err := tx.Exec(ctx, query, ref.EnclaveId, ref.NetworkId, int64(ref.Incarnation-1), int64(ref.Incarnation))
	if err != nil {
		return err
	}
	want := int64(3)
	if ref.Incarnation == 2 {
		want = 2
	}
	if locked.RowsAffected != want {
		return ErrEnclaveConflict
	}
	return nil
}

// A lock probe can be repeated only if that precise statement failed
// before any attempt at dispatch. A failed commit is never retried.
func (self *EnclaveOrchestrator) dispatchLaunch(ctx context.Context, lease *enclaveLease, request *EnclaveLaunchRequest, grant *enclaveDispatchGrant, dispatch func(*EnclaveRecord) error) (*EnclaveRecord, error) {
	self.sampleDispatch(ctx, request, grant)
	if !request.keeperRestart {
		return self.store.change(ctx, lease, dispatch)
	}
	store, ok := self.store.(*EnclaveStore)
	if !ok {
		return nil, ErrEnclaveInvalid
	}
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !grant.allowed || grant.paused {
			break
		}
		var probeErr, readErr error
		lock := func(tx operator.DbTx) error {
			probeErr = lockKeeperDispatch(ctx, tx, lease.ref, false)
			return probeErr
		}
		record, err := store.changeLockedInTx(ctx, lease, lock, func(tx operator.DbTx, current *EnclaveRecord) error {
			if current.State != enclaveCreating || current.VmId != "" {
				return ErrEnclaveConflict
			}
			readErr = store.checkKeeperPredecessor(ctx, tx, current.Ref)
			if readErr != nil {
				return readErr
			}
			if err := lease.check(ctx); err != nil {
				return err
			}
			// READ COMMITTED takes a fresh snapshot for this last statement,
			// including any stop committed during the wallet or lease read.
			grant.paused, readErr = model.ComputeChainStopStandingOn(ctx, tx)
			if readErr != nil {
				return readErr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return dispatch(current)
		})
		if err == nil || probeErr == nil && readErr == nil || ctx.Err() != nil || errors.Is(err, ErrEnclaveLease) {
			return record, err
		}
		if attempt != 0 || probeErr == nil || !errors.Is(err, probeErr) || !errors.Is(err, operator.ErrDbLockTimeout) {
			break
		}
		// Wait once without any provider callback. Validate ownership while
		// holding the locks, release them, then re-authorize from scratch.
		_, err = store.withLockedRecord(ctx, lease, func(tx operator.DbTx) error {
			return lockKeeperDispatch(ctx, tx, lease.ref, true)
		}, func(_ operator.DbTx, current *EnclaveRecord) error {
			if current.State != enclaveCreating || current.VmId != "" {
				return ErrEnclaveConflict
			}
			return nil
		})
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrEnclaveLease) {
				return nil, err
			}
			break
		}
		self.sampleDispatch(ctx, request, grant)
	}
	// No provider call has been attempted. Recheck the lease and state
	// before closing the claim and allowing the caller to release its hold.
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return self.store.change(ctx, lease, func(current *EnclaveRecord) error {
		if current.State != enclaveCreating || current.VmId != "" {
			return ErrEnclaveConflict
		}
		current.VmGone = true
		return self.move(current, enclaveFailed, EnclaveCauseProvisioningRefused)
	})
}
