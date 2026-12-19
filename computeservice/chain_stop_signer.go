// The isolated signer sees only the current operator revision. The broker never reads the signer's store.
// Repeated reports of an independent watcher incident set the primary until the signer itself is restarted.
package computeservice

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// No database transaction is held during a call to the isolated payer.
type computeChainStopControl interface {
	Status(ctx context.Context) (*model.ComputeChainStopState, error)
	Acknowledge(ctx context.Context, revision int64) error
	Set(ctx context.Context, by string, reason string) (*model.ComputeChainStopState, error)
}

// Retry the primary's current revision on every poll, even after acknowledgment, to collect any new signer stop.
// If a watcher incident arrives while running, propagate the newly raised stop in this same pass.
func computeSyncSignerStop(ctx context.Context, stop computeChainStopControl, client SearchSignerOperatorClient) error {
	current, err := stop.Status(ctx)
	if err != nil {
		return err
	}
	for {
		revision := current.Revision
		answer, deliveryErr := client.OperatorStop(ctx, revision)
		// The watcher's incident survives a concurrent operator clear or a
		// delayed answer. Set is idempotent while the primary is stopped.
		if answer != nil && answer.Revision != nil && answer.GetRevision() >= 0 && answer.GetAutomaticStop() {
			current, err = stop.Set(ctx, "searchsigner", "search payer watcher raised an independent stop")
			if err != nil {
				return err
			}
			if current.Revision%2 == 0 {
				return errors.New("the search payer incident did not stop new payments")
			}
		}
		if deliveryErr != nil {
			return deliveryErr
		}
		if answer == nil || answer.Revision == nil || answer.GetRevision() != revision {
			return errors.New("signer did not acknowledge the pending operator revision")
		}
		if current.Revision != revision {
			continue
		}
		if current.SignerRevision == revision {
			return nil
		}
		return stop.Acknowledge(ctx, revision)
	}
}

// The operator channel runs even during a Redis outage. No ticket lease or admission controls this path.
func (self *ComputeEngine) syncSignerStops(ctx context.Context, client SearchSignerOperatorClient, interval time.Duration) {
	for ctx.Err() == nil {
		if err := self.syncSignerStop(ctx, client); err != nil && ctx.Err() == nil {
			self.alarm("compute_chain_stop_delivery", "the search signer has not acknowledged the operator decision")
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(interval):
		}
	}
}

// Read a fresh grant each pass. A temporarily unavailable primary must never cause a synthetic clear.
func (self *ComputeEngine) syncSignerStop(ctx context.Context, client SearchSignerOperatorClient) error {
	env := self.Env()
	if env == nil {
		return model.ErrComputeChainStopUnreadable
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	stop := NewComputeChainStop(db)
	err = computeSyncSignerStop(ctx, stop, client)
	if paused, readErr := stop.Standing(ctx); readErr == nil && paused {
		self.alarm(ComputeAlarmChainStopped, "operator or watcher has stopped new chain signatures")
	} else if err == nil {
		err = readErr
	}
	return err
}
