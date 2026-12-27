// The retry loop of what api left unanswered: the pending removals (identity_remove_api.go), the pending statements
// (identity_pending.go) and the pending binding (identity_binding_retry.go), each with a loop of its own. On the Sidecar's
// clock, so a test moves it.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// One loop at a time.
type sidecarRetryLoop struct {
	stateLock sync.Mutex
	// closed as the running loop ends; nil while none runs
	running chan struct{}
	// whether a post left something unanswered while the loop ran, so it goes round once more
	again bool
}

// Runs round after every interval until it leaves nothing, the identity is gone, or the Sidecar's context ends. A call
// while the loop runs sends it round once more; one before the Sidecar runs does nothing.
func (self *sidecarRetryLoop) start(sidecar *Sidecar, interval time.Duration, round func(ctx context.Context) (left bool, err error)) {
	ctx := sidecar.ctx
	if ctx == nil {
		return
	}
	self.stateLock.Lock()
	if self.running != nil {
		self.again = true
		self.stateLock.Unlock()
		return
	}
	running := make(chan struct{})
	self.running = running
	self.again = false
	self.stateLock.Unlock()
	// Ends the loop, unless it is to go round once more: with nothing left, a call since the last round asked for
	// another. The check and the end are one hold of the lock, so a call never finds the loop running once the loop
	// has decided to end, and a record that call left is never stranded.
	end := func(force bool) bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !force && self.again {
			self.again = false
			return false
		}
		self.running = nil
		self.again = false
		close(running)
		return true
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				end(true)
				return
			case <-sidecar.clock.After(interval):
			}
			left, err := round(ctx)
			if errors.Is(err, ErrSidecarNoIdentity) {
				end(true)
				return
			}
			if !left && err == nil && end(false) {
				return
			}
		}
	}()
}
