// The wait of a sidecar's own key calls for its authorization log (§10.9's judged row: what is pinned above my tip waits
// until I reach it, and what I cannot reach is withheld). gkm hands a new generation on as soon as another device claimed
// it, so a device often meets one made at a log entry it has yet to read, most of all right after a removal, whose
// rotation another device runs. That device is a moment behind, and nothing is wrong with the key.
//
//	who     the calls that a person's, an agent's or a run's act makes: CurrentRepoKey, RepoKey, EnsureWritable,
//	        DropKey, Rotate and RotateRepo. What a hint runs (SyncRepo, RunPending, DeliverLate) never waits here: a
//	        sync runs again once this client was given a state that reached the pin (followAheadPin), and the next hint,
//	        sync or call takes up the rest
//	wait    the log is asked for the pin (GkmGroupClientArgs.AwaitPin) and the flow runs again from its start once this
//	        client was given a state that reached it, so nothing is judged below its pin, and no pin moves. No group's
//	        lock is held while it waits
//	bound   GkmSettings.AuthPinWaitTimeout for each pin and the caller's ctx. A further wait follows only a state that
//	        reached the pin before it, so the calls end with the log
//	past    the *GkmLogBehindError, an ErrGkmAuthAhead, which says in a person's words how far this device has read
//	never   before the first verified state, on a joining device; under a ctx of withoutGkmPinWait: a config follow, which
//	        itself moves the log it would wait for, the lookups its callbacks make, a read of a config head, whose turn
//	        that follow needs, and the record's loop and pump, whose one goroutine serves every log; and in a
//	        subscriber's round (evs_subscribe_pin_wait.go), whose one goroutine serves every ref. They get
//	        ErrGkmAuthAhead at once and ask again by themselves

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// An object of gkm's pinned above this device's state: ErrGkmAuthAhead with the pin, for the wait to ask the log for.
type gkmPinAheadError struct {
	pin uint64
	// what is pinned there, and the state it met
	detail string
}

// The sentinel's text and what is pinned.
func (self *gkmPinAheadError) Error() string {
	return ErrGkmAuthAhead.Error() + ": " + self.detail
}

// ErrGkmAuthAhead.
func (self *gkmPinAheadError) Unwrap() error {
	return ErrGkmAuthAhead
}

// What format says stands at pin, above this device's state.
func gkmPinAhead(pin uint64, format string, args ...any) error {
	return &gkmPinAheadError{pin: pin, detail: fmt.Sprintf(format, args...)}
}

// A key call that ended because this device's log did not reach the entry a key was made at: an ErrGkmAuthAhead, and the
// caller's own ctx error where that ended the wait. Nothing was read, written or judged for it.
type GkmLogBehindError struct {
	// The entry the key was made at, and the newest one this device has read.
	Needs, Read uint64
	// Why the wait ended.
	Cause error
	ahead error
	ended error
}

// For a person: what is missing, why, and what to do.
func (self *GkmLogBehindError) Error() string {
	return fmt.Sprintf("this device has not read its network's log far enough to use the repo's newest key: the key was made at entry %d and this device has read to entry %d (%v). Try again once this device reaches the network",
		self.Needs, self.Read, self.Cause)
}

// The pin's error, and the caller's ctx error where there is one.
func (self *GkmLogBehindError) Unwrap() []error {
	if self.ended != nil {
		return []error{self.ahead, self.ended}
	}
	return []error{self.ahead}
}

// The context key of withoutGkmPinWait.
type gkmPinWaitOffKey struct{}

// ctx under which no key call waits for the log (the file header's never row).
func withoutGkmPinWait(ctx context.Context) context.Context {
	return context.WithValue(ctx, gkmPinWaitOffKey{}, true)
}

// Whether a call under ctx may wait for a pin. A client given no verified state yet is a joining device's: its follower
// has the log to stand on first, and each state on the way syncs the config repo's keys again (AuthUnconfirmed).
func (self *GkmGroupClient) waitsForPins(ctx context.Context) bool {
	return self.args.AwaitPin != nil && 0 < self.settings.AuthPinWaitTimeout && 0 < self.statePosition.Value() &&
		ctx.Value(gkmPinWaitOffKey{}) == nil && evsPinWaitDeferralOf(ctx) == nil
}

// Runs flow, and again each time the log reached the pin above this device's state that flow ended at (see the file
// header). flow holds no lock on return.
func gkmThroughPins[T any](ctx context.Context, client *GkmGroupClient, flow func() (T, error)) (T, error) {
	for {
		result, err := flow()
		var ahead *gkmPinAheadError
		if err == nil || !errors.As(err, &ahead) || !client.waitsForPins(ctx) {
			return result, err
		}
		if cause := client.awaitPin(ctx, ahead.pin); cause != nil {
			var none T
			return none, &GkmLogBehindError{
				Needs: ahead.pin, Read: client.statePosition.Value(), Cause: cause, ahead: err, ended: ctx.Err(),
			}
		}
	}
}

// Waits until this client was given a state at or past n, asking the log for it. The error is why it was not.
func (self *GkmGroupClient) awaitPin(ctx context.Context, n uint64) error {
	timeout := self.settings.AuthPinWaitTimeout
	defer pauseRequest(ctx)()
	waitCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := self.clock.AfterFunc(timeout, func() {
		cancel(fmt.Errorf("the log did not come within %s", timeout.Round(time.Millisecond)))
	})
	defer stop()
	if self.log.V(1).Enabled() {
		self.log.Infof("[gkm]a key made at entry %d waits for this device's log, which is at %d", n, self.statePosition.Value())
	}
	err := self.args.AwaitPin(waitCtx, n)
	if waitCtx.Err() != nil {
		return context.Cause(waitCtx)
	}
	if err != nil {
		return err
	}
	for {
		position, advanced := self.statePosition.Get()
		if n <= position {
			return nil
		}
		select {
		case <-advanced:
		case <-waitCtx.Done():
			return context.Cause(waitCtx)
		}
	}
}

// After a sync of repoId, begun with this device's log at entry began, that ended with err: one that ended at an entry this
// device had yet to read (§10.9's judged row, "one above my tip waits until I reach it") runs again by itself once
// AuthAdvanced brings a state that reaches it. A rotation's commit hint often comes a moment ahead of the entry it was
// made at, and no hint comes again for it, so the device would hold the older key until the hourly resync. A sync begun
// at or past the entry isn't run again: it waits for something else. Without hints attached the caller's own syncs ask
// again, as for followUnplaced.
func (self *GkmGroupClient) followAheadPin(repoId Id, began uint64, err error) {
	var ahead *gkmPinAheadError
	if !errors.As(err, &ahead) || ahead.pin <= began {
		return
	}
	self.stateLock.Lock()
	ctx := self.hintsCtx
	// the state may have come while the sync ran at the one before it
	reached := self.state != nil && ahead.pin <= self.state.Pin().GetVersion()
	if ctx != nil && !reached {
		self.repoIdAheadPins[repoId] = ahead.pin
	}
	self.stateLock.Unlock()
	if reached {
		self.syncReached(ctx, repoId)
	}
}

// Syncs a repo whose last sync ended at an entry that this device has read since. Never blocks; nothing without hints
// attached, ctx being AttachHints'.
func (self *GkmGroupClient) syncReached(ctx context.Context, repoId Id) {
	if ctx != nil {
		self.hintWork(ctx, "sync", repoId, func() { self.logFlowError("sync at a reached entry", self.SyncRepo(ctx, repoId)) })
	}
}
