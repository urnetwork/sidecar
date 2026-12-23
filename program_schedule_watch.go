//go:build !ios_extension && !sidecar_http

// Follow the active schedules of a single approved runner. The host owns
// its lifetime. Losing the verified vault or device disarms every timer.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
)

// The writer can see a signed version before the store subscription can.
// Notify local watches promptly for a new activation, narrowing or off
// version. Coalesce updates without running callbacks under a lock.
type programScheduleChanges struct {
	lock     sync.Mutex
	watchers map[chan struct{}]bool
}

// Register before reading the first snapshot. The watch owns its channel.
func (self *programScheduleChanges) listen(changes chan struct{}) func() {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.watchers == nil {
		self.watchers = map[chan struct{}]bool{}
	}
	self.watchers[changes] = true
	return func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		delete(self.watchers, changes)
	}
}

// One buffered invalidation is sufficient to trigger a complete read.
func (self *programScheduleChanges) changed() {
	self.lock.Lock()
	defer self.lock.Unlock()
	for ch := range self.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// One terminal or skipped occurrence, a refusal before a claim, or the first
// of a series of reads that failed. The host relays these to the person's UI
// and never to the support log.
type ProgramScheduleNotice struct {
	ScheduleId Id
	Result     ProgramScheduleResult
	Err        error
}

// A finished activation remains registered until replaced. Unrelated
// vault updates may never turn a terminal refusal into another attempt.
type programScheduleWatch struct {
	activation Id
	head       Id
	changes    chan struct{}
	// The run held at its start, which the next activation takes over (program_schedule_pause.go).
	hold *programScheduleHold
}

// The schedule was approved again, so the timer of its earlier approval is over. ErrProgramScheduleRefused too, in its words.
var errProgramScheduleReplaced = fmt.Errorf("%w", ErrProgramScheduleRefused)

// A worker sends results serially to the owner's report callback. Its
// channel stays open when idle and closes when the schedule goes off. A run
// that stopped or reached its pause limit has used up its own occurrence, and
// the trigger's next one still comes due (§29.10).
func (self *ProgramScheduler) follow(ctx context.Context, id Id, watch *programScheduleWatch, events chan<- ProgramScheduleNotice) {
	send := func(notice ProgramScheduleNotice) {
		select {
		case events <- notice:
		case <-ctx.Done():
		}
	}
	// a template's first run comes before any occurrence of its trigger (§41.7)
	self.installFirst(ctx, id, send)
	err := self.watchSchedule(ctx, id, watch.changes, func(result ProgramScheduleResult, err error) bool {
		ended := result.Outcome == ProgramScheduleStopped || result.Outcome == ProgramSchedulePausedTimeout
		if ctx.Err() != nil || err != nil && !ended {
			return err == nil
		}
		if result.Outcome != "" {
			send(ProgramScheduleNotice{ScheduleId: id, Result: result, Err: err})
		}
		return true
	}, func(err error) {
		send(ProgramScheduleNotice{ScheduleId: id, Err: err})
	})
	// a replaced approval's timer refuses nothing of the person's: the new approval has its own
	if err != nil && ctx.Err() == nil && !errors.Is(err, errProgramScheduleReplaced) {
		send(ProgramScheduleNotice{ScheduleId: id, Err: err})
	}
}

// Select only this runner's active heads from one complete vault view.
// Never manufacture an activation from a cached or disputed history.
func (self *ProgramScheduler) watches(ctx context.Context, vault Id) (map[Id]*programScheduleWatch, error) {
	if err := self.Eligible(ctx, self.RunnerId); err != nil {
		return nil, err
	}
	record, store, err := self.openRunner()
	if err != nil {
		return nil, err
	}
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, err
	}
	if view.vaultId != vault {
		return nil, ErrProgramVaultUnavailable
	}
	active := map[Id]*programScheduleWatch{}
	for id, head := range view.history.heads {
		if head.body.GetState() != programScheduleStateActive || !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId[:]) {
			continue
		}
		activation, err := view.history.activation(head)
		if err != nil {
			return nil, err
		}
		if len(active) >= self.Standing.program.ScheduleMaxCount {
			return nil, ErrProgramScheduleLimit
		}
		active[id] = &programScheduleWatch{activation: activation.entryId, head: head.entryId}
	}
	return active, nil
}

// Subscribe before the initial read so a new or withdrawn schedule is
// not lost in the gap. A reporting callback must return promptly and a
// running host must honor cancellation. Each activation has one timer.
func (self *ProgramScheduler) Watch(ctx context.Context, report func(ProgramScheduleNotice)) error {
	if self == nil || self.Standing == nil || self.Eligible == nil || self.Decision == nil || self.Run == nil || self.RunnerId == (Id{}) || report == nil {
		return ErrProgramScheduleRefused
	}
	_, store, err := self.openRunner()
	if err != nil {
		return err
	}
	vault, err := store.readableVault()
	if err != nil {
		return err
	}
	changes := make(chan struct{}, 1)
	unlisten := self.Standing.changes.listen(changes)
	defer unlisten()
	stop, err := store.AddListener(func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return err
	}
	defer stop()
	return self.watch(ctx, vault, changes, report)
}

// Reconcile same-activation versions without starting another worker.
// A close stops an old timer without canceling an ongoing, admitted run.
// A read that fails changes nothing: each timer proves its own schedule
// before a run, and the read is repeated at the next change or interval.
func (self *ProgramScheduler) watch(parent context.Context, vault Id, changes <-chan struct{}, report func(ProgramScheduleNotice)) error {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	events := make(chan ProgramScheduleNotice)
	active := map[Id]*programScheduleWatch{}
	unread := false
	for {
		current, err := self.watches(ctx, vault)
		if err != nil && (errors.Is(err, ErrProgramVaultUnavailable) || !self.readsAgain(ctx, err)) {
			return err
		}
		again := make(chan struct{})
		stopAgain := func() bool { return false }
		if err != nil {
			current = active
			if !unread {
				report(ProgramScheduleNotice{Err: err})
			}
			stopAgain = ClockAfterFuncAt(clockOrReal(self.Clock), self.readAgainAt(), func() { close(again) })
		}
		unread = err != nil
		for id, old := range active {
			next := current[id]
			if next == nil || old.activation != next.activation {
				if next != nil {
					next.hold = old.hold
				}
				close(old.changes)
				delete(active, id)
			}
		}
		for id, next := range current {
			if old := active[id]; old != nil {
				if old.head != next.head {
					old.head = next.head
					select {
					case old.changes <- struct{}{}:
					default:
					}
				}
				continue
			}
			next.changes = make(chan struct{}, 1)
			if next.hold == nil {
				next.hold = &programScheduleHold{}
			}
			active[id] = next
			worker := *self
			worker.vault, worker.activation, worker.hold = vault, next.activation, next.hold
			if worker.activity != nil {
				worker.activity(1)
			}
			workers.Go(func() {
				if worker.activity != nil {
					defer worker.activity(-1)
				}
				worker.follow(ctx, id, next, events)
			})
		}
	wait:
		for {
			select {
			case <-ctx.Done():
				stopAgain()
				return ctx.Err()
			case _, ok := <-changes:
				stopAgain()
				if !ok {
					return nil
				}
				break wait
			case <-again:
				break wait
			case event := <-events:
				report(event)
			}
		}
	}
}
