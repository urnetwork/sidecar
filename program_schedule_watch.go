//go:build !ios_extension && !sidecar_http

// Follow the active schedules of a single approved runner. The host owns
// its lifetime. Losing the verified vault or device disarms every timer.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"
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

// One terminal or skipped occurrence, a refusal before a claim, the first of
// a series of reads that failed, or the end of a watch with Err. The host
// relays these to the person's UI and never to the support log.
type ProgramScheduleNotice struct {
	ScheduleId Id
	Result     ProgramScheduleResult
	Err        error
	// What the person is to be told of the program's run Result.RunId, "" for
	// nothing: the first failure in a row, or that the schedule paused. It comes
	// again after a restart, so the host tells each once.
	ProgramId Id
	Tell      ProgramFinishReason
}

// A finished activation remains registered until replaced. Unrelated
// vault updates may never turn a terminal refusal into another attempt.
type programScheduleWatch struct {
	activation Id
	head       Id
	changes    chan struct{}
}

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
	err := self.watchSchedule(ctx, id, watch.changes, func(result ProgramScheduleResult) {
		if ctx.Err() != nil {
			// it ended with its watch, and the next one says what became of it
			return
		}
		send(ProgramScheduleNotice{ScheduleId: id, Result: result, Err: result.Err})
	}, func(err error) {
		send(ProgramScheduleNotice{ScheduleId: id, Err: err})
	})
	if err != nil && ctx.Err() == nil {
		send(ProgramScheduleNotice{ScheduleId: id, Err: err})
	}
}

// What the person is to be told of a schedule whose head records a failure,
// false for nothing.
func (self *programScheduleHistory) tell(id Id, head *programScheduleVersion) (ProgramScheduleNotice, bool) {
	failure := self.failure(head)
	if failure == nil {
		return ProgramScheduleNotice{}, false
	}
	notice := ProgramScheduleNotice{ScheduleId: id, ProgramId: recordIdOf(head.body.GetProgramId()), Result: ProgramScheduleResult{
		Due: time.UnixMilli(failure.due), RunId: failure.run, Outcome: head.body.GetLastOutcome(), Reason: failure.reason,
	}}
	switch {
	case head.body.GetState() == programScheduleStatePaused:
		notice.Tell, notice.Result.Paused = ProgramFinishReasonSchedulePaused, true
	case head.body.GetState() == programScheduleStateActive && failure.first:
		notice.Tell = ProgramFinishReasonScheduleFailed
	default:
		return ProgramScheduleNotice{}, false
	}
	return notice, true
}

// Select only this runner's active heads from one complete vault view, and
// what the person is to be told of its schedules' failures. Never manufacture
// an activation from a cached or disputed history.
func (self *ProgramScheduler) watches(ctx context.Context, vault Id) (map[Id]*programScheduleWatch, []ProgramScheduleNotice, error) {
	if err := self.Eligible(ctx, self.RunnerId); err != nil {
		return nil, nil, err
	}
	record, store, err := self.openRunner()
	if err != nil {
		return nil, nil, err
	}
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, nil, err
	}
	if view.vaultId != vault {
		return nil, nil, ErrProgramVaultUnavailable
	}
	active := map[Id]*programScheduleWatch{}
	notices := []ProgramScheduleNotice{}
	for id, head := range view.history.heads {
		if !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId[:]) {
			continue
		}
		if notice, ok := view.history.tell(id, head); ok {
			notices = append(notices, notice)
		}
		if head.body.GetState() != programScheduleStateActive {
			continue
		}
		activation, err := view.history.activation(head)
		if err != nil {
			return nil, nil, err
		}
		if len(active) >= self.Standing.program.ScheduleMaxCount {
			return nil, nil, ErrProgramScheduleLimit
		}
		active[id] = &programScheduleWatch{activation: activation.entryId, head: head.entryId}
	}
	return active, notices, nil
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
// Schedules that can't be read now, as on a device that is offline, stay as
// they are: each timer proves its own schedule before a run, and the read is
// repeated at the next change or interval. A lost device or vault ends the
// watch.
func (self *ProgramScheduler) watch(parent context.Context, vault Id, changes <-chan struct{}, report func(ProgramScheduleNotice)) error {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	events := make(chan ProgramScheduleNotice)
	active := map[Id]*programScheduleWatch{}
	// the runs that the host was given to tell of
	told := map[Id]bool{}
	unread := false
	for {
		current, notices, err := self.watches(ctx, vault)
		if err != nil && (errors.Is(err, ErrProgramVaultUnavailable) || !self.readsAgain(ctx, err)) {
			return err
		}
		for _, notice := range notices {
			if !told[notice.Result.RunId] {
				told[notice.Result.RunId] = true
				report(notice)
			}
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
			active[id] = next
			worker := *self
			worker.vault, worker.activation = vault, next.activation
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
