//go:build !ios_extension && !sidecar_http

// Each run's own way to the record (DESIGN-COMPUTE §53.3, D-MANY-6). The journal and the Harness's events only add an
// entry to the run's queue, and one goroutine at a time writes a run's queue, in the order it was added. So a slow disk
// write is waited for by its own run, and never by another run's streaming text.
//
//	order     one run's entries are written one after another, in the order its journal and events gave them
//	full      the run waits for room, holding only its own agent's emit lock. No entry is dropped, and none passes
//	          another
//	durable   the run waits for its own queue where an entry was synced before the step until now (IC-19, R-MANY-6):
//	          before it renders a call, before it tells of an answer, a tool's start, a turn's end or its idle, and
//	          before its state is freed
//	failed    a write that fails is the run's missed_event gap, as before, and the queue goes on
//	stopped   a clean stop closes each agent, which waits for its queue. A killed daemon loses entries whose step was
//	          not reached, and the reopened run counts its downtime

package sidecar

import (
	"context"
	"sync"
)

// One run's entries on their way to the record. Safe for concurrent use.
type harnessRecordQueue struct {
	// the most entries held, the one being written among them
	entryCount int

	stateLock sync.Mutex
	// the write now running is still first in writes
	writes  []func()
	writing bool
	// how many writes were added, and how many returned
	addedCount   uint64
	writtenCount uint64
	// the writes on their way to the queue, waiting for room among them
	expectedCount uint64
	// closed at the next change, nil while no one waits
	changed chan struct{}
}

// An empty queue of at most entryCount entries.
func newHarnessRecordQueue(entryCount int) *harnessRecordQueue {
	return &harnessRecordQueue{entryCount: max(entryCount, 1)}
}

// Wakes every waiter.
func (self *harnessRecordQueue) changedWithLock() {
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
}

// Closed at the queue's next change.
func (self *harnessRecordQueue) watchWithLock() <-chan struct{} {
	if self.changed == nil {
		self.changed = make(chan struct{})
	}
	return self.changed
}

// Says a write follows, so its run is not freed before it is added.
func (self *harnessRecordQueue) expect() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.expectedCount += 1
}

// Adds an entry's write.
func (self *harnessRecordQueue) add(write func()) {
	self.expect()
	self.addExpected(write)
}

// Adds an expected entry's write, which runs after every one added before it. Waits while the queue is full. The caller
// holds no lock a write needs.
func (self *harnessRecordQueue) addExpected(write func()) {
	for {
		full := func() <-chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.entryCount <= len(self.writes) {
				return self.watchWithLock()
			}
			self.writes = append(self.writes, write)
			self.expectedCount -= 1
			self.addedCount += 1
			if !self.writing {
				self.writing = true
				go self.run()
			}
			return nil
		}()
		if full == nil {
			return
		}
		<-full
	}
}

// Writes entries until none is left.
func (self *harnessRecordQueue) run() {
	for {
		write := func() func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.writes) == 0 {
				self.writes = nil
				self.writing = false
				return nil
			}
			return self.writes[0]
		}()
		if write == nil {
			return
		}
		write()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.writes[0] = nil
			self.writes = self.writes[1:]
			self.writtenCount += 1
			self.changedWithLock()
		}()
	}
}

// Whether every entry added was written, and none is on its way.
func (self *harnessRecordQueue) idle() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.expectedCount == 0 && self.writtenCount == self.addedCount
}

// Waits until every entry added before it was written, and as many more as were on their way, or ctx ends.
func (self *harnessRecordQueue) wait(ctx context.Context) error {
	target := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.addedCount + self.expectedCount
	}()
	for {
		changed := func() <-chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if target <= self.writtenCount {
				return nil
			}
			return self.watchWithLock()
		}()
		if changed == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

// The run of runId, nil for one the recorder does not follow.
func (self *harnessRecorder) heldRun(runId Id) *harnessRecordRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.runs[runId]
}

// Adds an entry's write to the run's queue, waiting while it is full. The write owns the run's state until it returns,
// and holds none of the recorder's locks.
func (self *harnessRecorder) enqueue(runId Id, agentId Id, write func(run *harnessRecordRun)) {
	run := func() *harnessRecordRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run := self.runWithLock(runId, agentId)
		run.queue.expect()
		return run
	}()
	run.queue.addExpected(func() { write(run) })
}

// Waits until the run's entries so far are recorded, or ctx ends.
func (self *harnessRecorder) wait(ctx context.Context, runId Id) error {
	if run := self.heldRun(runId); run != nil {
		return run.queue.wait(ctx)
	}
	return nil
}

// The most entries a run's queue holds.
func (self *harnessRecorder) queueEntryCount() int {
	if harness := self.harness.Load(); harness != nil {
		return harness.settings.RecordQueueEntryCount
	}
	return DefaultHarnessSettings().RecordQueueEntryCount
}
