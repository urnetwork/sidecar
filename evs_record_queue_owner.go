//go:build !ios_extension

package sidecar

// One private binding on one client. The queue holds no deliverable
// writer until its exact owner activates. The surrounding host still
// owns writer, receipt, pin and store lifetimes separately.
type evsRecordQueueOwner struct {
	queue  *evsQueue
	writer *recordWriter
	done   chan struct{}

	// All mutable fields use queue.recordLock.
	streams  *RecordEvsStreams
	prepared bool
	active   bool
	stopped  bool
	calls    int
}

// Construction only, on a fresh writer before any alias escapes. Do
// not take an incumbent's slot or wait for an in-flight writer.
func (queue *evsQueue) reserveRecordWriter(writer *recordWriter) (*evsRecordQueueOwner, error) {
	if writer == nil || queue.client == nil || !writer.pumpLock.TryLock() {
		return nil, ErrRecordStreamsUnavailable
	}
	defer writer.pumpLock.Unlock()
	if !writer.stateLock.TryLock() {
		return nil, ErrRecordStreamsUnavailable
	}
	defer writer.stateLock.Unlock()
	if _, unbound := writer.streams.(RecordStreamsUnavailable); !unbound || writer.loaded || writer.authFunc != nil || writer.privateQueue != nil {
		return nil, ErrRecordStreamsUnavailable
	}
	queue.recordLock.Lock()
	defer queue.recordLock.Unlock()
	if queue.recordOwner != nil || queue.recordWriter.Load() != nil {
		return nil, ErrRecordStreamsUnavailable
	}
	owner := &evsRecordQueueOwner{queue: queue, writer: writer, done: make(chan struct{})}
	writer.privateQueue, queue.recordOwner = owner, owner
	return owner, nil
}

// The first binding supplies the streams. Any subsequent Bind, even to
// the same streams, retires this writer's right to register. The writer
// keeps its private marker after stop.
func (self *evsRecordQueueOwner) observeBinding(streams RecordStreams) {
	queue := self.queue
	queue.recordLock.Lock()
	defer queue.recordLock.Unlock()
	bound, ok := streams.(*RecordEvsStreams)
	if !ok || bound == nil || bound.client != queue.client || self.stopped || self.streams != nil || queue.recordOwner != self {
		self.stopWithLock()
		return
	}
	self.streams = bound
}

// After the private factory's final checks, the reservation remains
// dormant. A separate host admission must authorize activation.
func (self *evsRecordQueueOwner) preparedFor(writer *recordWriter) error {
	if self == nil {
		return ErrRecordStreamsUnavailable
	}
	queue := self.queue
	queue.recordLock.Lock()
	defer queue.recordLock.Unlock()
	if self.stopped || self.prepared || self.streams == nil || writer != self.writer ||
		queue.recordOwner != self || queue.recordWriter.Load() != nil {
		return ErrRecordStreamsUnavailable
	}
	self.prepared = true
	return nil
}

// Bookkeeping only. The future attaching host must validate its full
// live binding and coordinate stop before calling this once. Both
// signals are local nonblocking channel sends.
func (self *evsRecordQueueOwner) activate(writer *recordWriter, streams *RecordEvsStreams) error {
	queue := self.queue
	queue.recordLock.Lock()
	defer queue.recordLock.Unlock()
	if !self.prepared || self.active || self.stopped || self.writer != writer || self.streams != streams ||
		queue.recordOwner != self || queue.recordWriter.Load() != nil {
		return ErrRecordStreamsUnavailable
	}
	self.active = true
	queue.recordWriter.Store(writer)
	queue.wakeDelivery()
	writer.signal()
	return nil
}

// Admission and retirement share the same boundary. Neither delivery
// nor a nested dispatch can use an earlier observation of the pointer.
func (self *evsRecordQueueOwner) enter(streams RecordStreams) bool {
	queue := self.queue
	queue.recordLock.Lock()
	defer queue.recordLock.Unlock()
	bound, ok := streams.(*RecordEvsStreams)
	if !ok || !self.active || self.stopped || self.streams != bound ||
		queue.recordOwner != self || queue.recordWriter.Load() != self.writer {
		return false
	}
	self.calls++
	return true
}

// Ends one admitted call, and finishes a stopped owner when it was the last.
func (self *evsRecordQueueOwner) leave() {
	queue := self.queue
	queue.recordLock.Lock()
	defer queue.recordLock.Unlock()
	self.calls--
	if self.stopped && self.calls == 0 {
		self.finishWithLock()
	}
}

// The caller may be an admitted callback. Only an outside coordinator
// can wait on done. It covers queue admissions alone.
func (self *evsRecordQueueOwner) stop() <-chan struct{} {
	queue := self.queue
	queue.recordLock.Lock()
	defer queue.recordLock.Unlock()
	self.stopWithLock()
	return self.done
}

// Stops admitting calls, unregisters the writer where this is the queue's active record owner, and finishes at once
// when no call is in flight. The caller holds the queue's record lock.
func (self *evsRecordQueueOwner) stopWithLock() {
	if self.stopped {
		return
	}
	self.stopped = true
	if self.active && self.queue.recordOwner == self {
		self.queue.recordWriter.CompareAndSwap(self.writer, nil)
	}
	if self.calls == 0 {
		self.finishWithLock()
	}
}

// Gives up the queue's record owner slot if this owner holds it and closes done. The caller holds the queue's record
// lock.
func (self *evsRecordQueueOwner) finishWithLock() {
	if self.queue.recordOwner == self {
		self.queue.recordOwner = nil
	}
	close(self.done)
}
