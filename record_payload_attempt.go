//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"sync"
)

// One unpublished, read-only attempt on an exclusively owned host and
// instance. Its owner must stop and join it before releasing the instance.
// There is no record accessor, component, queue or receipt activation.
type recordPayloadAttempt struct {
	host       *Sidecar
	claim      *recordStoreClaim
	binding    *recordPayloadEnrollment
	writerDone chan struct{}
	done       chan struct{}

	// Immutable before guard installation. Only the constructor writes
	// claim and binding, publishing both together by closing settled.
	shutdown sidecarRecordShutdown
	settled  chan struct{}
	hostCtx  context.Context

	lock    sync.Mutex
	stopped bool
	calls   sync.WaitGroup
}

// Serialize with the ordinary cache and other constructors. A detached
// ordinary writer has no join, so a host that published one is ineligible.
func (self *Sidecar) guardRecordAttempt(enrollment *Id, shutdown *sidecarRecordShutdown) error {
	if enrollment == nil || self.instance == nil || self.done == nil || self.ctx == nil ||
		shutdown == nil || shutdown.request == nil || shutdown.done == nil {
		return ErrSidecarClosed
	}
	closed := self.ctx.Done()
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	select {
	case <-closed:
		return ErrSidecarClosed
	default:
	}
	if self.closed || self.networkId != enrollment {
		return ErrSidecarClosed
	}
	if self.recordShutdown != nil || self.records.recordAttempt != nil || self.records.recordPublished ||
		self.records.record != nil || self.records.pinSession != nil {
		return errRecordPayloadMode
	}
	self.records.recordAttempt = shutdown.done
	self.recordShutdown = shutdown
	return nil
}

// Complete this exact reservation before another constructor can start.
func (self *Sidecar) finishRecordAttempt(done chan struct{}) {
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.records.recordAttempt == done && self.recordShutdown != nil && self.recordShutdown.done == done {
		self.records.recordAttempt = nil
		self.recordShutdown = nil
		close(done)
	}
}

// The store claim precedes writer construction. Keep the host reservation
// across claim rollback too. No callbacks can have borrowed a failed result.
func (self *SidecarConfigFollower) openRecordAttempt(enrollment *Id, config *ConfigClient, evs *EvsClient,
	args *SidecarRecordArgs, limits recordPayloadArchiveLimits) (result *recordPayloadAttempt, err error) {
	host := self.sidecar
	if host.ctx == nil {
		return nil, ErrSidecarClosed
	}
	hostCtx, cancel := context.WithCancel(host.ctx)
	a := &recordPayloadAttempt{
		host: host, writerDone: make(chan struct{}), done: make(chan struct{}),
		settled: make(chan struct{}), hostCtx: hostCtx,
	}
	a.shutdown = sidecarRecordShutdown{request: make(chan struct{}), done: a.done}
	if err := host.guardRecordAttempt(enrollment, &a.shutdown); err != nil {
		cancel()
		return nil, err
	}
	defer func() {
		// Serialize the handoff with Close. The watcher may use the
		// constructor fields only after this decision.
		host.stateLock.Lock()
		if result != nil && (a.closing() || host.closed || host.networkId != enrollment || host.recordShutdown != &a.shutdown) {
			result, err = nil, ErrSidecarClosed
		}
		close(a.settled)
		host.stateLock.Unlock()
		if result == nil {
			<-a.stop()
		}
	}()
	go a.observeHost(cancel)
	if args == nil || args.Sign == nil || args.Settings == nil || args.Streams != nil || args.Auth != nil {
		return nil, errRecordPayloadMode
	}
	input := *args
	store, ok := input.Store.(*sealedStore)
	if !ok || store == nil || store.networkId == nil || *store.networkId != *enrollment {
		return nil, errRecordPayloadMode
	}
	if a.closing() {
		return nil, ErrSidecarClosed
	}
	a.claim, err = host.instance.claimRecordStore(store, evs, a.writerDone)
	if err != nil {
		return nil, err
	}
	if host.recordEnrollment() != enrollment {
		return nil, ErrSidecarClosed
	}
	record := &SidecarRecord{writer: newRecordWriter(&input)}
	a.binding, err = self.reserveRecordPayloadFor(enrollment, config, evs, record, limits, a.done)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// Host shutdown cancels an admitted refresh. A direct attempt stop keeps
// its previous behavior and lets that call finish on the caller's context.
func (self *recordPayloadAttempt) observeHost(cancel context.CancelFunc) {
	defer cancel()
	select {
	case <-self.done:
		return
	case <-self.shutdown.request:
		cancel()
	case <-self.hostCtx.Done():
	}
	<-self.settled
	self.stop()
}

// Whether the attempt is shutting down: its shutdown was requested or the host's context ended.
func (self *recordPayloadAttempt) closing() bool {
	select {
	case <-self.shutdown.request:
		return true
	case <-self.hostCtx.Done():
		return true
	default:
		return false
	}
}

// A call includes all nested work. Never expose the writer or reader as
// a substitute for an admitted operation.
func (self *recordPayloadAttempt) begin() func() {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.stopped || self.closing() {
		return nil
	}
	self.calls.Add(1)
	return sync.OnceFunc(self.calls.Done)
}

// One sync of the binding inside the attempt: ErrSidecarClosed once the attempt stops, canceled when the host ends, and
// the attempt stopped afterwards if its owner retired.
func (self *recordPayloadAttempt) sync(ctx context.Context) error {
	finish := self.begin()
	if finish == nil {
		return ErrSidecarClosed
	}
	defer finish()
	defer func() {
		owner := self.binding.owner
		owner.lock.Lock()
		retired := owner.retired
		owner.lock.Unlock()
		if retired {
			self.stop()
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	unlink := context.AfterFunc(self.hostCtx, cancel)
	defer unlink()
	if self.closing() {
		cancel()
	}
	return self.binding.sync(ctx)
}

// May run in a callback. Closing admission and starting retirement have
// no dependency on the caller leaving. Only the finalizer joins it.
func (self *recordPayloadAttempt) stop() <-chan struct{} {
	self.lock.Lock()
	if self.stopped {
		self.lock.Unlock()
		return self.done
	}
	self.stopped = true
	self.lock.Unlock()

	// Opening can fail before the instance grants a claim. All callers
	// of stop have observed settled, including the independent watcher.
	if self.claim == nil {
		self.host.finishRecordAttempt(self.done)
		return self.done
	}
	var queueDone <-chan struct{}
	if self.binding != nil {
		queueDone = self.binding.owner.writerQueue.stop()
	}
	claimDone := self.claim.release()
	go func() {
		self.calls.Wait()
		if self.binding != nil {
			<-queueDone
			self.binding.release()
			<-self.binding.owner.done
		}
		close(self.writerDone)
		<-claimDone
		self.host.finishRecordAttempt(self.done)
	}()
	return self.done
}
