//go:build !sidecar_http && !sidecar_page && !ios_extension

// Local opt-in evidence for one concrete EVS file read. A queued snapshot can
// prove an empty transport history. The shared store transports see only their
// own calls, so other results require additional coverage before publication.
package sidecar

import (
	"context"
	"io"
	"math"
	"net/http"
	"sync"
)

// Independent of the existing audit context. Nothing is attached to an
// ordinary request, a holder's background dial or an unrelated read.
type storageReadOwnerKey struct{}

// The ledger of the observed read that ctx belongs to, or nil outside one.
func storageReadOwner(ctx context.Context) *storageReadLedger {
	owner, _ := ctx.Value(storageReadOwnerKey{}).(*storageReadLedger)
	return owner
}

// Performs exactly one ReadQueued when queued is true, or one ReadHead
// otherwise. Its arguments, writer, file information and error
// have the same contract as the selected method. The observation ends when that
// read returns, without waiting for background work. A non-nil count is a fresh
// caller-owned snapshot of verified relay HTTP bytes for this invocation alone.
// An error or incomplete coverage yields nil. Only a verified local queued
// snapshot can currently supply a count (zero).
func (self *EvsRepo) ReadWithStorageObservation(ctx context.Context, args *EvsReadArgs, out io.Writer, queued bool) (*EvsFileInfo, *int64, error) {
	info, observation, err := self.observeStorageRead(ctx, args, out, queued)
	if err != nil {
		return info, nil, err
	}
	return info, observation.meteredBytes(), nil
}

// Install before queued/head selection and ref resolution, including a GKM
// lookup. Preserve the arguments, output writer, cancellation and read error.
// A nested use cannot split one operation into two independent zero claims.
func (self *EvsRepo) observeStorageRead(ctx context.Context, args *EvsReadArgs, out io.Writer, queued bool) (info *EvsFileInfo, result storageReadObservation, err error) {
	read := self.ReadHead
	if queued {
		read = self.ReadQueued
	}
	if parent := storageReadOwner(ctx); parent != nil {
		parent.lock.Lock()
		if !parent.sealed {
			parent.gaps |= storageReadNested
		}
		parent.lock.Unlock()
		info, err = read(ctx, args, out)
		return info, storageReadObservation{gaps: storageReadNested}, err
	}
	owner := new(storageReadLedger)
	var source *evsHttpEndpoint
	if queued && args.Version == 0 && args.RefId == nil {
		source = self.storageReadQueueSource()
	}
	defer func() {
		eligible := source != nil && source == self.client.http.endpoint.Load()
		result = owner.seal(ctx, eligible, info, err)
	}()
	info, err = read(context.WithValue(ctx, storageReadOwnerKey{}, owner), args, out)
	return
}

// Queue metadata alone cannot vouch for custom adapters. Require a stable
// snapshot of the ordinary remote handle and its own store transport.
// Every endpoint replacement publishes a fresh pointer, even for a switch
// back to the same holder.
func (self *EvsRepo) storageReadQueueSource() *evsHttpEndpoint {
	source := self.client.http.endpoint.Load()
	if source == nil || !source.peerAuthenticated || source.baseUrl != StorageServiceUrl {
		return nil
	}
	remote, ok := source.transport.(*storageRemoteTransport)
	if !ok || remote == nil || remote.store == nil || remote.store.transport != remote {
		return nil
	}
	store, ok := remote.transport.(*storageTransport)
	if !ok || store == nil {
		return nil
	}
	return source
}

// Why an observed read's coverage is incomplete, one bit per reason. Any bit
// set withholds the read's byte count.
type storageReadGap uint16

const (
	storageReadFailed storageReadGap = 1 << iota
	storageReadCanceled
	storageReadUnverified
	storageReadNested
	storageReadPending
	storageReadConcurrent
	storageReadOverflow
	storageReadTransportError
	storageReadMissingRequest
	storageReadMissingResponse
	storageReadUnknownCarrier
	storageReadRetry
)

// Immutable after the read. These counts describe observed activity only.
// The response subtotal is diagnostic and never supplies a read total.
type storageReadObservation struct {
	gaps               storageReadGap
	queued, cached     bool
	calls, localCalls  uint64
	assignments        uint64
	framedResponses    uint64
	knownResponses     uint64
	responseRelayBytes uint64
}

// A missing value differs from a present zero. Only the direct queued
// branch has complete end-to-end proof in this implementation.
func (self storageReadObservation) meteredBytes() *int64 {
	if self.gaps != 0 || !self.queued || self.cached || self.calls != 0 {
		return nil
	}
	return new(int64)
}

// Bounded to counters and one in-flight response cursor per read. Concurrent
// calls continue normally with a coverage gap. Never hold lock over I/O,
// read callbacks, stream locks or a wait for another goroutine.
type storageReadLedger struct {
	lock sync.Mutex
	storageReadObservation
	active  uint64
	pending *storageHttpAttempt
	sealed  bool
}

// Begin before entering either store transport. The active and local counts
// are bounded by calls. Calls that cannot be tracked still run unmodified.
func (self *storageReadLedger) begin(remote bool) (tracked, observe bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.sealed {
		return false, false
	}
	if self.calls == math.MaxUint64 {
		self.gaps |= storageReadOverflow
		return false, false
	}
	self.calls++
	self.active++
	if remote {
		self.gaps |= storageReadMissingRequest
	} else {
		self.localCalls++
	}
	if self.active > 1 {
		self.gaps |= storageReadConcurrent
	}
	return true, remote && self.active == 1
}

// Record assignment count only after RoundTrip has closed its GotConn window.
// A second assignment includes Go's own retries, even on the same connection.
func (self *storageReadLedger) bind(attempt *storageHttpAttempt) bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.sealed {
		return false
	}
	if attempt.overflow || math.MaxUint64-self.assignments < attempt.assignments {
		self.gaps |= storageReadOverflow
	} else {
		self.assignments += attempt.assignments
	}
	if attempt.assignments > 1 {
		self.gaps |= storageReadRetry
	}
	if attempt.stream == nil || self.pending != nil {
		return false
	}
	self.pending = attempt
	return true
}

// One finish per tracked invocation. Remote request evidence is always absent
// here, even when an exact response has exclusively direct delivery.
func (self *storageReadLedger) finish(remote bool, attempt *storageHttpAttempt, complete bool, failed bool) {
	var interval *storageHttpResponseInterval
	if attempt != nil {
		interval = attempt.seal(complete)
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.sealed {
		return
	}
	self.active--
	if self.pending == attempt {
		self.pending = nil
	}
	if failed {
		self.gaps |= storageReadTransportError
	}
	if !remote {
		return
	}
	if interval == nil {
		self.gaps |= storageReadMissingResponse
		return
	}
	self.framedResponses++
	counts := interval.bytes()
	if counts == nil {
		self.gaps |= storageReadUnknownCarrier
		return
	}
	self.knownResponses++
	if counts.relay > math.MaxInt64-self.responseRelayBytes {
		self.gaps |= storageReadOverflow
		return
	}
	self.responseRelayBytes += counts.relay
}

// Snapshot once at the read boundary. Abandon an outstanding cursor outside
// the owner lock, without closing a body, waiting for I/O or changing context.
func (self *storageReadLedger) seal(ctx context.Context, queueEligible bool, info *EvsFileInfo, err error) storageReadObservation {
	canceled := ctx.Err() != nil
	self.lock.Lock()
	if self.sealed {
		result := self.storageReadObservation
		self.lock.Unlock()
		return result
	}
	self.sealed = true
	if err != nil || info == nil {
		self.gaps |= storageReadFailed
	}
	if canceled {
		self.gaps |= storageReadCanceled
	}
	if self.active != 0 || self.pending != nil {
		self.gaps |= storageReadPending
	}
	self.queued = info != nil && info.Queued != nil
	self.cached = info != nil && info.Offline != nil
	if !queueEligible || !self.queued || self.cached || self.calls != 0 {
		self.gaps |= storageReadUnverified
	}
	pending := self.pending
	self.pending = nil
	result := self.storageReadObservation
	self.lock.Unlock()
	if pending != nil {
		pending.seal(false)
	}
	return result
}

// Only the ordinary remote storage transport can supply a response interval.
// Preserve the original transport for every other call and on saturation.
func (self *storageReadLedger) roundTrip(transport http.RoundTripper, request *http.Request, remote bool) (*http.Response, error) {
	tracked, observe := self.begin(remote)
	if !tracked {
		return transport.RoundTrip(request)
	}
	store, ok := transport.(*storageTransport)
	if !observe || !ok {
		response, err := transport.RoundTrip(request)
		self.finish(remote, nil, false, err != nil)
		return response, err
	}
	response, attempt, err := store.observeResponse(request)
	if !self.bind(attempt) || err != nil || response == nil || response.Body == nil {
		self.finish(true, attempt, false, err != nil)
		return response, err
	}
	if response.Body == http.NoBody {
		self.finish(true, attempt, request.Context().Err() == nil, false)
		return response, nil
	}
	// Every successful call either transfers cleanup to Close or is detached
	// by the read owner's terminal seal if the body is abandoned.
	response.Body = &storageReadBody{ReadCloser: response.Body, owner: self, attempt: attempt, canceled: request.Context().Done()}
	return response, nil
}

// The opt-in caller still owns Read and Close. Never drain a body to improve
// evidence. A raw read-ahead, an early close or late EOF cannot prove success.
type storageReadBody struct {
	io.ReadCloser
	owner               *storageReadLedger
	attempt             *storageHttpAttempt
	canceled            <-chan struct{}
	lock                sync.Mutex
	eof, failed, closed bool
}

// Reads through to the body and remembers whether it ended at EOF or failed.
func (self *storageReadBody) Read(p []byte) (int, error) {
	n, err := self.ReadCloser.Read(p)
	if err != nil {
		self.lock.Lock()
		if err == io.EOF {
			self.eof = true
		} else {
			self.failed = true
		}
		self.lock.Unlock()
	}
	return n, err
}

// Closes the body and, on the first close, settles the attempt as complete
// only after a clean EOF and close with no failure or cancellation.
func (self *storageReadBody) Close() error {
	self.lock.Lock()
	first, complete, failed := !self.closed, self.eof && !self.failed, self.failed
	self.closed = true
	self.lock.Unlock()
	err := self.ReadCloser.Close()
	if first {
		select {
		case <-self.canceled:
			complete = false
		default:
		}
		self.owner.finish(true, self.attempt, complete && err == nil, failed || err != nil)
	}
	return err
}
