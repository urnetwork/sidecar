//go:build !sidecar_http && !sidecar_page && !ios_extension

// Opt-in observation of the response to one storage RoundTrip. No request,
// receipt, read aggregate or debit is inferred here. Ordinary RoundTrip is
// unchanged. A private caller must explicitly seal after reading the body.
package sidecar

import (
	"math"
	"net/http"
	"net/http/httptrace"
	"sync"
)

// A caller owns one invocation through its response body. GotConn owns each
// actual assignment. Multiple assignments currently make the invocation
// unavailable, even when the final response succeeds.
type storageHttpAttempt struct {
	lock        sync.Mutex
	assignments uint64
	overflow    bool
	returned    bool
	stream      *SubprotocolStream
	start       streamDeliveryCut
	framing     *storageHttpFraming
	status      int
	length      int64
	chunked     bool
}

// Install only GotConn. Keep the caller's trace, dialer, connection type,
// body, error and request handling intact. Snapshot the parser's decision
// before returning its response, retaining no request or response.
func (self *storageTransport) observeResponse(request *http.Request) (*http.Response, *storageHttpAttempt, error) {
	attempt := &storageHttpAttempt{}
	trace := &httptrace.ClientTrace{GotConn: attempt.gotConn}
	response, err := self.RoundTrip(request.WithContext(httptrace.WithClientTrace(request.Context(), trace)))
	attempt.lock.Lock()
	defer attempt.lock.Unlock()
	attempt.returned = true
	switch {
	case err != nil || response == nil || response.Proto != "HTTP/1.1" || response.Uncompressed ||
		response.StatusCode < 200 || request.Method == http.MethodConnect:
		attempt.detach()
	case response.Body == http.NoBody:
		attempt.status = response.StatusCode
	case len(response.TransferEncoding) == 0 && response.ContentLength >= 0:
		attempt.status, attempt.length = response.StatusCode, response.ContentLength
	case len(response.TransferEncoding) == 1 && response.TransferEncoding[0] == "chunked":
		attempt.status, attempt.chunked = response.StatusCode, true
	default:
		attempt.detach()
	}
	return response, attempt, err
}

// Bind at assignment, even if a different invocation originally started the
// dial or a reader was already waiting. Require the fresh origin or the last
// proved end. Buffered bytes, an in-flight predecessor and reuse after an
// unobserved exchange cannot start a new interval.
func (self *storageHttpAttempt) gotConn(info httptrace.GotConnInfo) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.returned {
		return
	}
	if self.assignments == math.MaxUint64 {
		self.overflow = true
		self.detach()
		return
	}
	self.assignments++
	if self.assignments > 1 {
		self.detach()
		return
	}
	conn, ok := info.Conn.(*SocketConn)
	if !ok {
		return
	}
	stream := conn.storageHttpStream()
	if stream == nil || stream.state.role != streamRoleOpener {
		return
	}
	stream.stateLock.Lock()
	defer stream.stateLock.Unlock()
	d := stream.delivery
	if d == nil || d.response != nil || info.Reused != (d.responseOffset != 0) ||
		stream.state.receivedOffset != d.responseOffset || stream.state.consumedOffset != d.responseOffset {
		return
	}
	start, ok := stream.deliveryCutWithLock(d.responseOffset)
	if !ok {
		return
	}
	self.stream, self.start = stream, start
	self.framing = new(storageHttpFraming)
	d.response = self.framing
}

// Stop observing a failed or ambiguous invocation. Caller holds lock.
func (self *storageHttpAttempt) detach() {
	if stream := self.stream; stream != nil {
		stream.stateLock.Lock()
		if stream.delivery.response == self.framing {
			stream.delivery.response = nil
		}
		stream.stateLock.Unlock()
		self.stream = nil
	}
}

// One exact response interval. Missing framing or missing carrier evidence
// each yield no byte value. A complete direct interval has a present zero.
type storageHttpResponseInterval struct {
	start, end streamDeliveryCut
}

// The interval's carrier byte counts, or nil while either cut lacks the
// evidence for them.
func (self *storageHttpResponseInterval) bytes() *streamDeliveryBytes {
	if self != nil {
		if counts, ok := self.end.bytesSince(self.start); ok {
			return &counts
		}
	}
	return nil
}

// Exactly once, after the caller consumed the complete body successfully or
// saw a bodyless response. Pass false on early close, error or cancellation.
// Never wait for a drain or another endpoint. Raw read-ahead cannot count as
// completion, and an extra byte beyond a known end loses the interval.
func (self *storageHttpAttempt) seal(complete bool) *storageHttpResponseInterval {
	self.lock.Lock()
	defer self.lock.Unlock()
	stream := self.stream
	if stream == nil || !self.returned {
		return nil
	}
	self.stream = nil
	stream.stateLock.Lock()
	defer stream.stateLock.Unlock()
	d := stream.delivery
	wire := self.framing
	if d.response != wire {
		return nil
	}
	d.response = nil
	offset := stream.state.consumedOffset
	end, ok := stream.deliveryCutWithLock(offset)
	if !complete || !ok || stream.state.receivedOffset != offset || offset <= self.start.offset ||
		wire.invalid || !wire.headerDone || wire.status != self.status || wire.chunked != self.chunked {
		return nil
	}
	width := offset - self.start.offset
	if width < wire.headerBytes {
		return nil
	}
	if self.chunked {
		if wire.phase != storageChunkEnd {
			return nil
		}
	} else if width-wire.headerBytes != uint64(self.length) {
		return nil
	}
	d.responseOffset = offset
	return &storageHttpResponseInterval{start: self.start, end: end}
}
