//go:build !sidecar_http && !sidecar_page && !ios_extension

// Private opt-in observation of requests on the holder's HTTP/1.1 server.
// Start after both reads of StoreOpen. The parser authorizes each observed
// boundary through its actual handler dispatch. Neither the body nor the
// ResponseWriter is wrapped. The default server installs no observation.
package sidecar

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/internal/storagebody"
	"github.com/urnetwork/sidecar/protocol"
)

// Private bounds supplied by the observing caller. Nonpositive disables it.
type storageHttpRequestSettings struct {
	// Per connection, including the current request and pipelined successors.
	pendingRequestCount int
	// Shared across the server. A full queue drops evidence without waiting.
	resultCount int
}

// An immutable local request interval. Ordinals start at one on each receiving
// half. Only bodyless requests can be confirmed before the handler starts.
// A boundedBody marks a positive body read by the service before its reply.
// Neither flag is set for a later StateIdle confirmation. A missing interval
// or an unproved carrier supplies no count.
type storageHttpRequestInterval struct {
	start, end    streamDeliveryCut
	ordinal       uint64
	beforeHandler bool
	boundedBody   bool
}

// Distinguish a verified direct interval from missing carrier evidence.
func (self storageHttpRequestInterval) bytes() *streamDeliveryBytes {
	if counts, ok := self.end.bytesSince(self.start); ok {
		return &counts
	}
	return nil
}

// A connection's private queue, available only to the parser's dispatch hook.
type storageHttpRequestKey struct{}

// Install once before Serve. Preserve the existing storage peer, handler and
// connection state hooks. The channel carries observations only, never a
// completion signal. Consumers must treat a missing ordinal as unavailable.
func observeStorageHttpRequests(server *http.Server, settings storageHttpRequestSettings) <-chan storageHttpRequestInterval {
	if settings.pendingRequestCount < 1 || settings.resultCount < 1 || server.Handler == nil {
		return nil
	}
	results := make(chan storageHttpRequestInterval, settings.resultCount)
	contextOf, stateOf, handler := server.ConnContext, server.ConnState, server.Handler
	server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		if contextOf != nil {
			ctx = contextOf(ctx, conn)
		}
		stream, ok := conn.(*storageStreamConn)
		if !ok || stream.peer == nil || stream.peer.InProcess {
			return ctx
		}
		opened, ok := stream.Conn.(*storageOpenedConn)
		if !ok || opened.header != StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HTTP) || opened.headerOffset != len(opened.header) {
			return ctx
		}
		start, ok := opened.storageHttpCut(uint64(len(opened.header)))
		if !ok || start.owner.firstOffset != start.offset {
			return ctx
		}
		// The saved origin alone cannot prove this is the first HTTP read.
		listener, ok := opened.SocketConn.stream.(*socketListenerStream)
		if !ok {
			return ctx
		}
		socket, ok := listener.stream.(*subprotocolSocketStream)
		if !ok {
			return ctx
		}
		socket.stream.stateLock.Lock()
		fresh := socket.stream.state.consumedOffset == start.offset
		socket.stream.stateLock.Unlock()
		if !fresh {
			return ctx
		}
		queue := &storageHttpRequestQueue{
			pending: make([]storageHttpPendingRequest, settings.pendingRequestCount),
			results: results, start: start, offset: start.offset,
		}
		// The outer storageStreamConn and its peer remain the server's own.
		stream.Conn = &storageHttpRequestConn{storageOpenedConn: opened, queue: queue}
		return context.WithValue(ctx, storageHttpRequestKey{}, queue)
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if queue, ok := request.Context().Value(storageHttpRequestKey{}).(*storageHttpRequestQueue); ok {
			if ordinal := queue.bind(request); ordinal != 0 {
				length := request.ContentLength
				var end func()
				request, end = storagebody.Observe(request, func() { queue.bounded(ordinal, length) })
				if end != nil {
					defer end()
				}
			}
		}
		handler.ServeHTTP(w, request)
	})
	server.ConnState = func(conn net.Conn, state http.ConnState) {
		if stream, ok := conn.(*storageStreamConn); ok {
			if observed, ok := stream.Conn.(*storageHttpRequestConn); ok {
				observed.queue.transition(state)
			}
		}
		if stateOf != nil {
			stateOf(conn, state)
		}
	}
	return results
}

// The already admitted holder connection after replay of StoreOpen.
type storageHttpRequestConn struct {
	*storageOpenedConn
	queue *storageHttpRequestQueue
}

// net/http serializes its reads, including the one-byte background read.
// Never hold the observation lock over socket I/O.
func (self *storageHttpRequestConn) Read(data []byte) (int, error) {
	n, err := self.storageOpenedConn.Read(data)
	if n > 0 {
		self.queue.receive(self.SocketConn, data[:n])
	}
	return n, err
}

// One header and its expected body. A nonzero end offset marks complete raw
// framing. A missing cut has no owner even when the offset is known.
type storageHttpPendingRequest struct {
	start, end  streamDeliveryCut
	length      int64
	boundedBody bool
}

// Wire positions are absolute in the stream. Header read-ahead may queue
// multiple requests. Only the oldest can be bound to a handler. No stream,
// headers, names, content or request objects are stored in this queue.
type storageHttpRequestQueue struct {
	stateLock   sync.Mutex
	results     chan<- storageHttpRequestInterval
	pending     []storageHttpPendingRequest
	head, count int
	ordinal     uint64
	active      bool

	start   streamDeliveryCut
	offset  uint64
	header  storageHttpRequestHeader
	left    uint64
	stopped bool
}

// Discard unresolved work on a lifecycle mismatch. Never resynchronize from
// socket timing, the next successful handler or a guessed delimiter.
func (self *storageHttpRequestQueue) stop() {
	self.active, self.stopped, self.count = false, true, 0
}

// Bind the next observed header to the actual parser's decision. Only ordinary
// HTTP/1.1, NoBody or fixed length, with no protocol switch or Expect.
// Return the active ordinal only for an eligible positive body.
func (self *storageHttpRequestQueue) bind(request *http.Request) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active || self.count == 0 || request.Proto != "HTTP/1.1" || request.Method == http.MethodConnect ||
		len(request.TransferEncoding) != 0 || request.Header["Upgrade"] != nil || request.Header["Expect"] != nil ||
		request.Header["Trailer"] != nil || (request.Body == http.NoBody) != (request.ContentLength == 0) {
		self.stop()
		return 0
	}
	for _, value := range request.Header["Connection"] {
		if !strings.EqualFold(value, "keep-alive") && !strings.EqualFold(value, "close") {
			self.stop()
			return 0
		}
	}
	current := self.pending[self.head]
	if current.length != request.ContentLength {
		self.stop()
		return 0
	}
	self.active = true
	self.ordinal++
	if current.length == 0 {
		self.publish(current)
		return 0
	}
	return self.ordinal
}

// The bounded read ran on the very body this dispatch bound. Pair it only
// with the active head's complete raw interval. A later unsupported request
// can stop the scanner without invalidating this earlier saved pair of cuts.
// Keep this slot until StateIdle, even when the result channel is full.
func (self *storageHttpRequestQueue) bounded(ordinal uint64, length int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.active || self.ordinal != ordinal {
		return
	}
	current := &self.pending[self.head]
	if length <= 0 || current.length != length || current.boundedBody ||
		current.start.owner == nil || current.end.owner != current.start.owner ||
		current.end.offset <= current.start.offset || current.end.offset-current.start.offset <= uint64(length) {
		return
	}
	current.boundedBody = true
	self.publish(*current)
}

// Only StateIdle follows the server's completed finishRequest and decision to
// reuse. A positive body may be drained after ServeHTTP returns. Final closure,
// hijacking or an internally handled request supplies no such proof.
func (self *storageHttpRequestQueue) transition(state http.ConnState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch state {
	case http.StateIdle:
		if !self.active || self.pending[self.head].end.offset == 0 {
			self.stop()
			return
		}
		current := self.pending[self.head]
		if current.length > 0 && !current.boundedBody {
			self.publish(current)
		}
		self.pending[self.head] = storageHttpPendingRequest{}
		self.head = (self.head + 1) % len(self.pending)
		self.count--
		self.active = false
	case http.StateClosed, http.StateHijacked:
		self.stop()
	}
}

// Send once without waiting. Missing cuts lose only the intervals depending
// on them. The next saved end can still serve as a later request's origin.
func (self *storageHttpRequestQueue) publish(current storageHttpPendingRequest) {
	if current.start.owner == nil || current.end.owner != current.start.owner {
		return
	}
	select {
	case self.results <- storageHttpRequestInterval{
		start: current.start, end: current.end, ordinal: self.ordinal, beforeHandler: current.length == 0,
		boundedBody: current.boundedBody,
	}:
	default:
	}
}
