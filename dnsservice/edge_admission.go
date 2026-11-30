// The queries connect's WhoDis decoder hands dnsedge on UDP 53 (§12.6's DnsOtherHandler; owner decisions 808,
// 810; QD-1458's first answer). dnsedge runs in connect's process, where one decoder reads UDP 53's socket for
// WhoDis's transport and the zone alike: it keeps each TXT question under a WhoDis tld and hands every other
// well-formed query here. The decoder's read loop serves every WhoDis client on that socket, so the hand-off
// never blocks it (connect/CODESTYLE.md's shared receive callbacks): a query is offered to a queue of at most
// edge.queue queries and edge.queue_bytes bytes with a zero-wait send, and one that does not fit is dropped
// and counted. edge.workers goroutines
// take the queue, each answering one query at a time, a signer's round trip included, and write the answer
// to the query's source on the socket the decoder read it from, whose WriteTo maps a PROXY-wrapped source
// back to the lb's address.
//
// The answer is the edge's own UDP path's (DnsEdge.answer): a name under a served root is the edge's, any
// other is REFUSED in RRL's error class, a datagram that is no query gets nothing, and RRL decides on the
// resolver's address before anything is signed. A panic while answering ends that query alone: the worker
// recovers, counts it, and takes the next, so a fault in the role never reaches connect's transports
// (owner decision 810).
//
// The decoder hands over a copy of each query (connect's DnsOtherHandler), so the queue owns its bytes and
// borrows no pooled buffer. Close stops admitting, ends the workers, drops what is still queued, and returns
// once every worker has. Nothing here logs a query, a name or an address, and the metrics carry a fixed
// reason (I-13). Safe for concurrent use.

package dnsservice

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/sidecar"
)

// Why an admitted query got no answer, beside edge.go's reasons for the dropped metric.
const (
	// The queue was full as the decoder handed it over, by count or by bytes.
	dnsDroppedQueueFull = "queue_full"
	// Answering it panicked.
	dnsDroppedPanic = "panic"
	// The admission was closed, as it was handed over or while it waited.
	dnsDroppedClosed = "closed"
)

// What an admission takes beyond its edge.
type DnsEdgeAdmissionDeps struct {
	// Lifecycle only: nothing here logs a query, a name or an address. nil discards.
	Log sidecar.Logger
}

// One query the decoder handed over: its bytes, its source, and the socket to answer on.
type dnsAdmittedQuery struct {
	conn  net.PacketConn
	query []byte
	addr  net.Addr
}

// The admission. See the file header.
type DnsEdgeAdmission struct {
	ctx     context.Context
	cancel  context.CancelFunc
	edge    *DnsEdge
	log     sidecar.Logger
	metrics *dnsMetrics
	queue   chan *dnsAdmittedQuery
	workers sync.WaitGroup
	// edge.queue_bytes, and the bytes the queue's queries hold now.
	queueByteCount  int64
	queuedByteCount atomic.Int64
	// How a worker answers one query, the edge's UDP answer; a test of this package replaces it to hold or
	// fail a worker.
	answer func(query []byte, addr net.Addr) []byte
}

// An admission for edge with edge.workers workers and a queue of edge.queue queries and edge.queue_bytes
// bytes, under edge's settings and metrics. It runs until ctx ends or Close.
func NewDnsEdgeAdmission(ctx context.Context, edge *DnsEdge, deps *DnsEdgeAdmissionDeps) (*DnsEdgeAdmission, error) {
	if edge == nil {
		return nil, errors.New("dns edge admission needs an edge")
	}
	if deps == nil {
		deps = &DnsEdgeAdmissionDeps{}
	}
	log := deps.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	settings := &edge.settings.Edge
	if settings.WorkerCount <= 0 || settings.QueueCount <= 0 || settings.QueueByteCount <= 0 {
		return nil, errors.New("dns edge admission needs edge.workers, edge.queue and edge.queue_bytes")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &DnsEdgeAdmission{
		ctx:     cancelCtx,
		cancel:  cancel,
		edge:    edge,
		log:     log,
		metrics: edge.metrics,
		queue:   make(chan *dnsAdmittedQuery, settings.QueueCount),
		// a query's bytes count from its offer until a worker takes it
		queueByteCount: int64(settings.QueueByteCount),
	}
	self.answer = func(query []byte, addr net.Addr) []byte {
		return self.edge.answer(query, dnsPeerAddr(addr), false)
	}
	for range settings.WorkerCount {
		self.workers.Add(1)
		go func() {
			defer self.workers.Done()
			self.work()
		}()
	}
	return self, nil
}

// The DnsOtherHandler for the decoder of conn's queries, connect's PacketTranslationSettings.DnsOtherHandler:
// each call admits one query and returns at once, the answer going to the query's source on conn. Takes
// query, which the decoder hands over as a copy of its own.
func (self *DnsEdgeAdmission) Handler(conn net.PacketConn) func(query []byte, addr net.Addr) {
	return func(query []byte, addr net.Addr) {
		self.offer(&dnsAdmittedQuery{conn: conn, query: query, addr: addr})
	}
}

// Queues one query without waiting, or drops and counts it: past edge.queue_bytes, or with the queue full.
func (self *DnsEdgeAdmission) offer(item *dnsAdmittedQuery) {
	if self.ctx.Err() != nil {
		self.metrics.dropped.Add(1, dnsDroppedClosed)
		return
	}
	byteCount := int64(len(item.query))
	if self.queueByteCount < self.queuedByteCount.Add(byteCount) {
		self.queuedByteCount.Add(-byteCount)
		self.metrics.dropped.Add(1, dnsDroppedQueueFull)
		return
	}
	select {
	case self.queue <- item:
	default:
		self.queuedByteCount.Add(-byteCount)
		self.metrics.dropped.Add(1, dnsDroppedQueueFull)
	}
}

// Takes item's bytes off the queue's count, as a worker or Close takes it.
func (self *DnsEdgeAdmission) taken(item *dnsAdmittedQuery) {
	self.queuedByteCount.Add(-int64(len(item.query)))
}

// One worker: answers what it takes until the admission closes.
func (self *DnsEdgeAdmission) work() {
	for {
		select {
		case <-self.ctx.Done():
			return
		case item := <-self.queue:
			self.taken(item)
			if self.ctx.Err() != nil {
				self.metrics.dropped.Add(1, dnsDroppedClosed)
				return
			}
			self.answerOne(item)
		}
	}
}

// Answers one query to its source, a panic in it ending that query alone.
func (self *DnsEdgeAdmission) answerOne(item *dnsAdmittedQuery) {
	defer func() {
		if recovered := recover(); recovered != nil {
			// the value may hold the query's name, so it is not logged
			self.metrics.dropped.Add(1, dnsDroppedPanic)
			self.log.Errorf("[dnsedge] answering a query panicked; that query is dropped")
		}
	}()
	testHookBarrier("dnsservice.edge_admission_answer.before", "")
	reply := self.answer(item.query, item.addr)
	testHookBarrier("dnsservice.edge_admission_answer", "")
	if reply != nil {
		// a failed write names the address, so it is neither logged nor retried, as the edge's own UDP path
		item.conn.WriteTo(reply, item.addr)
	}
	testHookBarrier("dnsservice.edge_admission_answer.after", "")
}

// Stops admitting and ends every worker, dropping what is still queued. Returns once each has ended: a worker
// in an answer finishes it first, a signer's call bounded by signer.timeout_ms. Safe more than once.
func (self *DnsEdgeAdmission) Close() {
	self.cancel()
	self.workers.Wait()
	for {
		select {
		case item := <-self.queue:
			self.taken(item)
			self.metrics.dropped.Add(1, dnsDroppedClosed)
		default:
			return
		}
	}
}
