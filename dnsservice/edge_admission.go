// UDP 53 shares the decoder's socket with WhoDis (§12.6). The decoder hands off
// ordinary DNS queries to a bounded pool, which answers on the same socket.

package dnsservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
)

// One datagram admitted for an answer to addr on conn.
type dnsEdgeAdmissionQuery struct {
	packet []byte
	addr   net.Addr
	conn   net.PacketConn
}

// DnsEdgeAdmission answers queries handed to an edge by a shared UDP decoder.
// The pool is shared by every decoder socket it handles. It is safe for concurrent use.
type DnsEdgeAdmission struct {
	edge    *DnsEdge
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
	// Detaching the queue on close releases pending packets. An in-flight
	// callback can still hold the old channel, which is never closed.
	queue atomic.Pointer[chan dnsEdgeAdmissionQuery]
}

// NewDnsEdgeAdmission starts a pool using settings' worker and queue counts.
// Nil settings use the edge's settings. Either lifetime ending stops the pool.
func NewDnsEdgeAdmission(ctx context.Context, edge *DnsEdge, settings *DnsEdgeSettings) (*DnsEdgeAdmission, error) {
	if edge == nil || edge.settings == nil {
		return nil, errors.New("dnsedge admission needs an edge")
	}
	if settings == nil {
		settings = &edge.settings.Edge
	}
	workerCount, queueCount := settings.WorkerCount, settings.QueueCount
	if workerCount <= 0 || queueCount <= 0 {
		return nil, fmt.Errorf("%w: edge.workers and edge.queue must be positive", ErrDnsSettingsRefused)
	}
	ctx, cancel := context.WithCancel(ctx)
	self := &DnsEdgeAdmission{edge: edge, ctx: ctx, cancel: cancel}
	queue := make(chan dnsEdgeAdmissionQuery, queueCount)
	self.queue.Store(&queue)
	stopEdge := context.AfterFunc(edge.ctx, cancel)
	context.AfterFunc(ctx, func() {
		self.queue.Store(nil)
		stopEdge()
	})
	self.workers.Add(workerCount)
	for range workerCount {
		go self.run(queue)
	}
	return self, nil
}

// Handler hands a query to the pool without waiting for space or an answer.
// The decoder gives this callback the packet bytes to keep and owns conn.
func (self *DnsEdgeAdmission) Handler(conn net.PacketConn) func(query []byte, addr net.Addr) {
	return func(query []byte, addr net.Addr) {
		queue := self.queue.Load()
		if queue == nil || self.stopping() {
			return
		}
		if conn == nil || addr == nil || len(query) < dnsHeaderByteCount || dns.MaxMsgSize < len(query) {
			self.edge.metrics.dropped.Add(1, dnsDroppedMalformed)
			return
		}
		select {
		case *queue <- dnsEdgeAdmissionQuery{packet: query, addr: addr, conn: conn}:
		default:
			self.edge.metrics.dropped.Add(1, dnsDroppedQueueFull)
		}
	}
}

// Both owners can end admission before the context notification reaches its workers.
func (self *DnsEdgeAdmission) stopping() bool {
	return self.ctx.Err() != nil || self.edge.ctx.Err() != nil
}

// Runs one worker, leaving queued queries behind when its context ends.
func (self *DnsEdgeAdmission) run(queue <-chan dnsEdgeAdmissionQuery) {
	defer self.workers.Done()
	for {
		select {
		case <-self.ctx.Done():
			return
		case query := <-queue:
			if self.stopping() {
				return
			}
			self.answer(query)
		}
	}
}

// Answers one query, keeping a panic local to that query and its fixed counter.
func (self *DnsEdgeAdmission) answer(query dnsEdgeAdmissionQuery) {
	defer func() {
		if recover() != nil {
			self.edge.metrics.dropped.Add(1, dnsDroppedPanic)
		}
	}()
	reply := self.edge.answerWithContext(self.ctx, query.packet, dnsPeerAddr(query.addr), false)
	if reply != nil && !self.stopping() {
		query.conn.WriteTo(reply, query.addr)
	}
}

// Close stops admission and waits for the workers. A decoder owns its socket
// and closes it to release any blocked writes before joining the pool.
func (self *DnsEdgeAdmission) Close() {
	self.cancel()
	self.queue.Store(nil)
	self.workers.Wait()
}
