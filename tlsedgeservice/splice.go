// §13.5's step 6: the visitor's bytes to the listener's stream and back, untouched, under §6's credit,
// which the stream's Write waits on. A visitor's FIN maps to StreamClose (CloseWrite) and a listener's
// StreamClose to a FIN, so each half closes by itself; a visitor's reset maps to StreamReset and a
// listener's StreamReset to a reset of the visitor's connection.
//
// Each chunk takes capacity from whoever pays for the connection now: the listening network, or from a charge
// bind on the visitor's network, both ways (owner decisions 812 and 813). It is then drawn from its endpoint's
// bandwidth bucket (§13.9), waiting out a draw's debt on the engine's clock. Only bytes actually written are billed.
//
// A spliced connection ends, once, when both halves have closed, when either side resets, when no byte
// has moved for idle_timeout_s, at its grant's expire_time_millis, on a kill of its name, when the lease
// paying for it runs out with nothing to fall back to (RST_QUOTA), at a required charge grant's end
// (RST_QUOTA), and at a drain's or a close's reset. Whatever ends it closes both sides, which is what stops
// the two copies.

package tlsedgeservice

import (
	"errors"
	"io"
	"net"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Closes the visitor's connection so that its peer sees a reset rather than a clean end, where the
// socket can say so.
func tlsEdgeConnReset(conn net.Conn) {
	inner := conn
	if proxied, ok := conn.(*ProxyHeaderConn); ok {
		inner = proxied.Conn
	}
	if lingerer, ok := inner.(interface{ SetLinger(sec int) error }); ok {
		lingerer.SetLinger(0)
	}
	conn.Close()
}

// Ends the connection, once: the first reason stands. A clean end closes both sides; a listener's reset
// resets the visitor; anything else resets the stream with code and the visitor with it.
func (self *tlsEdgeConnection) end(reason string, code protocol.StreamResetCode) {
	self.endOnce.Do(func() {
		self.endReason = reason
		close(self.ended)
		switch reason {
		case tlsStreamEndClosed:
			self.stream.Close()
			self.conn.Close()
		case tlsStreamEndListenerReset:
			self.stream.Close()
			tlsEdgeConnReset(self.conn)
		case tlsStreamEndVisitorReset:
			self.stream.Reset(code)
			self.conn.Close()
		default:
			self.stream.Reset(code)
			tlsEdgeConnReset(self.conn)
		}
	})
}

// Reserves a chunk, then waits for its bandwidth allowance. The returned lease fixes the payer of this write.
func (self *tlsEdgeConnection) admitChunk(byteCount int) (*tlsEdgeLease, bool) {
	service := self.service
	select {
	case <-self.ended:
		return nil, false
	default:
	}
	// a byte that arrived is activity, whether or not its write has finished
	self.lastActiveNanos.Store(service.clock.Now().UnixNano())
	lease, visitorPaid := self.reserveChunk(byteCount)
	if lease == nil {
		self.end(tlsStreamEndQuota, protocol.StreamResetCode_RST_QUOTA)
		return nil, false
	}
	if bucket := self.hold.Bandwidth(); bucket != nil {
		now := service.clock.Now()
		if wait := bucket.Draw(byteCount, now); 0 < wait {
			// the draw's wait runs from its reading of the clock: a wait for that time itself (QD-1425)
			select {
			case <-self.ended:
				service.leases.Complete(lease, byteCount, 0)
				return nil, false
			case <-sidecar.ClockAfterAt(service.clock, now.Add(wait)):
			}
		}
	}
	return lease, visitorPaid
}

// Settles the admitted payer's share of the write, recording exactly the bytes the writer carried.
func (self *tlsEdgeConnection) completeChunk(lease *tlsEdgeLease, visitorPaid bool, reservedByteCount int, carriedByteCount int, direction string) {
	self.service.leases.Complete(lease, reservedByteCount, carriedByteCount)
	if carriedByteCount == 0 {
		return
	}
	if visitorPaid {
		self.payer.stateLock.Lock()
		self.payer.boundByteCount += int64(carriedByteCount)
		self.payer.stateLock.Unlock()
	}
	self.byteCount.Add(int64(carriedByteCount))
	self.service.metrics.bytes.Add(float64(carriedByteCount), direction)
}

// Visitor to listener, until the visitor's FIN, which half-closes the stream, or an end.
func (self *tlsEdgeConnection) copyToListener() {
	buffer := make([]byte, self.service.settings.SpliceBufferByteCount)
	for {
		n, err := self.conn.Read(buffer)
		if 0 < n {
			lease, visitorPaid := self.admitChunk(n)
			if lease == nil {
				return
			}
			written, writeErr := self.stream.Write(buffer[:n])
			self.completeChunk(lease, visitorPaid, n, written, tlsByteDirectionToListener)
			if writeErr != nil || written < n {
				self.end(tlsStreamEndListenerReset, protocol.StreamResetCode_RST_UNSPECIFIED)
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				// FIN maps to StreamClose
				if self.stream.CloseWrite() != nil {
					self.end(tlsStreamEndListenerReset, protocol.StreamResetCode_RST_UNSPECIFIED)
				}
				return
			}
			// RST maps to StreamReset
			self.end(tlsStreamEndVisitorReset, protocol.StreamResetCode_RST_CANCELLED)
			return
		}
	}
}

// Listener to visitor, until the listener's StreamClose, which half-closes the visitor's connection, or
// an end.
func (self *tlsEdgeConnection) copyToVisitor() {
	buffer := make([]byte, self.service.settings.SpliceBufferByteCount)
	for {
		n, err := self.stream.Read(buffer)
		if 0 < n {
			lease, visitorPaid := self.admitChunk(n)
			if lease == nil {
				return
			}
			written, writeErr := self.conn.Write(buffer[:n])
			self.completeChunk(lease, visitorPaid, n, written, tlsByteDirectionToVisitor)
			if writeErr != nil || written < n {
				self.end(tlsStreamEndVisitorReset, protocol.StreamResetCode_RST_CANCELLED)
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				// StreamClose maps to FIN
				writeCloser, ok := self.conn.(interface{ CloseWrite() error })
				if !ok || writeCloser.CloseWrite() != nil {
					// a connection that cannot half-close ends whole
					self.end(tlsStreamEndClosed, protocol.StreamResetCode_RST_UNSPECIFIED)
				}
				return
			}
			// StreamReset maps to RST
			self.end(tlsStreamEndListenerReset, protocol.StreamResetCode_RST_UNSPECIFIED)
			return
		}
	}
}

// Runs both copies until both have returned, ending the connection when no byte has moved for
// idle_timeout_s. Returns with the connection ended and both sides closed.
func (self *tlsEdgeConnection) splice() {
	service := self.service
	idleTimeout := service.settings.IdleTimeout
	// armed before a byte can move, so a byte that moved says the wait is set
	idle := service.clock.After(idleTimeout)
	done := make(chan struct{}, 2)
	go func() {
		self.copyToListener()
		done <- struct{}{}
	}()
	go func() {
		self.copyToVisitor()
		done <- struct{}{}
	}()
	for doneCount := 0; doneCount < 2; {
		select {
		case <-done:
			doneCount += 1
		case <-idle:
			lastActiveNanos := self.lastActiveNanos.Load()
			idleFor := service.clock.Now().UnixNano() - lastActiveNanos
			if int64(idleTimeout) <= idleFor {
				self.end(tlsStreamEndIdle, protocol.StreamResetCode_RST_PEER_TIMEOUT)
				// a nil channel never fires: the copies return now that both sides are closed
				idle = nil
			} else {
				// idleTimeout past the last byte, a time waited for itself (QD-1425)
				idle = sidecar.ClockAfterAt(service.clock, time.Unix(0, lastActiveNanos).Add(idleTimeout))
			}
		}
	}
	// both halves closed by themselves, unless something ended it first
	self.end(tlsStreamEndClosed, protocol.StreamResetCode_RST_UNSPECIFIED)
}
