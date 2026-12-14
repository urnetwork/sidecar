//go:build !sidecar_http

// Incoming §6.7 StreamData offsets by Connect's local receive observation.
// Transport labels alone supply no evidence. These private counts have no
// authority for transfer accounting or stream flow control.
package sidecar

import "github.com/urnetwork/connect"

// One receiving half. Keep only totals and the start of the latest uninterrupted
// run of one carrier class. An optional HTTP cursor follows a single assigned
// response. Every update and snapshot holds the stream's stateLock.
type streamDelivery struct {
	firstOffset uint64
	runOffset   uint64
	runCarrier  connect.ReceiveCarrier
	relay       uint64
	unknown     uint64
	// Last exact response end and the current opt-in observation, if any.
	responseOffset uint64
	response       *storageHttpFraming
}

// Count only the new interval [before, after) accepted by receiveData. These
// disjoint intervals fit in the checked uint64 stream offset even across retries.
func (self *streamDelivery) accept(before, after uint64, carrier connect.ReceiveCarrier) {
	switch carrier {
	case connect.ReceiveCarrierRelay:
		self.relay += after - before
	case connect.ReceiveCarrierDirect:
		// Direct bytes are the remainder once the interval is fully known.
	default:
		carrier = connect.ReceiveCarrierUnknown
		self.unknown += after - before
	}
	if carrier != self.runCarrier {
		self.runOffset = before
		self.runCarrier = carrier
	}
}

// A saved prefix at an externally established HTTP boundary. Identity is the
// receiving half's allocation, unique even across peers with the same stream id.
// Saved cuts retain neither payload bytes nor the stream or its peer.
type streamDeliveryCut struct {
	owner   *streamDelivery
	offset  uint64
	relay   uint64
	unknown uint64
}

// Offset is absolute in this half of the stream. A parser may have read ahead.
// Only the exact origin and points in the latest run remain recoverable without
// a previously saved cut. A read or a handler returning establishes no HTTP cut.
func (self *SubprotocolStream) deliveryCut(offset uint64) (streamDeliveryCut, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.deliveryCutWithLock(offset)
}

// Used also while binding and sealing one HTTP response.
func (self *SubprotocolStream) deliveryCutWithLock(offset uint64) (streamDeliveryCut, bool) {
	d := self.delivery
	state := self.state
	if d == nil || self.closed || state.readStopped || state.err != nil || state.phase == streamPhaseOpening ||
		offset < d.firstOffset || state.consumedOffset < offset || state.receivedOffset < offset {
		return streamDeliveryCut{}, false
	}
	cut := streamDeliveryCut{owner: d, offset: offset}
	if offset == d.firstOffset {
		return cut, true
	}
	if offset < d.runOffset {
		return streamDeliveryCut{}, false
	}
	cut.relay, cut.unknown = d.relay, d.unknown
	tail := state.receivedOffset - offset
	switch d.runCarrier {
	case connect.ReceiveCarrierRelay:
		cut.relay -= tail
	case connect.ReceiveCarrierUnknown:
		cut.unknown -= tail
	}
	return cut, true
}

// Disjoint delivered byte counts on one receiving half.
type streamDeliveryBytes struct {
	relay  uint64
	direct uint64
}

// A nonempty interval between two exact cuts on the same receiving half.
// Missing or unknown evidence in any part makes the entire interval unavailable.
func (self streamDeliveryCut) bytesSince(start streamDeliveryCut) (streamDeliveryBytes, bool) {
	if self.owner == nil || self.owner != start.owner || self.offset <= start.offset ||
		self.unknown != start.unknown || self.relay < start.relay {
		return streamDeliveryBytes{}, false
	}
	width := self.offset - start.offset
	relay := self.relay - start.relay
	if width < relay {
		return streamDeliveryBytes{}, false
	}
	return streamDeliveryBytes{relay: relay, direct: width - relay}, true
}
