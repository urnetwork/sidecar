//go:build !sidecar_http

// Streams with a peer that restarted. It holds none of them, while its calls and its answers to this side's count as its
// traffic, so the keepalive's silence (stream_keepalive.go) never comes, and a stream this side only reads would wait
// for as long as its caller does, its credit held and a listener's count of it too. So:
//
//   - A dispatcher answers a frame of a stream it never held with StreamReset{PEER_TIMEOUT}, as for a peer that went
//     silent, naming no final size (streamFinalOffsetUnknown), since what the process before it sent is gone with that
//     process. A stream it held and ended it leaves unanswered, as every reset and reject: a late frame after a clean
//     finish must not end what its sender still reads. The ids tell the two apart. Each side's rise for as long as the
//     peers exist, across restarts too (stream_ids_store.go), and an open goes in its id's order, so a stream of this
//     dispatcher's time is one at or past the first id it opened to the peer, or took from it.
//   - Whoever only reads sends nothing that would be answered, so the peer is asked, once a session with it moves in a
//     way a restart moves it: connect reports that it lost its session with this client (rpc_peer_session.go), or a
//     Hello proves one of the pair's sessions at another epoch than before (stream_session.go). The question is a
//     StreamWindow of each stream that still owes something, where its window already stands. A peer that kept the
//     stream takes nothing from it.
//
// The keepalive's wake asks, off connect's callbacks and the inline path, and again at its next wake where connect
// would not take the question. The answer of a restarted peer rides a session whose new epoch a Hello has to prove
// first, like any frame of the stream, so it ends the stream at once under a proof and with IDENTITY at
// StreamSessionHoldTimeout without one.

package sidecar

import (
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether this dispatcher held streamId with peerId at some time, or has not opened it yet.
func (self *Subprotocol) streamEverHeld(peerId connect.Id, streamId uint64) bool {
	streams := &self.streams
	streams.stateLock.Lock()
	defer streams.stateLock.Unlock()
	peer := streams.peers[peerId]
	if peer == nil {
		return false
	}
	if peers, accepted := peer.ids.accepted(streamId); peers {
		return accepted
	}
	first := peer.firstOpenedId.Load()
	return first != 0 && first <= streamId
}

// Tells the sender of a frame of a stream that is not in the table that this dispatcher never held it, if so. Inline:
// the answer goes through the reply queue, behind the reject of an open the frame may have followed.
func (self *Subprotocol) answerStreamNeverHeld(sourceId connect.Id, transferKey connect.TransferKey, envelope *protocol.Envelope) {
	switch protocol.MessageType(envelope.Type) {
	case protocol.MessageType_STREAM_ACCEPT, protocol.MessageType_STREAM_DATA, protocol.MessageType_STREAM_WINDOW, protocol.MessageType_STREAM_CLOSE:
	default:
		// a reset or a reject ended it at its sender: nothing to say, and no answer to an answer
		return
	}
	if self.streamEverHeld(sourceId, envelope.StreamId) {
		return
	}
	body, err := proto.Marshal(&protocol.StreamReset{
		Code:        uint32(protocol.StreamResetCode_RST_PEER_TIMEOUT),
		FinalOffset: streamFinalOffsetUnknown,
	})
	if err != nil {
		// two integers always encode
		panic(err)
	}
	self.offerReply(subprotocolReply{
		destinationId: sourceId,
		transferKey:   transferKey,
		messageType:   protocol.MessageType_STREAM_RESET,
		streamId:      envelope.StreamId,
		body:          body,
		streamFrame:   true,
	})
}

// Has the keepalive's next wake, which this brings on, ask peerId which of its streams with this side it still holds.
func (self *Subprotocol) probeStreams(peerId connect.Id) {
	if self.markStreamProbeDue(peerId) {
		self.streams.change.Update(func(change uint64) uint64 { return change + 1 })
	}
}

// Marks peerId to be asked at the keepalive's next wake; false when it has no stream.
func (self *Subprotocol) markStreamProbeDue(peerId connect.Id) bool {
	streams := &self.streams
	streams.stateLock.Lock()
	defer streams.stateLock.Unlock()
	peer := streams.peers[peerId]
	if peer == nil || len(peer.streams) == 0 {
		return false
	}
	peer.probeDue = true
	return true
}

// A Hello proved session with peerId at its epoch: true when it stood at another before, or was not proved while the
// peer's streams ran, as the first Hello of a restarted peer finds it.
func (self *Subprotocol) streamSessionEpochMoved(peerId connect.Id, session subprotocolSession) bool {
	streams := &self.streams
	streams.stateLock.Lock()
	defer streams.stateLock.Unlock()
	peer := streams.peers[peerId]
	if peer == nil || len(peer.streams) == 0 {
		return false
	}
	epoch, ok := peer.provenEpochs[session.slot]
	peer.provenEpochs[session.slot] = session.epoch
	return !ok || epoch != session.epoch
}

// The keepalive's wake for the peers to ask: queues each one's questions for the stream sender.
func (self *Subprotocol) streamProbeWake() {
	probed := []*SubprotocolStream{}
	func() {
		streams := &self.streams
		streams.stateLock.Lock()
		defer streams.stateLock.Unlock()
		for _, peer := range streams.peers {
			if !peer.probeDue {
				continue
			}
			peer.probeDue = false
			for _, stream := range peer.streams {
				probed = append(probed, stream)
			}
		}
	}()
	for _, stream := range probed {
		self.queueStreamOutbound(&streamOutbound{destinationId: stream.peerId, opts: stream.opts, stream: stream, probe: true})
	}
}

// One question's try. Connect may hold no session with the peer just then, which ends no stream: the peer is asked again
// at the keepalive's next wake, and not by the sender's own retry, which would hold up every other peer's windows.
func (self *Subprotocol) sendStreamProbe(outbound *streamOutbound) {
	stream := outbound.stream
	window := func() *protocol.StreamWindow {
		stream.stateLock.Lock()
		defer stream.stateLock.Unlock()
		return stream.state.probe()
	}()
	if window == nil {
		return
	}
	body, err := proto.Marshal(window)
	if err != nil {
		// two integers always encode
		panic(err)
	}
	envelope := stream.envelope(protocol.MessageType_STREAM_WINDOW, body)
	if err := self.sendEnvelopeAcked(outbound.destinationId, envelope, ignoreSubprotocolAck, 0, outbound.opts...); err != nil {
		self.markStreamProbeDue(outbound.destinationId)
	}
}
