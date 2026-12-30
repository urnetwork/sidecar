//go:build !sidecar_http

// A peer that lost its connect session with this client (QD-1185): connect reports it when the peer's unknown-wrap
// nack names no epoch, so the peer restarted or forgot its session state, and the dispatcher ends its Hello with that
// peer, a fourth ending beside HelloCacheTimeout, a change of C15's key and a send's ack error (QD-290). The peer's
// gate lost its Hello with this side too, and a peer restarted under its kept generation shows the same C15 key, so
// nothing else would end this side's Hello before HelloCacheTimeout. A stream open made under the ended Hello and
// rejected INVALID goes once more under a fresh one (stream_open.go), as a call answers the gate's UNAUTHENTICATED.
// A Hello still in flight waits for an answer the peer no longer has, and runs once more at once (rpc_hello.go).
// An edge runs no Hello and keeps no subscription.
//
// The session connect reports is the one this client started. The peer can lack that one alone, with the session it started
// itself, and its own Hello with this side over that one, as they were. This side's record holds the proofs of both, and
// goes whole, so the gate tells the peer's next open that its proof ended here (sessionEndedUnproved, rpc_peer.go).
//
// A peer that restarted holds none of the streams this side had open with it either, and its answers to this side's other
// calls count as its traffic, so the keepalive's silence never comes. Connect's report alone does not tell that peer from
// one that kept its streams and let an idle session go, so it ends at once only the streams whose opener asked for that
// (StreamOpenRequest.EndsWithSession), with PEER_TIMEOUT, as for a peer that went silent: a store's, which its caller
// opens again at no loss. Of the others the peer is asked, and one that never held them resets them (stream_restart.go).
// One still opening is left to its open, which meets the peer's INVALID with a fresh Hello.
//
// A session also says which current store its peer is of, as Hello pinned it (D-PROTO-25, D-PROTO-26): a restricted
// session's peer has no admission standing in this side's store, and a paired device of another island stands by an
// admission that carries capability bit 5, for reach alone. Either is of another store, whose auth pin names another
// log under the one network_id, so HeadCheck compares only generations and ref heads with it (peerSessionOtherStore,
// rpc_headcheck.go). On Pro and Team neither occurs, so every session is of the one log.

package sidecar

import (
	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether peer's session shows a sidecar of another current store than this side's: a restricted session, or an
// admission carrying capability bit 5 (D-PROTO-26). False for no session.
func peerSessionOtherStore(peer *SubprotocolPeerIdentity) bool {
	if peer == nil {
		return false
	}
	return peer.Restricted || (peer.Admission != nil && configRowPaired(peer.Admission.Row))
}

// Subscribes lost to client's EncryptionEventPeerSessionLost, answering the unsubscribe.
func connectPeerSessionLost(client *connect.Client) func(lost func(peerId connect.Id)) (remove func()) {
	return func(lost func(peerId connect.Id)) func() {
		return client.EncryptionSessionManager().AddEncryptionEventCallback(func(event *connect.EncryptionEvent) {
			if event != nil && event.Type == connect.EncryptionEventPeerSessionLost {
				lost(event.PeerId)
			}
		})
	}
}

// Ends the wait of the Hello in flight toward peerId, if there is one, for its answer: the peer lost the session it went
// on. Only takes the state lock, and never blocks.
func (self *Subprotocol) endHelloWaits(peerId connect.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key, pending := range self.pendingRequests {
		if key.peerId != peerId || pending.sessionLost == nil {
			continue
		}
		select {
		case pending.sessionLost <- struct{}{}:
		default:
			// told already
		}
	}
}

// Ends the Hello with peerId, whose connect session with this client is gone, the one in flight with it, and the streams
// that end with it, and has the peer asked about the rest: the next call or open to it runs a fresh Hello. Called from
// connect's callbacks, so it only takes the state locks, queues the resets for the stream sender and wakes the keepalive.
func (self *Subprotocol) peerSessionLost(peerId connect.Id) {
	self.forgetPeer(peerId)
	self.endHelloWaits(peerId)
	self.resetPeerStreams(peerId, protocol.StreamResetCode_RST_PEER_TIMEOUT, func(stream *SubprotocolStream) bool {
		if !stream.endsWithSession {
			return false
		}
		stream.stateLock.Lock()
		defer stream.stateLock.Unlock()
		return stream.state.phase == streamPhaseOpen
	})
	self.probeStreams(peerId)
	if self.log.V(1).Enabled() {
		self.log.Infof("[subprotocol]%s lost its session with this client: its Hello ended\n", peerId)
	}
}
