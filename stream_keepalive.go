//go:build !sidecar_http

// §6.7's keepalive (§22.5's PEER_TIMEOUT row): while a peer has streams open, PingTimeout without inbound
// traffic from it sends a Ping, and PeerSilenceTimeout resets every stream with it with PEER_TIMEOUT,
// before connect's 60 s sequence exit would end them without a word. Inbound traffic is any frame from the
// peer that passed the inline checks, its Pong or the Error a gate that let its Hello lapse answers a Ping
// with among them, so a pair whose streams are idle stays live on Pings alone.
//
// The same loop rereads, for each sidecar peer with streams, its admission in this side's state: a peer the
// state has since revoked, suspended, parked or let expire has its streams reset REVOKED, at the next wake, at
// most PingTimeout after the state moved while streams run (rpc_admission.go's standing). That one rule ends
// them whatever they carry and whichever side opened them, beside what a target rechecks sooner of its own, as
// a socket's listener does. It rereads this side's own admission too, since a sidecar not itself admitted gets
// no peer (§5.6): a side the state revokes resets its sidecar streams REVOKED at its own next wake. So either
// end of a stream may reset it first, each at its own wake on its own view of the state, and the other end
// reads that reset as its peer's unless its own wake came first. A side the state suspends leaves that to its
// peers.
//
// The same wake times the frames a sidecar stream holds for a Hello to prove a new epoch of its session, and has this
// side prove its own session afresh under its streams (stream_session.go).
//
// One loop per dispatcher, started with the first stream, which waits on the clock, a change to the
// streams or the dispatcher's end, so it never spins.

package sidecar

import (
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// What one wake found to do with one peer.
type streamKeepaliveAct struct {
	peerId connect.Id
	ping   bool
	// reset its streams with code; UNSPECIFIED for none
	code protocol.StreamResetCode
}

// The keepalive loop. See the file header. No wake acts once the dispatcher has closed, a wake or a change taken as it
// closed included, so no Ping goes and no stream is reset past the end, and a closed dispatcher asks the clock for
// nothing.
func (self *Subprotocol) runStreamKeepalive() {
	defer self.handlers.Done()
	// select takes any of its ready cases at random: a wake or a change taken as the dispatcher closed reads as the end
	for self.ctx.Err() == nil {
		_, changed := self.streams.change.Get()
		now := self.clock.Now()
		acts, next := self.streamKeepaliveActs(now)
		for _, act := range acts {
			if act.ping {
				self.sendStreamPing(act.peerId)
			}
			if act.code != protocol.StreamResetCode_RST_UNSPECIFIED {
				key := act.peerId.String()
				testHookBarrier("stream.keepalive_reset.before", key)
				self.resetPeerStreams(act.peerId, act.code, nil)
				testHookBarrier("stream.keepalive_reset.after", key)
			}
		}
		if self.ctx.Err() != nil {
			// a dispatcher that closed as the acts ran asks the clock for nothing
			return
		}
		if held := self.streamSessionWake(now); !held.IsZero() && (next.IsZero() || held.Before(next)) {
			next = held
		}
		if self.ctx.Err() != nil {
			return
		}
		var wake <-chan time.Time
		if !next.IsZero() {
			// set for next itself (QD-1425), so a clock moved meanwhile does not push the wake past next
			wake = ClockAfterAt(self.clock, next)
		}
		// what a test steps its clock to, once the wait for it is armed
		self.streamKeepaliveArmed.Set(next)
		if !next.IsZero() && !self.clock.Now().Before(next) {
			// the clock reached next while the wake was armed: a clock that takes a timeout from a reading may fire it
			// late, so act again now
			continue
		}
		select {
		case <-wake:
		case <-changed:
		case <-self.ctx.Done():
		}
	}
}

// What is due at now for each peer with streams, and when the next thing falls due, zero for nothing.
func (self *Subprotocol) streamKeepaliveActs(now time.Time) ([]streamKeepaliveAct, time.Time) {
	type peerSnapshot struct {
		peerId          connect.Id
		edge            bool
		lastInboundTime time.Time
		pinged          bool
		identity        *SubprotocolPeerIdentity
	}
	snapshots := []peerSnapshot{}
	func() {
		streams := &self.streams
		streams.stateLock.Lock()
		defer streams.stateLock.Unlock()
		for _, peer := range streams.peers {
			if len(peer.streams) == 0 {
				continue
			}
			snapshot := peerSnapshot{peerId: peer.peerId, edge: peer.edge, lastInboundTime: peer.lastInboundTime, pinged: peer.pinged}
			for _, stream := range peer.streams {
				if stream.identity != nil && stream.identity.Admission != nil {
					snapshot.identity = stream.identity
					break
				}
			}
			snapshots = append(snapshots, snapshot)
		}
	}()
	acts := []streamKeepaliveAct{}
	next := time.Time{}
	due := func(at time.Time) {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	for _, snapshot := range snapshots {
		silence := now.Sub(snapshot.lastInboundTime)
		switch {
		case self.settings.PeerSilenceTimeout <= silence:
			acts = append(acts, streamKeepaliveAct{peerId: snapshot.peerId, code: protocol.StreamResetCode_RST_PEER_TIMEOUT})
			continue
		case !snapshot.edge && snapshot.identity != nil && !self.streamPeerStands(snapshot.identity):
			acts = append(acts, streamKeepaliveAct{peerId: snapshot.peerId, code: protocol.StreamResetCode_RST_REVOKED})
			continue
		case self.settings.PingTimeout <= silence && !snapshot.pinged:
			acts = append(acts, streamKeepaliveAct{peerId: snapshot.peerId, ping: true})
			self.markStreamPinged(snapshot.peerId)
			due(snapshot.lastInboundTime.Add(self.settings.PeerSilenceTimeout))
		case snapshot.pinged:
			due(snapshot.lastInboundTime.Add(self.settings.PeerSilenceTimeout))
		default:
			due(snapshot.lastInboundTime.Add(self.settings.PingTimeout))
		}
		// a sidecar peer's standing is read again at least each PingTimeout while its streams run
		if !snapshot.edge && snapshot.identity != nil {
			due(now.Add(self.settings.PingTimeout))
		}
	}
	return acts, next
}

// Records that a Ping went to peerId since its last inbound frame.
func (self *Subprotocol) markStreamPinged(peerId connect.Id) {
	streams := &self.streams
	streams.stateLock.Lock()
	defer streams.stateLock.Unlock()
	if peer := streams.peers[peerId]; peer != nil {
		peer.pinged = true
	}
}

// Whether a sidecar peer's admission, as its stream's Hello verified it, still stands in this side's state:
// neither revoked, suspended, parked nor expired, and this side itself admitted. Under M1's first-use pins there
// is no admission to read, and it stands.
func (self *Subprotocol) streamPeerStands(identity *SubprotocolPeerIdentity) bool {
	if self.admissions == nil {
		return true
	}
	authority := self.admissions.Authority()
	if authority == nil || !self.admissions.Admitted() || self.peerSuspended(identity) {
		return false
	}
	if authority.Pin().GetVersion() == identity.AdmissionVersion && authorityRemovedThrough(authority) == 0 {
		// an agent's admission ends at its not_after whatever the state does (§7.9)
		notAfter := identity.Admission.Row.GetNotAfter()
		return notAfter == 0 || self.clock.Now().UnixMilli() < notAfter
	}
	return admissionStanding(authority.Admission(identity.SidecarId), identity.SidecarId, self.clock.Now().UnixMilli()) == nil
}

// A Ping to peerId through the stream sender: no body, PingTimeout as its deadline, and its Pong read
// only as inbound traffic, so nothing waits on it.
func (self *Subprotocol) sendStreamPing(peerId connect.Id) {
	self.streams.stats.pingCount.Add(1)
	self.queueStreamOutbound(&streamOutbound{destinationId: peerId, envelope: &protocol.Envelope{
		Version:   WireVersionMajor,
		Type:      uint32(protocol.MessageType_PING),
		RequestId: newRequestId(),
		TimeoutMs: uint32(self.settings.PingTimeout / time.Millisecond),
	}})
}
