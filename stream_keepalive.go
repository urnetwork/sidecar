//go:build !sidecar_http

// §6.7's keepalive (§22.5's PEER_TIMEOUT row): while a peer has streams open, PingTimeout without inbound
// traffic from it sends a Ping, and PeerSilenceTimeout resets every stream with it with PEER_TIMEOUT,
// before connect's 60 s sequence exit would end them without a word. Inbound traffic is any frame from the
// peer that passed the inline checks, its Pong or the Error a gate that let its Hello lapse answers a Ping
// with among them, so a pair whose streams are idle stays live on Pings alone.
//
// The silence need not be the peer's. The platform forwards a pair's messages while its soft state shows an open
// contract between the two, and when it loses that state it drops them, both ways and without a word, until a new
// contract of the pair is created (connect/CODESTYLE.md's contract-hole keys). Nothing else would ask for one in time:
// connect does at its 60 s exit, after these streams are gone. So a Ping left unanswered for ContractRenewTimeout asks
// connect for a new contract with the peer, and again each ContractRenewTimeout until PeerSilenceTimeout. What was sent
// meanwhile, the Ping included, goes again on connect's own schedule.
//
// The same loop rereads, for each sidecar peer with streams, its admission in this side's state: a peer the
// state has since revoked, suspended, parked or let expire has its streams reset REVOKED, at the next wake, at
// most PingTimeout after the state moved while streams run (rpc_admission.go's standing). That one rule ends
// them whatever they carry and whichever side opened them, beside what a target rechecks sooner of its own, as
// a socket's listener does. It rereads this side's own admission too, since a sidecar not itself admitted gets
// no peer (§5.6): a side the state revokes resets its sidecar streams REVOKED at its own next wake. So either
// end of a stream may reset it first, each at its own wake on its own view of the state, and the other end
// reads that reset as its peer's unless its own wake came first. A side the state suspends leaves that to its
// peers. Only the streams opened under an admission that ended are reset: a device the store let go opens the
// store's stream again over a restricted session (rpc_restricted.go), often before this loop woke, and that
// stream stands on its listener's word alone.
//
// The same wake times the frames a sidecar stream holds for a Hello to prove a new epoch of its session, and has this
// side prove its own session afresh under its streams (stream_session.go), and asks a peer that may have restarted which
// of its streams it still holds (stream_restart.go).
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
	// ask connect for a new contract with it
	renewContract bool
	// reset its streams with code; UNSPECIFIED for none
	code protocol.StreamResetCode
	// the streams the reset takes, nil for all of the peer's
	match func(stream *SubprotocolStream) bool
}

// The admission a stream's Hello read, which many of a peer's streams share.
type streamAdmissionKey struct {
	sidecarId Id
	version   uint64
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
			if act.renewContract && self.renewContract(act.peerId) {
				self.streams.stats.contractRenewCount.Add(1)
			}
			if act.code != protocol.StreamResetCode_RST_UNSPECIFIED {
				key := act.peerId.String()
				testHookBarrier("stream.keepalive_reset.before", key)
				self.resetPeerStreams(act.peerId, act.code, act.match)
				testHookBarrier("stream.keepalive_reset.after", key)
			}
		}
		if self.ctx.Err() != nil {
			// a dispatcher that closed as the acts ran asks the clock for nothing
			return
		}
		self.streamProbeWake()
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
		renewCount      int
		// each admission its streams were opened under
		identities map[streamAdmissionKey]*SubprotocolPeerIdentity
		// a stream opened under none runs: an edge's, one under a first-use pin, or a restricted session's
		unadmitted bool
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
			snapshot := peerSnapshot{
				peerId:          peer.peerId,
				edge:            peer.edge,
				lastInboundTime: peer.lastInboundTime,
				pinged:          peer.pinged,
				renewCount:      peer.contractRenewCount,
				identities:      map[streamAdmissionKey]*SubprotocolPeerIdentity{},
			}
			for _, stream := range peer.streams {
				if peer.edge || !stream.admitted() {
					snapshot.unadmitted = true
					continue
				}
				snapshot.identities[streamAdmissionKey{sidecarId: stream.identity.SidecarId, version: stream.identity.AdmissionVersion}] = stream.identity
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
		if self.settings.PeerSilenceTimeout <= silence {
			acts = append(acts, streamKeepaliveAct{peerId: snapshot.peerId, code: protocol.StreamResetCode_RST_PEER_TIMEOUT})
			continue
		}
		admitted, revoked := false, false
		for _, identity := range snapshot.identities {
			if self.streamPeerStands(identity) {
				admitted = true
			} else {
				revoked = true
			}
		}
		if revoked {
			acts = append(acts, streamKeepaliveAct{peerId: snapshot.peerId, code: protocol.StreamResetCode_RST_REVOKED,
				match: func(stream *SubprotocolStream) bool {
					return stream.admitted() && !self.streamPeerStands(stream.identity)
				}})
			if !admitted && !snapshot.unadmitted {
				continue
			}
		}
		switch {
		case self.settings.PingTimeout <= silence && !snapshot.pinged:
			acts = append(acts, streamKeepaliveAct{peerId: snapshot.peerId, ping: true})
			// a Ping that went late, as after a sleep, passes over the asks that were due before it
			renewCount := self.streamContractRenewCount(silence)
			self.markStreamPinged(snapshot.peerId, renewCount)
			due(self.streamSilenceDue(snapshot.lastInboundTime, renewCount))
		case snapshot.pinged:
			renewCount := self.streamContractRenewCount(silence)
			if snapshot.renewCount < renewCount {
				acts = append(acts, streamKeepaliveAct{peerId: snapshot.peerId, renewContract: true})
				self.markStreamPinged(snapshot.peerId, renewCount)
			}
			due(self.streamSilenceDue(snapshot.lastInboundTime, renewCount))
		default:
			due(snapshot.lastInboundTime.Add(self.settings.PingTimeout))
		}
		// a sidecar peer's standing is read again at least each PingTimeout while its streams run
		if admitted {
			due(now.Add(self.settings.PingTimeout))
		}
	}
	return acts, next
}

// How many asks for a new contract have fallen due with a peer silent for silence.
func (self *Subprotocol) streamContractRenewCount(silence time.Duration) int {
	if self.renewContract == nil || self.settings.ContractRenewTimeout <= 0 || silence < self.settings.PingTimeout {
		return 0
	}
	return int((silence - self.settings.PingTimeout) / self.settings.ContractRenewTimeout)
}

// When a pinged peer silent since lastInboundTime, for which renewCount asks have fallen due, is next acted on: at the
// next ask, or at the silence bound where no ask comes before it.
func (self *Subprotocol) streamSilenceDue(lastInboundTime time.Time, renewCount int) time.Time {
	silent := lastInboundTime.Add(self.settings.PeerSilenceTimeout)
	if self.renewContract == nil || self.settings.ContractRenewTimeout <= 0 {
		return silent
	}
	renew := lastInboundTime.Add(self.settings.PingTimeout + time.Duration(renewCount+1)*self.settings.ContractRenewTimeout)
	if renew.Before(silent) {
		return renew
	}
	return silent
}

// Records that a Ping went to peerId since its last inbound frame, and that renewCount asks for a new contract have
// fallen due.
func (self *Subprotocol) markStreamPinged(peerId connect.Id, renewCount int) {
	streams := &self.streams
	streams.stateLock.Lock()
	defer streams.stateLock.Unlock()
	if peer := streams.peers[peerId]; peer != nil {
		peer.pinged = true
		peer.contractRenewCount = renewCount
	}
}

// Whether the stream's Hello read an admission, which a restricted session's and a first-use pin's do not. Its identity is
// set before the stream is in its peer's table and never changes.
func (self *SubprotocolStream) admitted() bool {
	return self.identity != nil && self.identity.Admission != nil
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
