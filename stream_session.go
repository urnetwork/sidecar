//go:build !sidecar_http

// A sidecar stream's frames held to the session its open went on (QD-1864; D-PROTO-28, §6.4's session proof and Hello
// endings, §6.7). An open passes the identity gate only on a session the peer proved, at the epoch it proved
// (rpc_peer.go), and every later frame of the stream must ride that same session, this side's slot of it (its role
// and companion bit, as connect names it on the frame), at an epoch a Hello proved: the one the open went under, or a
// later one a fresh Hello proved since. A party holding the peer's ClientKey private half could make a session of its
// own under that key, but never a proof over it, so it can put no byte into a stream, nor end or window one: two
// sessions joined in the middle never pass, for streams as for calls.
//
// Connect starts a new epoch of a session at each new send sequence of the session's initiator, which for a stream's
// session is its opener, and names a frame by the epoch its session holds at delivery (C25). So a stream outlives a
// rekey only while a Hello proves the new epoch. A frame at an epoch no Hello has proved is held, decoded and in order,
// ahead of every later frame of its stream, bounded by the stream's credit: its StreamData within the credit the
// stream has committed for its window, which an honest sender never passes, and at most
// StreamSessionHoldControlFrameCount other frames. Like any frame, it ends the proof of its session's earlier epoch
// (rpc_peer.go). The opener runs the fresh Hello at once: when connect says one of its sessions may have moved and
// its own session with a stream's peer is at another epoch than the stream's, and when a frame of its stream arrives
// at a new epoch; the keepalive's wake does both, off the inline path (stream_keepalive.go). The acceptor only holds
// what comes, since a session is proved by its initiator's Hello and the HelloResult that answers it. When a Hello
// proves the held epoch, from the stream's peer under the stream's C15 key, the held frames reach the stream in order
// and the stream is held to that epoch from then on.
//
// A stream's held frames end it with RST_IDENTITY, since its bytes cannot be skipped: when StreamSessionHoldTimeout
// passes with them unproved; when a frame comes at yet another epoch, or a Hello proves another one, so the held
// epoch was left unproved and never will be; when they would pass the hold's bounds; and when a Hello proves their
// epoch for another key or peer. A frame on another of the pair's sessions than its stream's, or on none, is dropped
// and counted, and never reaches the stream (stream_peer.go).
//
// Once a Hello proves a new epoch of the opener's session, the opener sends each stream's window again, unchanged: a
// peer that kept the stream reads nothing new in it, and one that restarted answers that it holds no such stream
// (stream_peer.go), which ends it with PEER_TIMEOUT. Without it a read of a stream whose peer restarted would wait for
// as long as its caller did, while the pair's other calls kept the peer from going silent.
//
// A stream keeps its epoch itself, so it outlives HelloCacheTimeout and any ending of the gate's record while its
// session's epoch holds: only a moved epoch asks for a Hello. One opened to end with its session ends when connect
// reports that the peer lost it (rpc_peer_session.go). Edge streams run no Hello and are not held (stream_edge.go).

package sidecar

import (
	"crypto/ed25519"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// One frame a stream holds for a Hello, decoded, with the carrier receive reads beside it. A nil message is a frame
// that did not decode, which resets the stream with PROTOCOL once its epoch is proved, as at once it would.
type streamHeldFrame struct {
	message proto.Message
	carrier connect.ReceiveCarrier
}

// A stream's frames at an epoch no Hello has proved, oldest first. Under the stream's stateLock.
type streamSessionHold struct {
	// the one epoch every held frame names
	epoch  connect.Id
	frames []streamHeldFrame
	// the held StreamData's bytes, within the credit the stream committed
	dataByteCount int64
	// every other frame held, an empty StreamData among them
	controlFrameCount int
	// when the first held frame came, which StreamSessionHoldTimeout runs from
	startTime time.Time
}

// Subscribes moved to client's word that its established and verified sessions may have changed, which connect gives
// as each epoch establishes, answering the unsubscribe.
func connectSessionsMoved(client *connect.Client) func(moved func()) (remove func()) {
	return func(moved func()) func() {
		return client.EncryptionSessionManager().AddPeerIdentityChangeCallback(moved)
	}
}

// Connect's word that a session may have moved to a new epoch: the keepalive's next wake reads this side's own
// sessions under its streams. Called from connect's callbacks, so it only marks and wakes.
func (self *Subprotocol) sessionsMoved() {
	self.streams.sessionsMoved.Store(true)
	self.streams.change.Update(func(change uint64) uint64 { return change + 1 })
}

// The verified Hello standing with peerId, the C15 key it verified under, and this side's own session with it at the
// epoch a Hello proved, which a stream this side opens goes on and is held to; false while no proof of that session
// stands.
func (self *Subprotocol) peerVerifiedOwnSession(peerId connect.Id) (*SubprotocolPeerIdentity, [ed25519.PublicKeySize]byte, subprotocolSession, bool) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.sourceIdIdentities[peerId]
	if !ok || !now.Before(identity.expireTime) {
		return nil, [ed25519.PublicKeySize]byte{}, subprotocolSession{}, false
	}
	proven, has := identity.sessions[ownSessionSlot()]
	if !has {
		return nil, [ed25519.PublicKeySize]byte{}, subprotocolSession{}, false
	}
	var peer *SubprotocolPeerIdentity
	if identity.peer != nil {
		peer = identity.peer.clone()
	} else {
		// a gate an internal test opened by hand: no Hello's fields behind it
		peer = &SubprotocolPeerIdentity{}
	}
	return peer, identity.clientPublicKey, subprotocolSession{slot: ownSessionSlot(), epoch: proven.epoch, ok: true}, true
}

// Whether the peer a Hello showed is the one a stream opened with: one sidecar under one identity key and generation,
// restricted or not, as samePeerIdentity reads them. A gate an internal test opened by hand shows none, and a stream
// opened under such a gate holds an empty identity.
func streamPeerIdentityMatches(opened *SubprotocolPeerIdentity, shown *SubprotocolPeerIdentity) bool {
	if shown == nil {
		return opened == nil || (opened.SidecarId == (Id{}) && len(opened.IdentityPublicKey) == 0)
	}
	return samePeerIdentity(opened, shown)
}

// Whether a Hello standing now proved stream's session at epoch, from the stream's peer under its C15 key. Takes the
// gate's lock, so the caller holds no stream's.
func (self *Subprotocol) streamSessionProven(stream *SubprotocolStream, epoch connect.Id) bool {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.sourceIdIdentities[stream.peerId]
	if !ok || !now.Before(identity.expireTime) || identity.clientPublicKey != stream.clientPublicKey ||
		!streamPeerIdentityMatches(stream.identity, identity.peer) {
		return false
	}
	proven, has := identity.sessions[stream.session.slot]
	return has && proven.epoch == epoch
}

// What one frame of a sidecar stream does at the session check (see the file header).
type streamSessionStep int

const (
	// it reached the stream, or found it ended
	streamSessionDelivered streamSessionStep = iota
	// it waits for a Hello to prove its epoch
	streamSessionHeld
	// it came at another epoch than the frames held ahead of it, which were left unproved
	streamSessionSuperseded
	// holding it would pass the hold's bounds
	streamSessionOverflow
)

// One frame of a sidecar stream on the session it is held to, at epoch, after stream_peer.go checked that it rides
// that session's slot: to the stream at once at the epoch the stream is held to, or at one a standing Hello proved,
// else held for a Hello (see the file header). Inline: never blocks and never sends.
func (self *SubprotocolStream) receiveOnSession(message proto.Message, carrier connect.ReceiveCarrier, epoch connect.Id) {
	// the stream's own epoch with nothing held ahead, which needs no look at the gate
	if self.receiveAtSessionEpoch(message, carrier, epoch) {
		return
	}
	// read before the stream's lock is taken again, since the gate's lock is never taken under a stream's
	proven := self.subprotocol.streamSessionProven(self, epoch)
	var frames streamFrames
	var err error
	step := streamSessionDelivered
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		hold := &self.hold
		switch {
		case self.state.phase == streamPhaseDone:
			// nothing more reaches a stream that ended
			self.hold = streamSessionHold{}
		case len(hold.frames) == 0 && (epoch == self.session.epoch || proven):
			self.session.epoch = epoch
			frames, err = self.receiveWithLock(message, carrier)
		case 0 < len(hold.frames) && epoch != hold.epoch:
			step = streamSessionSuperseded
		case !self.holdWithLock(message, carrier, epoch):
			step = streamSessionOverflow
		default:
			step = streamSessionHeld
		}
	}()
	switch step {
	case streamSessionDelivered:
		self.afterReceive(frames, err)
	case streamSessionHeld:
		// a Hello may have proved the epoch as the frame was held, after its own look found nothing held
		if proven || self.subprotocol.streamSessionProven(self, epoch) {
			self.releaseSession(epoch)
			return
		}
		// the keepalive's wake runs the opener's Hello and times the hold
		self.subprotocol.streams.change.Update(func(change uint64) uint64 { return change + 1 })
	default:
		if self.subprotocol.log.V(1).Enabled() {
			self.subprotocol.log.Infof("[stream]%s/%d: frames at an epoch no Hello proved (%d)\n", self.peerId, self.streamId, step)
		}
		self.resetLocal(protocol.StreamResetCode_RST_IDENTITY)
	}
}

// receiveOnSession's common case: a frame at the epoch the stream is held to, with nothing held ahead, goes to the
// stream, and one for a stream that ended is dropped. False when the frame needs the gate's word.
func (self *SubprotocolStream) receiveAtSessionEpoch(message proto.Message, carrier connect.ReceiveCarrier, epoch connect.Id) bool {
	var frames streamFrames
	var err error
	handled := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.state.phase == streamPhaseDone:
			self.hold = streamSessionHold{}
			return true
		case len(self.hold.frames) == 0 && epoch == self.session.epoch:
			frames, err = self.receiveWithLock(message, carrier)
			return true
		}
		return false
	}()
	if handled {
		self.afterReceive(frames, err)
	}
	return handled
}

// Holds one frame at epoch, the first of a hold or one more at the hold's epoch, within the hold's bounds: false
// when it would pass them. Under stateLock.
func (self *SubprotocolStream) holdWithLock(message proto.Message, carrier connect.ReceiveCarrier, epoch connect.Id) bool {
	hold := &self.hold
	if data, ok := message.(*protocol.StreamData); ok && 0 < len(data.GetData()) {
		dataByteCount := hold.dataByteCount + int64(len(data.GetData()))
		if self.state.committed < dataByteCount {
			return false
		}
		hold.dataByteCount = dataByteCount
	} else {
		if self.subprotocol.settings.StreamSessionHoldControlFrameCount <= hold.controlFrameCount {
			return false
		}
		hold.controlFrameCount += 1
	}
	if len(hold.frames) == 0 {
		hold.epoch = epoch
		hold.startTime = self.subprotocol.clock.Now()
	}
	hold.frames = append(hold.frames, streamHeldFrame{message: message, carrier: carrier})
	self.subprotocol.streams.stats.sessionHeldFrameCount.Add(1)
	return true
}

// A Hello proved the stream's session at epoch, from its peer under its key: the stream is held to that epoch from
// now on, and the frames it held for it reach it in order. Frames held at another epoch were left unproved, which no
// Hello will now prove, and the stream resets with IDENTITY.
func (self *SubprotocolStream) releaseSession(epoch connect.Id) {
	var frames streamFrames
	var err error
	superseded := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.state.phase == streamPhaseDone {
			self.hold = streamSessionHold{}
			return
		}
		if self.session.epoch != epoch {
			self.session.epoch = epoch
			if self.session.slot == ownSessionSlot() && self.state.phase == streamPhaseOpen {
				// a peer that restarted holds the stream no more, and a reader here would send it nothing: the window it
				// has already, sent again, has such a peer answer with a reset (stream_peer.go)
				if self.pendingWindow == nil {
					self.queueWindowWithLock(&protocol.StreamWindow{ConsumedOffset: self.state.consumedOffset, MaxOffset: self.state.maxOffset})
				}
			}
			// what waits on the stream looks again, a test's wait for the epoch among them
			self.notifyWithLock()
		}
		if len(self.hold.frames) == 0 {
			return
		}
		if self.hold.epoch != epoch {
			superseded = true
			return
		}
		held := self.hold.frames
		self.hold = streamSessionHold{}
		for _, frame := range held {
			next, nextErr := self.receiveWithLock(frame.message, frame.carrier)
			if next.reset != nil && frames.reset == nil {
				frames.reset = next.reset
			}
			if nextErr != nil {
				err = nextErr
			}
		}
	}()
	if superseded {
		self.resetLocal(protocol.StreamResetCode_RST_IDENTITY)
		return
	}
	self.afterReceive(frames, err)
}

// A Hello from peerId under clientPublicKey, showing peer, proved session at its epoch (markPeerVerifiedAs): each
// stream with peerId on that session takes the epoch and its held frames. A stream that opened under another key or
// with another peer takes nothing, and frames it held at that epoch, which that session carried, end it with IDENTITY.
func (self *Subprotocol) streamSessionProved(peerId connect.Id, clientPublicKey [ed25519.PublicKeySize]byte, peer *SubprotocolPeerIdentity, session subprotocolSession) {
	if !session.ok {
		return
	}
	for _, stream := range self.streamsOf(peerId) {
		if stream.edge || stream.session.slot != session.slot {
			continue
		}
		if stream.clientPublicKey != clientPublicKey || !streamPeerIdentityMatches(stream.identity, peer) {
			heldThere := func() bool {
				stream.stateLock.Lock()
				defer stream.stateLock.Unlock()
				return 0 < len(stream.hold.frames) && stream.hold.epoch == session.epoch
			}()
			if heldThere {
				stream.resetLocal(protocol.StreamResetCode_RST_IDENTITY)
			}
			continue
		}
		stream.releaseSession(session.epoch)
	}
}

// The keepalive's wake for the streams' sessions (stream_keepalive.go), at now: resets each stream whose held frames
// waited StreamSessionHoldTimeout, and has this side prove its own session afresh with each peer whose stream on it
// holds frames, or whose session connect has since moved to another epoch than a stream's on it. Answers when the
// next hold falls due, zero for none.
func (self *Subprotocol) streamSessionWake(now time.Time) time.Time {
	sidecarStreams := []*SubprotocolStream{}
	func() {
		streams := &self.streams
		streams.stateLock.Lock()
		defer streams.stateLock.Unlock()
		for _, peer := range streams.peers {
			if peer.edge {
				continue
			}
			for _, stream := range peer.streams {
				sidecarStreams = append(sidecarStreams, stream)
			}
		}
	}()
	moved := self.streams.sessionsMoved.Swap(false)
	resets := []*SubprotocolStream{}
	// each peer to prove this side's own session with afresh, by the epoch to prove
	reproves := map[connect.Id]connect.Id{}
	// the epochs this side's own sessions' streams are held to, by peer, read once connect says a session moved
	ownEpochs := map[connect.Id][]connect.Id{}
	next := time.Time{}
	for _, stream := range sidecarStreams {
		var ended bool
		var holding bool
		var holdEpoch connect.Id
		var startTime time.Time
		var epoch connect.Id
		func() {
			stream.stateLock.Lock()
			defer stream.stateLock.Unlock()
			ended = stream.state.phase == streamPhaseDone
			holding = 0 < len(stream.hold.frames)
			holdEpoch = stream.hold.epoch
			startTime = stream.hold.startTime
			epoch = stream.session.epoch
		}()
		own := stream.session.slot == ownSessionSlot()
		switch {
		case ended:
		case holding:
			due := startTime.Add(self.settings.StreamSessionHoldTimeout)
			if !now.Before(due) {
				resets = append(resets, stream)
				continue
			}
			if next.IsZero() || due.Before(next) {
				next = due
			}
			if own {
				reproves[stream.peerId] = holdEpoch
			}
		case own && moved:
			ownEpochs[stream.peerId] = append(ownEpochs[stream.peerId], epoch)
		}
	}
	for peerId, epochs := range ownEpochs {
		if _, ok := reproves[peerId]; ok {
			continue
		}
		_, current, err := self.sessionExporter(peerId, connect.Id{})
		if err != nil {
			// no established session to prove: the next frame or send makes one
			continue
		}
		for _, epoch := range epochs {
			if epoch != current {
				reproves[peerId] = current
				break
			}
		}
	}
	for _, stream := range resets {
		if self.log.V(1).Enabled() {
			self.log.Infof("[stream]%s/%d: held frames waited %s for a Hello\n", stream.peerId, stream.streamId, self.settings.StreamSessionHoldTimeout)
		}
		stream.resetLocal(protocol.StreamResetCode_RST_IDENTITY)
	}
	for peerId, epoch := range reproves {
		self.reproveOwnSession(peerId, epoch)
	}
	return next
}

// This side's own session with peerId is at epoch, or a stream on it holds frames at epoch: a proof of that session
// at another epoch ends (§6.4's Hello endings), and one fresh Hello runs on a goroutine of its own unless one is in
// flight, as for an unasked HelloResult (rpc_hello.go). One that already proved epoch hands it to the streams.
// Called from the keepalive, a handler, so the goroutine it adds is joined with the rest.
func (self *Subprotocol) reproveOwnSession(peerId connect.Id, epoch connect.Id) {
	if self.role != SubprotocolRoleSidecar || peerId == connect.ControlId || self.ctx.Err() != nil {
		return
	}
	now := self.clock.Now()
	proved := false
	var clientPublicKey [ed25519.PublicKeySize]byte
	var peer *SubprotocolPeerIdentity
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		identity, ok := self.sourceIdIdentities[peerId]
		if !ok || !now.Before(identity.expireTime) {
			return
		}
		proven, has := identity.sessions[ownSessionSlot()]
		switch {
		case has && proven.epoch == epoch:
			proved = true
			clientPublicKey = identity.clientPublicKey
			peer = identity.peer
		case has:
			// the session moved on from the epoch its proof was over
			self.endSessionWithLock(peerId, identity, ownSessionSlot())
		}
	}()
	if proved {
		self.streamSessionProved(peerId, clientPublicKey, peer, subprotocolSession{slot: ownSessionSlot(), epoch: epoch, ok: true})
		return
	}
	flight, owner := self.takeHelloFlight(peerId, 0)
	if !owner {
		// a Hello in flight proves the session when its answer verifies
		return
	}
	self.streams.stats.sessionHelloCount.Add(1)
	self.handlers.Add(1)
	go func() {
		defer self.handlers.Done()
		if err := self.runHelloFlight(self.ctx, peerId, flight, now.Add(self.settings.DefaultCallTimeout)); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[stream]fresh Hello to %s for its streams' session: %s\n", peerId, err)
		}
	}()
}
