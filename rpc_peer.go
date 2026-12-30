//go:build !sidecar_http

// What the dispatcher keeps per source: a bounded queue with the worker that drains it, and the
// identity gate's record of a verified Hello.
//
// The queue is how the inline handler hands work on without waiting. It holds at most
// PeerQueueMessageCount envelopes. Chunks of a solicited HeadCheckProof can use the shared reassembly
// budget for room up to the proof's chunk count (§6.5). Each queued body owns a pool buffer
// (connect.RetainSubprotocolBytes), so the frame connect lent the handler is free when the handler
// returns. A source has a worker while its queue holds anything: the handler starts one when it queues
// into an idle queue, and the worker retires, taking the queue with it, when it finds the queue empty.
// Both happen under stateLock, so an envelope is never queued behind a worker that has gone. One
// source's slow component stalls only that source: a full queue refuses with RESOURCE_EXHAUSTED and
// every other source keeps its own worker.
//
// The gate is closed for every peer until its Hello or HelloResult verifies (rpc_hello.go). A record
// names C15's key on the frame that verified it, the peer it showed and each session the peer proved with its
// epoch (D-PROTO-28; rpc_session_proof.go), and ends at HelloCacheTimeout; a frame under another key closes the
// gate at once (plan-PROTO-small-readings.md's reading 1), and a frame at another epoch of a proven session ends
// that session's proof, the record with its last.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// One source's queue. Read and written under the Subprotocol's stateLock.
type subprotocolPeer struct {
	sourceId connect.Id
	// oldest first, from head
	queuedItems []subprotocolInbound
	head        int
	// whether a worker drains this queue
	running bool
}

// How many envelopes wait.
func (self *subprotocolPeer) queuedCountWithLock() int {
	return len(self.queuedItems) - self.head
}

// Adds item at the back. The slice is reused from its start rather than grown while it has room before
// head, so a source that is never quite drained holds at most a full queue's worth of it.
func (self *subprotocolPeer) pushWithLock(item subprotocolInbound) {
	switch {
	case self.head == len(self.queuedItems):
		self.queuedItems = self.queuedItems[:0]
		self.head = 0
	case 0 < self.head && len(self.queuedItems) == cap(self.queuedItems):
		waitingCount := copy(self.queuedItems, self.queuedItems[self.head:])
		clear(self.queuedItems[waitingCount:])
		self.queuedItems = self.queuedItems[:waitingCount]
		self.head = 0
	}
	self.queuedItems = append(self.queuedItems, item)
}

// Takes the oldest, which the caller has checked exists.
func (self *subprotocolPeer) popWithLock() subprotocolInbound {
	item := self.queuedItems[self.head]
	// what the slice keeps past this would otherwise pin the body's release
	self.queuedItems[self.head] = subprotocolInbound{}
	self.head += 1
	return item
}

// One envelope past the inline checks, waiting in its source's queue: every field the handler read,
// copied out of a message connect lent it. A value, so queueing it copies and allocates nothing more.
type subprotocolInbound struct {
	sourceId    connect.Id
	transferKey connect.TransferKey
	// C15's key on the frame, read once by the inline handler for the gate and for Hello's check
	clientPublicKey    [ed25519.PublicKeySize]byte
	hasClientPublicKey bool
	// the session that opened the frame, for Hello's session proof (D-PROTO-28)
	session     subprotocolSession
	arrivalTime time.Time

	version     uint32
	messageType uint32
	requestId   uint64
	flags       uint32
	streamId    uint64
	timeoutMs   uint32

	hasChunk            bool
	chunkIndex          uint32
	chunkCount          uint32
	chunkTotalByteCount uint32
	// only a final chunk carries a hash, of SHA-256's length; one of any other length can never sit in
	// §6.5's layout, so such a chunk keeps only that it was malformed, which reassembly then drops it for
	chunkSha256          [sha256.Size]byte
	hasChunkSha256       bool
	chunkSha256Malformed bool

	// a pool copy this item owns until release, or nil for an empty body
	body                []byte
	releaseBody         func()
	extraQueueByteCount int64
}

// Copies what the handler read out of envelope, retaining its body in a pool buffer.
func newSubprotocolInbound(
	sourceId connect.Id,
	transferKey connect.TransferKey,
	clientPublicKey [ed25519.PublicKeySize]byte,
	hasClientPublicKey bool,
	session subprotocolSession,
	arrivalTime time.Time,
	envelope *protocol.Envelope,
) subprotocolInbound {
	item := subprotocolInbound{
		sourceId:           sourceId,
		transferKey:        transferKey,
		clientPublicKey:    clientPublicKey,
		hasClientPublicKey: hasClientPublicKey,
		session:            session,
		arrivalTime:        arrivalTime,
		version:            envelope.Version,
		messageType:        envelope.Type,
		requestId:          envelope.RequestId,
		flags:              envelope.Flags,
		streamId:           envelope.StreamId,
		timeoutMs:          envelope.TimeoutMs,
	}
	if chunk := envelope.Chunk; chunk != nil {
		item.hasChunk = true
		item.chunkIndex = chunk.Index
		item.chunkCount = chunk.Count
		item.chunkTotalByteCount = chunk.TotalByteCount
		switch len(chunk.Sha256) {
		case 0:
		case sha256.Size:
			copy(item.chunkSha256[:], chunk.Sha256)
			item.hasChunkSha256 = true
		default:
			item.chunkSha256Malformed = true
		}
	}
	if 0 < len(envelope.Body) {
		item.body, item.releaseBody = connect.RetainSubprotocolBytes(envelope.Body)
	}
	return item
}

// The envelope again, borrowing the item's body, for reassembly and dispatch.
func (self *subprotocolInbound) envelope() *protocol.Envelope {
	envelope := &protocol.Envelope{
		Version:   self.version,
		Type:      self.messageType,
		RequestId: self.requestId,
		Flags:     self.flags,
		StreamId:  self.streamId,
		TimeoutMs: self.timeoutMs,
		Body:      self.body,
	}
	if self.hasChunk {
		envelope.Chunk = &protocol.Chunk{
			Index:          self.chunkIndex,
			Count:          self.chunkCount,
			TotalByteCount: self.chunkTotalByteCount,
		}
		switch {
		case self.chunkSha256Malformed:
			envelope.Chunk.Sha256 = []byte{0}
		case self.hasChunkSha256:
			envelope.Chunk.Sha256 = self.chunkSha256[:]
		}
	}
	return envelope
}

// Gives the body's pool buffer back. Once per item: the zero item and a released one hold none.
func (self *subprotocolInbound) release(stats *subprotocolStats) {
	if self.releaseBody != nil {
		self.releaseBody()
		self.releaseBody = nil
		self.body = nil
		stats.heldBufferCount.Add(-1)
	}
}

// Whether the item asks for an answer: a request from a peer, which ControlId never sends.
func (self *subprotocolInbound) answerable() bool {
	return self.sourceId != connect.ControlId && self.flags&(EnvelopeFlagResponse|EnvelopeFlagNoReply) == 0
}

// What enqueue did with an envelope.
type subprotocolEnqueueResult int

const (
	// in its source's queue
	subprotocolEnqueued subprotocolEnqueueResult = iota
	// the queue was full
	subprotocolQueueFull
	// the Subprotocol has closed
	subprotocolEnqueueClosed
)

// Offers an envelope that passed every inline check to its source's queue with zero wait, starting the
// source's worker if it has none. The body is retained before the lock and given back if the queue
// refuses, so a refusal leaves the pool as it found it.
func (self *Subprotocol) enqueue(
	sourceId connect.Id,
	transferKey connect.TransferKey,
	clientPublicKey [ed25519.PublicKeySize]byte,
	hasClientPublicKey bool,
	session subprotocolSession,
	envelope *protocol.Envelope,
) subprotocolEnqueueResult {
	item := newSubprotocolInbound(sourceId, transferKey, clientPublicKey, hasClientPublicKey, session, self.clock.Now(), envelope)
	if item.releaseBody != nil {
		self.stats.heldBufferCount.Add(1)
	}
	result := subprotocolEnqueued
	var startPeer *subprotocolPeer
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			result = subprotocolEnqueueClosed
			return
		}
		peer := self.sourceIdPeers[sourceId]
		if peer == nil {
			peer = &subprotocolPeer{sourceId: sourceId}
			self.sourceIdPeers[sourceId] = peer
		}
		if self.settings.PeerQueueMessageCount <= peer.queuedCountWithLock() {
			extraByteCount := int64(len(item.body))
			if !self.proofFitsQueueWithLock(peer, &item, envelope) || !self.budget.reserveReassembly(extraByteCount) {
				result = subprotocolQueueFull
				return
			}
			item.extraQueueByteCount = extraByteCount
		}
		peer.pushWithLock(item)
		if !peer.running {
			peer.running = true
			// under the lock, before Close can set closed and wait
			self.workers.Add(1)
			startPeer = peer
		}
	}()
	if result != subprotocolEnqueued {
		item.release(&self.stats)
		return result
	}
	self.stats.queuedCount.Add(1)
	if startPeer != nil {
		go self.runPeer(startPeer)
	}
	return result
}

// A complete solicited proof can arrive before its worker drains the normal queue. A proof only
// extends the queue if the declared body and this chunk fit the layout and its call is still pending.
func (self *Subprotocol) proofFitsQueueWithLock(peer *subprotocolPeer, item *subprotocolInbound, envelope *protocol.Envelope) bool {
	return self.expectingHeadCheckProofWithLock(item) &&
		int64(item.chunkTotalByteCount) <= self.settings.headCheckMaxProofBodyByteCount() &&
		peer.queuedCountWithLock() < int(item.chunkCount) &&
		chunkFitsLayout(envelope)
}

// One source's worker: takes its queue in order until it is empty, then retires. Once the Subprotocol
// is closing it gives back what is queued without running it, so Close's join returns every buffer.
func (self *Subprotocol) runPeer(peer *subprotocolPeer) {
	defer self.workers.Done()
	// an opaque id, computed here and not on the inline path
	barrierKey := peer.sourceId.String()
	for {
		testHookBarrier("rpc.peer_take.before", barrierKey)
		item, ok := self.takeOrRetire(peer)
		if !ok {
			return
		}
		if 0 < item.extraQueueByteCount {
			self.budget.releaseReassembly(item.extraQueueByteCount)
		}
		if self.ctx.Err() != nil {
			item.release(&self.stats)
			continue
		}
		self.process(&item, barrierKey)
	}
}

// The oldest queued item, or false once the queue is empty, in which case the worker has retired and
// the source's entry is gone: the inline handler, which queues under the same lock, then starts a new
// one.
func (self *Subprotocol) takeOrRetire(peer *subprotocolPeer) (subprotocolInbound, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if peer.queuedCountWithLock() == 0 {
		peer.running = false
		if self.sourceIdPeers[peer.sourceId] == peer {
			delete(self.sourceIdPeers, peer.sourceId)
		}
		return subprotocolInbound{}, false
	}
	return peer.popWithLock(), true
}

// One peer's verified Hello, as the gate reads it per frame.
type subprotocolPeerIdentity struct {
	// C15's key on the frame whose Hello verified, which every later frame must carry
	clientPublicKey [ed25519.PublicKeySize]byte
	// HelloCacheTimeout after the last Hello verified
	expireTime time.Time
	// when the last Hello verified, which remote search reads as the indexer seen (search_remote_transport.go)
	sessionTime time.Time
	// what the Hello showed; nil only where an internal test opened the gate by hand
	peer *SubprotocolPeerIdentity
	// the sessions the peer proved (D-PROTO-28; rpc_session_proof.go), by this side's role in each, never empty: a
	// record whose last proof ends goes
	sessions map[subprotocolSessionSlot]subprotocolProvenSession
}

// One session a peer proved with a Hello or HelloResult: the epoch the proof was over, which every frame on that
// session must carry until the epoch ends, and which verified Hello proved it.
type subprotocolProvenSession struct {
	epoch connect.Id
	// never 0: a call ends only the Hello it went under (rpc_call.go)
	helloSerial uint64
}

// Opens the gate for sourceId on session with no peer behind it, as internal tests do by hand. See
// markPeerVerifiedAs.
func (self *Subprotocol) markPeerVerified(sourceId connect.Id, clientPublicKey [ed25519.PublicKeySize]byte, session subprotocolSession) {
	self.markPeerVerifiedAs(sourceId, clientPublicKey, nil, session)
}

// Opens the gate for sourceId on session, as of now and until HelloCacheTimeout: what Hello's check does once a Hello
// or HelloResult from that peer verifies, with C15's key on that frame, the peer it showed and the session its proof
// was over. The sessions the same peer proved before under the same key keep their proofs, so a pair's Hellos each way
// add up rather than replace each other; a peer that showed another key or identity starts over. A stream with the peer
// on that session, held for the epoch, takes its held frames.
func (self *Subprotocol) markPeerVerifiedAs(sourceId connect.Id, clientPublicKey [ed25519.PublicKeySize]byte, peer *SubprotocolPeerIdentity, session subprotocolSession) {
	now := self.clock.Now()
	expireTime := now.Add(self.settings.HelloCacheTimeout)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.helloSerial += 1
		sessions := map[subprotocolSessionSlot]subprotocolProvenSession{}
		if identity, ok := self.sourceIdIdentities[sourceId]; ok && now.Before(identity.expireTime) &&
			identity.clientPublicKey == clientPublicKey && samePeerIdentity(identity.peer, peer) {
			for slot, proven := range identity.sessions {
				sessions[slot] = proven
			}
		}
		sessions[session.slot] = subprotocolProvenSession{epoch: session.epoch, helloSerial: self.helloSerial}
		if ended := self.sourceIdEndedSessions[sourceId]; ended != nil {
			delete(ended, session.slot)
			if len(ended) == 0 {
				delete(self.sourceIdEndedSessions, sourceId)
			}
		}
		self.sourceIdIdentities[sourceId] = subprotocolPeerIdentity{
			clientPublicKey: clientPublicKey,
			expireTime:      expireTime,
			sessionTime:     now,
			peer:            peer,
			sessions:        sessions,
		}
	}()
	// the frames its streams held for this epoch go on to them (stream_session.go)
	self.streamSessionProved(sourceId, clientPublicKey, peer, session)
}

// Whether two Hellos showed one peer: one sidecar under one identity key and generation, restricted or not. Two that
// an internal test's hand left without a peer are the same.
func samePeerIdentity(a *SubprotocolPeerIdentity, b *SubprotocolPeerIdentity) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.SidecarId == b.SidecarId && a.Generation == b.Generation && a.Restricted == b.Restricted &&
		bytes.Equal(a.IdentityPublicKey, b.IdentityPublicKey)
}

// The serial of the Hello that proved this side's own session with peerId (ownSessionSlot), which this side's calls
// ride, and 0 with none standing.
func (self *Subprotocol) standingHelloSerial(peerId connect.Id) uint64 {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.sourceIdIdentities[peerId]
	if !ok || !now.Before(identity.expireTime) {
		return 0
	}
	return identity.sessions[ownSessionSlot()].helloSerial
}

// Whether a Hello with peerId stands that proved this side's own session with it: what a call or open needs before it
// sends (EnsureHello). A Hello the peer sent proves the peer's session, not this one.
func (self *Subprotocol) ownSessionProvenWithLock(peerId connect.Id, now time.Time) bool {
	identity, ok := self.sourceIdIdentities[peerId]
	if !ok || !now.Before(identity.expireTime) {
		return false
	}
	_, proven := identity.sessions[ownSessionSlot()]
	return proven
}

// When the Hello with peerId verified, and false with none standing.
func (self *Subprotocol) sessionTime(peerId connect.Id) (time.Time, bool) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.sourceIdIdentities[peerId]
	if !ok || !now.Before(identity.expireTime) {
		return time.Time{}, false
	}
	return identity.sessionTime, true
}

// Whether a verified Hello with clientId stands now, reading the gate and running nothing.
func (self *Subprotocol) peerVerified(clientId connect.Id) bool {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.sourceIdIdentities[clientId]
	return ok && now.Before(identity.expireTime)
}

// Tells the host that sourceId spoke on its verified session (SubprotocolEnv.PeerHeard).
func (self *Subprotocol) noteHeard(sourceId connect.Id, answer bool) {
	if self.peerHeard == nil {
		return
	}
	now := self.clock.Now()
	peer := func() *SubprotocolPeerIdentity {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if identity, ok := self.sourceIdIdentities[sourceId]; ok && now.Before(identity.expireTime) {
			return identity.peer
		}
		return nil
	}()
	if peer != nil && !peer.Restricted {
		self.peerHeard(peer, answer)
	}
}

// Closes the gate for sourceId: on a send's ack error or a refused Hello (reading 1), or on the peer's lost
// connect session (QD-1185). A peer with no record is left as it is.
func (self *Subprotocol) forgetPeer(sourceId connect.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgetPeerWithLock(sourceId)
}

// Closes the gate for sourceId at this side alone, whose peer may not know: each session the peer proved is noted, so an open on it is
// told (sessionEndedUnproved). The caller holds stateLock.
func (self *Subprotocol) forgetPeerWithLock(sourceId connect.Id) {
	for slot := range self.sourceIdIdentities[sourceId].sessions {
		self.noteSessionEndedWithLock(sourceId, slot)
	}
	delete(self.sourceIdIdentities, sourceId)
}

// Notes that this side's gate ended the proof of sourceId's session. The caller holds stateLock.
func (self *Subprotocol) noteSessionEndedWithLock(sourceId connect.Id, slot subprotocolSessionSlot) {
	ended := self.sourceIdEndedSessions[sourceId]
	if ended == nil {
		ended = map[subprotocolSessionSlot]struct{}{}
		self.sourceIdEndedSessions[sourceId] = ended
	}
	ended[slot] = struct{}{}
}

// Ends the proof of this side's own session with sourceId only while the Hello that proved it is the one helloSerial
// names: a call that went under that Hello and met a refusal ends it, and leaves alone a fresh one another call's Hello
// verified meanwhile, which the peer's gate holds too, and the proof of the peer's own session, which its calls ride.
func (self *Subprotocol) forgetPeerHello(sourceId connect.Id, helloSerial uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if identity, ok := self.sourceIdIdentities[sourceId]; ok && identity.sessions[ownSessionSlot()].helloSerial == helloSerial {
		self.endSessionWithLock(sourceId, identity, ownSessionSlot())
	}
}

// Ends the proof of one session of the peer's record, and the record with its last proof. The caller holds stateLock.
func (self *Subprotocol) endSessionWithLock(sourceId connect.Id, identity subprotocolPeerIdentity, slot subprotocolSessionSlot) {
	sessions := map[subprotocolSessionSlot]subprotocolProvenSession{}
	for other, proven := range identity.sessions {
		if other != slot {
			sessions[other] = proven
		}
	}
	if len(sessions) == 0 {
		delete(self.sourceIdIdentities, sourceId)
		return
	}
	identity.sessions = sessions
	self.sourceIdIdentities[sourceId] = identity
}

// A frame from sourceId on session: a proof of that session over another epoch ends, as §6.4's Hello endings have it
// (D-PROTO-28), whatever the frame is. The caller holds stateLock. Answers the record as it stands after.
func (self *Subprotocol) endMovedSessionWithLock(sourceId connect.Id, session subprotocolSession) (subprotocolPeerIdentity, bool) {
	identity, ok := self.sourceIdIdentities[sourceId]
	if !ok || !session.ok {
		return identity, ok
	}
	if proven, has := identity.sessions[session.slot]; has && proven.epoch != session.epoch {
		self.endSessionWithLock(sourceId, identity, session.slot)
		self.noteSessionEndedWithLock(sourceId, session.slot)
		identity, ok = self.sourceIdIdentities[sourceId]
	}
	return identity, ok
}

// Whether a Hello proved sourceId's session, this side ended that proof, and no Hello has proved the session since. An open that the gate
// refuses for that says so, since its opener's Hello can still stand: the opener can be at the earlier epoch, or this side can have closed
// its gate (forgetPeer) for a reason that ended nothing at the opener. An admission that ended, or another key, is not noted.
func (self *Subprotocol) sessionEndedUnproved(sourceId connect.Id, session subprotocolSession) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ended := self.sourceIdEndedSessions[sourceId][session.slot]
	return ended && session.ok
}

// endMovedSessionWithLock for a frame the gate passes on other grounds: a frame of an open stream, held to its stream's
// session instead (stream_session.go).
func (self *Subprotocol) endMovedSession(sourceId connect.Id, session subprotocolSession) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.endMovedSessionWithLock(sourceId, session)
}

// Whether an envelope belongs to the Hello exchange the gate exists for, and so passes it closed: a
// Hello, a HelloResult answering one this side sent, or an Error answering one. Call and OpenStream go
// through ensurePeerVerified, so a Hello is the only request this side sends a peer the gate is closed
// to, but a call's Hello may end while the call is in flight. An Error passes and answers that call, the
// gate's UNAUTHENTICATED among them, and any other answer the gate refuses tells the call it was dropped
// (noteAnswerRefused).
func helloExchange(messageType uint32, flags uint32) bool {
	response := flags&EnvelopeFlagResponse != 0
	switch protocol.MessageType(messageType) {
	case protocol.MessageType_HELLO:
		return !response
	case protocol.MessageType_HELLO_RESULT, protocol.MessageType_ERROR:
		return response
	}
	return false
}

// Step 5, the identity gate (D-PROTO-13, D-PROTO-28): open only while sourceId's verified Hello stands, this frame
// carries the C15 key it verified under, and the session that opened the frame is one the peer proved, at the epoch it
// proved. A frame with no key, or on a session the peer proved nothing of, is refused and leaves the record; one under
// another key means the session was re-keyed, which closes the gate at once, and one at another epoch ends that
// session's proof first, whatever the frame.
func (self *Subprotocol) identityAdmits(
	sourceId connect.Id,
	messageType uint32,
	flags uint32,
	clientPublicKey [ed25519.PublicKeySize]byte,
	hasClientPublicKey bool,
	session subprotocolSession,
) bool {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.endMovedSessionWithLock(sourceId, session)
	if helloExchange(messageType, flags) {
		return true
	}
	switch {
	case !ok:
		return false
	case !now.Before(identity.expireTime):
		self.forgetPeerWithLock(sourceId)
		return false
	case !hasClientPublicKey:
		return false
	case clientPublicKey != identity.clientPublicKey:
		delete(self.sourceIdIdentities, sourceId)
		return false
	case !session.ok:
		return false
	}
	proven, has := identity.sessions[session.slot]
	return has && proven.epoch == session.epoch
}
