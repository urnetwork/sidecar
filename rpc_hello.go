//go:build !sidecar_http

// Hello and HelloResult (§6.4): one exchange on the raw envelope path, each up to three envelopes (§6.5). The side
// that wants to talk sends Hello; the side that receives it checks it (rpc_identity.go) and, if it verifies, opens its
// gate to the sender and answers HelloResult with its own fields, which the sender checks in turn before it opens its
// own. Each carries its sender's session proof over the session the Hello rode (rpc_session_proof.go), so one
// exchange proves the initiator's own session both ways, and the initiator first makes that session established
// (sessionReady). Either side refuses with Error{UNAUTHENTICATED} or Error{VERSION}, which carries this side's range of
// wire majors (plan-PROTO-version-error-range), and a refused Hello closes any gate that stood. A Hello that failed
// because this side's own session moved to another epoch under it runs once more (HelloSessionMovedRetryCount). The two
// ends of a session move one after the other, so such a Hello can fail in either's hands: the peer refuses a proof over
// the epoch it has left, or passes it and then has none of its own to show for that epoch (UNAVAILABLE), or this side
// can't check the HelloResult's. This side may be the later one, so a Hello that fails while connect renews the session
// waits for the renewal first (ownSessionMoved).
//
// A Hello in flight as connect reports that the peer lost its session with this client runs once more the same way, at
// once. Its answer is not coming: a peer that restarted in between acknowledged the Hello and took the answer, or the
// rest of its envelopes, along, and no ack error tells of that. Every call and open to the peer joins the Hello in
// flight, so all of them would wait out DefaultCallTimeout for it.
//
// A verified Hello stands for HelloCacheTimeout, until a frame under another C15 key, until a send's ack
// error (plan-PROTO-small-readings reading 1), or until connect reports that the peer lost its session with
// this client (QD-1185, rpc_peer_session.go), and the proof of each session it proved ends with that session's epoch
// (D-PROTO-28, rpc_peer.go). EnsureHello runs a new one when no Hello stands that proved this side's own session, one
// at a time per peer: a second caller joins the first's. Each caller waits within its own ctx and deadline: one that
// joined ends at its own, and when the Hello it joined ended at its caller's ctx or deadline, which says nothing of the
// peer, one of those that joined runs one in its place with the time it has left. Both sides may send Hello at once:
// each answers the other's, so the pair converges.
//
// A HelloResult that no Hello of this side's awaits, from a sidecar this side holds no Hello with, runs a fresh
// one at once (QD-1197). It is the peer's word that its gate just opened to this side under a Hello this side no
// longer holds. Connect does this when it replays this side's earlier Hello to a peer restarted under its kept
// generation, after its report of the lost session ended this side's own. The peer's opens to this side would
// otherwise meet INVALID under the Hello its gate holds, which QD-1185 reads as the listener's own, until
// HelloCacheTimeout. Finding no Hello standing or in flight and starting one are one step, under the state lock
// EnsureHello takes its flight under, so such HelloResults arriving before the fresh Hello's answer verifies, as
// the replay's answer and a late one from before the restart can, start one Hello between them, and one that finds
// a Hello in flight starts nothing. A peer can prompt a Hello this way at most one in flight at a time, as it can
// by sending one.
//
// A HelloResult waits for connect to take it, until its Hello's timeout_ms from the Hello's arrival, on a goroutine of
// its own (QD-1464); the dispatcher's other replies go with zero wait (rpc_send.go). The session it rides back is the
// one its Hello just arrived on, which connect may not yet have established for sending, and a HelloResult lost there
// leaves the initiator waiting out its whole Hello: DefaultCallTimeout on a real clock, and on a fault schedule's fake
// clock, which nothing moves during an exchange, for good. The wait costs nothing the initiator was not already waiting
// for. Waits are held to HelloResultPeerWaitCount a peer, as fresh Hellos on unasked HelloResults are held to one in
// flight; past it, a HelloResult goes with zero wait through the reply queue. The goroutines end with the Subprotocol,
// whose close ends connect's wait.

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The peer answered a Hello with something other than HelloResult or Error.
	errHelloAnswer = errors.New("hello: answered with neither HelloResult nor Error")
)

// One Hello in flight to a peer, which every EnsureHello to that peer waits on.
type helloFlight struct {
	done chan struct{}
	err  error
	// set with err: the Hello ended at the ctx or the deadline of the caller that ran it, not at the peer's word
	abandoned bool
}

// This side's Hello fields toward peerId: its version range, floor, bounds and binding, and the feature
// bits it sends that peer (rpc_features.go).
func (self *Subprotocol) ownHelloFields(peerId connect.Id) *helloFields {
	return &helloFields{
		minVersion:       WireVersionMajor,
		maxVersion:       WireVersionMajor,
		secureVersion:    SecureVersion,
		features:         self.featuresToward(peerId),
		maxBodyByteCount: uint32(self.settings.ReassemblyMaxBodyByteCount),
		initialWindow:    uint32(self.settings.StreamInitialWindowByteCount),
		binding:          self.binding,
	}
}

// Whether this side's own session with clientId has left epoch, the one a failed Hello's proof was over, so that the
// Hello may run again (see the file header). While connect renews a session with clientId, this waits for the end of
// that, until deadline at most. connect tells of an epoch that establishes always, and of an attempt that fails at most
// once in a while, so the failure of one it keeps silent about is waited for until deadline.
func (self *Subprotocol) ownSessionMoved(ctx context.Context, clientId connect.Id, epoch connect.Id, deadline time.Time) bool {
	changed := make(chan struct{}, 1)
	wake := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	defer self.subscribeMoved(wake)()
	defer self.client.EncryptionSessionManager().AddEncryptionEventCallback(func(event *connect.EncryptionEvent) { wake() })()
	var expired <-chan time.Time
	for {
		// read ahead of the epoch, so that a renewal which ends between the two shows in the epoch
		renewing := self.sessionRenewing(clientId)
		_, current, err := self.sessionExporter(clientId, connect.Id{})
		switch {
		case errors.Is(err, connect.ErrSessionExporterUnavailable):
			// it had one when the proof was made: the next epoch is there, and waits for this side's identity proof to go
			// out, which sessionReady waits for
			return true
		case err != nil:
			return false
		case current != epoch:
			return true
		case !renewing:
			return false
		}
		if expired == nil {
			expired = ClockAfterAt(self.clock, deadline)
		}
		select {
		case <-changed:
		case <-expired:
			return false
		case <-ctx.Done():
			return false
		case <-self.ctx.Done():
			return false
		}
	}
}

// The fields as a Hello.
func (self *helloFields) hello() *protocol.Hello {
	return &protocol.Hello{
		MinVersion:       self.minVersion,
		MaxVersion:       self.maxVersion,
		SecureVersion:    self.secureVersion,
		Features:         self.features,
		MaxBodyByteCount: self.maxBodyByteCount,
		InitialWindow:    self.initialWindow,
		Binding:          self.binding,
		SessionProof:     self.sessionProof,
	}
}

// The fields as a HelloResult, the same fields with the same numbers.
func (self *helloFields) helloResult() *protocol.HelloResult {
	return &protocol.HelloResult{
		MinVersion:       self.minVersion,
		MaxVersion:       self.maxVersion,
		SecureVersion:    self.secureVersion,
		Features:         self.features,
		MaxBodyByteCount: self.maxBodyByteCount,
		InitialWindow:    self.initialWindow,
		Binding:          self.binding,
		SessionProof:     self.sessionProof,
	}
}

// A random request_id, never 0.
func newRequestId() uint64 {
	var idBytes [8]byte
	for {
		if _, err := rand.Read(idBytes[:]); err != nil {
			panic(err)
		}
		if requestId := binary.BigEndian.Uint64(idBytes[:]); requestId != 0 {
			return requestId
		}
	}
}

// The verified peer behind clientId, while its Hello stands, and false while none does.
func (self *Subprotocol) PeerIdentity(clientId Id) (*SubprotocolPeerIdentity, bool) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity, ok := self.sourceIdIdentities[connect.Id(clientId)]
	if !ok || !now.Before(identity.expireTime) || identity.peer == nil {
		return nil, false
	}
	return identity.peer.clone(), true
}

// nil once a verified Hello with clientId stands, running one when none does, which waits at most
// DefaultCallTimeout and never past ctx. A refusal answers a *SubprotocolError with the peer's code, and
// a peer whose own HelloResult fails this side's checks answers the check's error.
func (self *Subprotocol) EnsureHello(ctx context.Context, clientId Id) error {
	return self.ensurePeerVerified(ctx, connect.Id(clientId))
}

// EnsureHello past the Hello helloSerial names (standingHelloSerial): a fresh one runs, or the one in flight is joined,
// unless a newer one stands already. The named one holds the gate until the fresh one's answer replaces it. A standing
// Hello keeps the feature bits it was verified with, so this is how a caller that needs a bit the peer may have gained
// since reads them again (§6.11).
func (self *Subprotocol) renewHello(ctx context.Context, clientId connect.Id, helloSerial uint64) error {
	return self.ensureHelloPast(ctx, clientId, helloSerial, self.clock.Now().Add(self.settings.DefaultCallTimeout))
}

// What OpenStream goes through before it sends to clientId (D-PROTO-13). See EnsureHello.
func (self *Subprotocol) ensurePeerVerified(ctx context.Context, clientId connect.Id) error {
	return self.ensurePeerVerifiedWithin(ctx, clientId, self.clock.Now().Add(self.settings.DefaultCallTimeout))
}

// What Call goes through before it sends to clientId: a Hello, if one has to run, waits until deadline at most on this
// side's clock, a wait for that time itself (QD-1425), and never past DefaultCallTimeout or ctx. A second caller joins
// the first's Hello.
func (self *Subprotocol) ensurePeerVerifiedWithin(ctx context.Context, clientId connect.Id, deadline time.Time) error {
	return self.ensureHelloPast(ctx, clientId, 0, deadline)
}

// ensurePeerVerifiedWithin, where the Hello pastSerial names does not count as standing; 0 names none.
func (self *Subprotocol) ensureHelloPast(ctx context.Context, clientId connect.Id, pastSerial uint64, deadline time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.role == SubprotocolRoleEdge {
		// an edge shows no binding and checks none (stream_edge.go)
		return &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: errSubprotocolEdgeRole.Error()}
	}
	// a standing Hello whose peer the state has since revoked or parked is closed first (rpc_admission.go)
	self.peerAdmissionStands(clientId)
	deadline = earlierTime(deadline, self.clock.Now().Add(self.settings.DefaultCallTimeout))
	// set once, for the first flight joined: every flight this caller joins ends for it at one time
	var expired <-chan time.Time
	for {
		flight, owner := self.takeHelloFlight(clientId, pastSerial)
		if flight == nil {
			return nil
		}
		if owner {
			return self.runHelloFlight(ctx, clientId, flight, deadline)
		}
		if expired == nil {
			expired = ClockAfterAt(self.clock, deadline)
		}
		select {
		case <-flight.done:
			if !flight.abandoned {
				return flight.err
			}
			// the caller that ran it is out of time, and this one may not be: it runs one, or joins another's
		case <-expired:
			return &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return errSubprotocolClosed
		}
	}
}

// The Hello toward clientId a caller waits on, found or registered in one step under the state lock: nil while a
// verified Hello stands that proved this side's own session, else the one in flight, which the caller joins, or a new
// one the caller owns and must run with runHelloFlight. So one Hello at a time goes to a peer, however many callers
// and unasked HelloResults ask. The Hello pastSerial names, if any, does not count as standing (renewHello).
func (self *Subprotocol) takeHelloFlight(clientId connect.Id, pastSerial uint64) (flight *helloFlight, owner bool) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ownSessionProvenWithLock(clientId, now) &&
		(pastSerial == 0 || self.sourceIdIdentities[clientId].sessions[ownSessionSlot()].helloSerial != pastSerial) {
		return nil, false
	}
	if flight = self.helloFlights[clientId]; flight != nil {
		return flight, false
	}
	flight = &helloFlight{done: make(chan struct{})}
	self.helloFlights[clientId] = flight
	return flight, true
}

// Runs the Hello of a flight takeHelloFlight gave its caller to own, waiting until deadline at most, then ends the
// flight for every caller that joined it. One that failed as its caller's ctx ended or its deadline came is abandoned:
// the callers that joined it have time of their own.
func (self *Subprotocol) runHelloFlight(ctx context.Context, clientId connect.Id, flight *helloFlight, deadline time.Time) error {
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.helloFlights, clientId)
		close(flight.done)
	}()
	flight.err = self.runHello(ctx, clientId, deadline)
	flight.abandoned = flight.err != nil && (ctx.Err() != nil || !self.clock.Now().Before(deadline))
	return flight.err
}

// Sends one Hello and checks its answer, waiting until deadline at most, and opens the gate on a HelloResult that
// verifies. Every failure leaves the gate closed. The Hello's timeout_ms and its send take what is left of the wait as
// it starts; the wait for the answer is set for deadline itself (QD-1425). A Hello that failed because this side's own
// session moved to another epoch under it runs again, HelloSessionMovedRetryCount times at most (see the file header).
func (self *Subprotocol) runHello(ctx context.Context, clientId connect.Id, deadline time.Time) error {
	proofEpoch, err := self.runHelloOnce(ctx, clientId, deadline)
	for retry := 0; proofEpoch != (connect.Id{}) && retry < self.settings.HelloSessionMovedRetryCount; retry += 1 {
		if !self.ownSessionMoved(ctx, clientId, proofEpoch, deadline) {
			break
		}
		proofEpoch, err = self.runHelloOnce(ctx, clientId, deadline)
	}
	return err
}

// One Hello of runHello's. A failure that a move of this side's own session would explain comes with the epoch that the
// Hello's proof was over: the peer refused it UNAUTHENTICATED or UNAVAILABLE, its HelloResult's proof was over another
// session, or the peer lost that session before its answer came. Any other comes with a zero one.
func (self *Subprotocol) runHelloOnce(ctx context.Context, clientId connect.Id, deadline time.Time) (connect.Id, error) {
	none := connect.Id{}
	timeout := deadline.Sub(self.clock.Now())
	if timeout <= 0 {
		return none, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
	}
	if len(self.binding) == 0 {
		// with no binding to show, no peer could verify this side
		return none, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAUTHENTICATED, Message: "no binding to show"}
	}
	if self.ownBinding == nil || self.signSessionProof == nil {
		// with no session proof to show, no peer could verify this side either (D-PROTO-28)
		return none, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAUTHENTICATED, Message: errHelloSessionProofUnavailable.Error()}
	}
	if !self.selfAdmitted() && !self.restrictedSessionsOn() {
		// until a SidecarAdmit names this sidecar in its own verified state, it gets no peer (§5.6)
		return none, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: "this sidecar is not admitted"}
	}
	// the session the Hello rides, established before its proof can name it
	if err := self.sessionReady(ctx, clientId, deadline); err != nil {
		return none, err
	}
	fields := self.ownHelloFields(clientId)
	sessionProof, proofEpoch, err := self.sessionProofToward(clientId, connect.Id{})
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[subprotocol]no session proof toward %s: %s\n", clientId, err)
		}
		return none, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Reason: SubprotocolReasonEncryption}
	}
	fields.sessionProof = sessionProof
	body, err := proto.Marshal(fields.hello())
	if err != nil {
		return none, err
	}
	requestId := newRequestId()
	if self.settings.HelloMaxBodyByteCount < int64(len(body)) {
		// no peer takes it (§6.5's Hello row)
		return none, &SubprotocolError{Code: protocol.ErrorCode_ERR_TOO_LARGE, RequestId: requestId, Message: "hello past its limit"}
	}
	// up to three envelopes past 4,016 B, chunked as any body is (§6.5)
	envelopes, err := chunkBody(&protocol.Envelope{
		Version:   WireVersionMajor,
		Type:      uint32(protocol.MessageType_HELLO),
		RequestId: requestId,
		TimeoutMs: uint32(timeout / time.Millisecond),
	}, body)
	if err != nil {
		return none, &SubprotocolError{Code: protocol.ErrorCode_ERR_TOO_LARGE, RequestId: requestId}
	}
	pending, remove, err := self.addPending(clientId, requestId, protocol.MessageType_HELLO_RESULT)
	if err != nil {
		return none, err
	}
	defer remove()
	watch := self.watchContract(clientId)
	defer watch.end()
	ack := watch.ack(self.forgetPeerOnAckError(clientId))
	for _, envelope := range envelopes {
		// each send waits what is left of the Hello's own, as its one envelope did
		if err := self.sendEnvelopeAcked(clientId, envelope, ack, max(deadline.Sub(self.clock.Now()), 0)); err != nil {
			return none, sendFailure(err, requestId)
		}
		watch.sent()
	}

	response, err := self.awaitPending(ctx, pending, deadline, requestId)
	if err != nil {
		if code, _ := SubprotocolErrorCode(err); code == protocol.ErrorCode_ERR_UNAVAILABLE {
			// the peer lost the session the Hello went on
			return proofEpoch, err
		}
		return none, err
	}
	switch {
	case response.envelope.Type == uint32(protocol.MessageType_HELLO_RESULT) && response.envelope.Flags&EnvelopeFlagError == 0:
		result := &protocol.HelloResult{}
		if err := proto.Unmarshal(response.envelope.Body, result); err != nil {
			self.forgetPeer(clientId)
			return none, errHelloMalformed
		}
		peer, _, err := self.checkHello(ctx, clientId, helloFieldsOfResult(result), response.clientPublicKey, response.hasClientPublicKey, response.session)
		if err != nil {
			self.forgetPeer(clientId)
			if errors.Is(err, errHelloSessionProofExporter) {
				return proofEpoch, err
			}
			return none, err
		}
		self.markPeerVerifiedAs(clientId, response.clientPublicKey, peer, response.session)
		self.noteHeard(clientId, true)
		return none, nil
	case response.envelope.Type == uint32(protocol.MessageType_ERROR):
		self.forgetPeer(clientId)
		err := responseError(response.envelope, requestId)
		if code, _ := SubprotocolErrorCode(err); code == protocol.ErrorCode_ERR_UNAUTHENTICATED || code == protocol.ErrorCode_ERR_UNAVAILABLE {
			return proofEpoch, err
		}
		return none, err
	}
	self.forgetPeer(clientId)
	return none, errHelloAnswer
}

// A HelloResult no Hello of this side's awaits came from peerId, on its source's worker: with no Hello standing toward a
// sidecar and none in flight, one fresh Hello runs on a goroutine of its own (see the file header). The worker takes
// the flight itself, so the next unasked HelloResult it takes from the peer finds the Hello in flight and starts
// nothing, and no goroutine waits on a Hello another started. An edge's dispatcher, and a peer it knows as an edge,
// run none.
func (self *Subprotocol) helloAnsweredUnasked(peerId connect.Id) {
	if self.role != SubprotocolRoleSidecar || peerId == connect.ControlId || self.ctx.Err() != nil {
		return
	}
	if known, edge := self.streamPeerKind(peerId); known && edge {
		return
	}
	flight, owner := self.takeHelloFlight(peerId, 0)
	if !owner {
		// a Hello stands, or one in flight opens this side's gate when its answer verifies
		return
	}
	self.stats.helloUnaskedCount.Add(1)
	// a worker adds its goroutine before Close joins the handlers, since the workers are joined first
	self.handlers.Add(1)
	go func() {
		defer self.handlers.Done()
		if err := self.runHelloFlight(self.ctx, peerId, flight, self.clock.Now().Add(self.settings.DefaultCallTimeout)); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[subprotocol]fresh Hello to %s on its unasked HelloResult: %s\n", peerId, err)
		}
	}()
}

// The responder's half, on the source's worker: checks the peer's Hello, and opens the gate and answers
// HelloResult if it verifies, waiting until the Hello's timeout_ms at most for connect to take it (answerHello),
// else closes the gate and refuses with the check's code, with zero wait.
func (self *Subprotocol) dispatchHello(ctx context.Context, message *subprotocolMessage) {
	envelope := message.envelope
	if !message.answerable() {
		self.stats.unroutedCount.Add(1)
		return
	}
	refuse := func(code protocol.ErrorCode) {
		self.forgetPeer(message.sourceId)
		self.offerReply(refusalReply(message.sourceId, message.transferKey, envelope.RequestId, envelope.StreamId, code))
	}
	hello := &protocol.Hello{}
	if err := proto.Unmarshal(envelope.Body, hello); err != nil {
		refuse(protocol.ErrorCode_ERR_INVALID_ARGUMENT)
		return
	}
	peer, code, err := self.checkHello(ctx, message.sourceId, helloFieldsOf(hello), message.clientPublicKey, message.hasClientPublicKey, message.session)
	if err != nil {
		self.stats.helloRefusedCount.Add(1)
		if self.log.V(1).Enabled() {
			self.log.Infof("[subprotocol]hello from %s refused: %s\n", message.sourceId, err)
		}
		refuse(code)
		return
	}
	// this side's proof of the same session, from its other end: the one the HelloResult rides back on (D-PROTO-28)
	fields := self.ownHelloFields(message.sourceId)
	fields.sessionProof, _, err = self.sessionProofToward(message.sourceId, message.session.epoch)
	if err != nil {
		// a HelloResult without a proof no peer takes
		if self.log.V(1).Enabled() {
			self.log.Infof("[subprotocol]no session proof for %s: %s\n", message.sourceId, err)
		}
		refuse(protocol.ErrorCode_ERR_UNAVAILABLE)
		return
	}
	body, err := proto.Marshal(fields.helloResult())
	if err != nil || self.settings.HelloMaxBodyByteCount < int64(len(body)) {
		// a HelloResult past §6.5's limit no peer takes
		refuse(protocol.ErrorCode_ERR_UNAVAILABLE)
		return
	}
	self.markPeerVerifiedAs(message.sourceId, message.clientPublicKey, peer, message.session)
	self.noteHeard(message.sourceId, false)
	self.answerHello(subprotocolReply{
		destinationId: message.sourceId,
		transferKey:   message.transferKey,
		messageType:   protocol.MessageType_HELLO_RESULT,
		requestId:     envelope.RequestId,
		streamId:      envelope.StreamId,
		body:          body,
	}, message.arrivalTime.Add(self.requestTimeout(envelope)))
}

// Sends reply, a HelloResult, from the source's worker: on a goroutine of its own that waits until deadline at most
// for connect to take it, while fewer than HelloResultPeerWaitCount of the peer's wait, else with zero wait through
// the reply queue (see the file header). A send connect does not take by then is dropped and counted failed.
func (self *Subprotocol) answerHello(reply subprotocolReply, deadline time.Time) {
	peerId := reply.destinationId
	waits := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.helloResultWaitCounts[peerId] < self.settings.HelloResultPeerWaitCount {
			self.helloResultWaitCounts[peerId] += 1
			waits = true
		}
	}()
	if !waits {
		self.stats.helloResultUnwaitedCount.Add(1)
		self.offerReply(reply)
		return
	}
	self.stats.helloResultWaitCount.Add(1)
	barrierKey := peerId.String()
	// a worker adds its goroutine before Close joins the handlers, since the workers are joined first; one added as
	// the Subprotocol closes finds connect's wait ended
	self.handlers.Add(1)
	go func() {
		defer self.handlers.Done()
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.helloResultWaitCounts[peerId] -= 1
			if self.helloResultWaitCounts[peerId] <= 0 {
				delete(self.helloResultWaitCounts, peerId)
			}
		}()
		testHookBarrier("rpc.hello_result.before", barrierKey)
		self.sendReplyWithin(reply, max(deadline.Sub(self.clock.Now()), 0))
		testHookBarrier("rpc.hello_result.after", barrierKey)
	}()
}
