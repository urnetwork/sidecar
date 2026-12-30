//go:build !sidecar_http

// HeadCheck's transport (§6.4, §6.5; D-PROTO-14, D-PROTO-17, D-TRUST-10): the HEAD_CHECK exchange that
// carries each side's pins to the other, run on the reconcile engine (rpc_headcheck_state.go) through
// the network's HeadStopState (rpc_headcheck_stop.go), which holds the sources and persists what was
// found. AttachHeadCheck joins one to a client generation's dispatcher: it registers the HEAD_CHECK and
// HEAD_CHECK_PROOF_REQUEST handlers, starts the rounds (rpc_headcheck_rounds.go) and hooks the first
// exchange per peer per hour.
//
// An exchange: the initiator, its Hello standing, sends HeadCheck; the responder reconciles it, answers
// HeadCheckResult with its own pins, and then runs what reconcile asked for; the initiator reconciles the
// result and runs what that asked for. Each side then asks witnessDecision whether the exchange counts,
// after its acts have run, so a witness names only the pin it compared, never one it did not reconcile.
// The side that was behind and that its fetch brought up to the other's pin repeats the check, once, since
// the other compared the pin it sent first: with no repeat, only the side that was behind has a witness.
// The acts are I/O, run here with no lock held: a fetch from api (FetchAuth), a proof from the claimant
// (rpc_headcheck_proof.go), a forward read of gen/ or a ref, a veto to the auth source. A fetch api has
// not served by HeadCheckFetchTimeout (two tries) moves to a proof request in the background, since the
// exchange that found it has long been answered.
//
// Each message carries network_id, this side's auth pin, at most HeadCheckMaxListCount each of gens
// and refs, rotating per peer so a fork between two communicating peers shows within
// ceil(shared items / 16) exchanges (a message no peer compared keeps its items' turn, and a request that
// comes again is answered by the same items), at most HeadCheckMaxVetoCount vetoes, this device's own before those
// it holds for others, which rotate in the places left, and the relay rows' proven and unverified (at most
// HeadCheckMaxUnverifiedSendCount): about 5.2 KB at its caps, which Call chunks into two envelopes. Any
// admitted sidecar answers, agents and read_only devices included; the sources answer only what both sides
// hold.
//
// On Community (owner decision 816) the auth rows' api is the current store's holder (D-PROTO-23), whose
// log routes the auth source fetches through, and the store's devices, the holder among them, witness
// one another. A peer of another current store (HeadCheckPeer.OtherStore: the state says so, or its
// session is restricted or stands by a bit-5 admission, peerSessionOtherStore) is sent only network_id,
// gens and refs, since every other field names or rides this store's log under the one network_id
// (D-PROTO-26); what it sends besides is compared with nothing, it never counts as a witness, and it
// may not ask this side for a HeadCheckProof, which is of this store's log.
//
// testHookBarrier runs at rpc.head_check.before and .after around each exchange's call, and at
// rpc.head_proof_verified, each keyed by the peer's sidecar_id.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A HeadCheckEnv missing what the transport cannot run without.
	errHeadCheckEnv = errors.New("invalid head check env")
	// A dispatcher that already runs HeadCheck.
	errHeadCheckAttached = errors.New("head check already attached")
	// The peer's sidecar_id could not be resolved to a client whose binding its admission holds.
	errHeadCheckPeerUnresolved = errors.New("head check: peer not resolved")
)

// What HeadCheck's transport runs on for one network. Stop, Candidates and Identity are required.
type HeadCheckEnv struct {
	// The network's stops and head check state, which hold its HeadCheckSources (PROTO-M2-04). One per
	// network, outliving each client generation's dispatcher.
	Stop *HeadStopState
	// The admitted sidecars a round picks from, as this device's state holds them (§6.4's round row).
	Candidates func() []HeadCheckCandidate
	// Asks ready at once, and again after each change of what Candidates and the peer state read, until it answers
	// true, which this answers too; false once ctx ends. A start's round that found no one to pick waits on it: the
	// transport may attach before this device's state has loaded, or while no other sidecar is admitted yet. Nil
	// leaves such a start to the next round.
	AwaitCandidates func(ctx context.Context, ready func() bool) bool
	// A sidecar's identity as api holds it: SidecarApi.GetIdentity with no page. Its binding counts only
	// once it verifies and its identity key is the admission's.
	Identity func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error)
	// Draws a round's picks, uniform in [0, n). Nil draws from crypto/rand; a test passes a seeded one.
	Random func(n int) int
	// §6.4's Bound from M8: POST /sidecar/wake for a silent own app host (SidecarApi.WakeSidecar,
	// rpc_headcheck_wake.go). Nil summons no one.
	Wake func(ctx context.Context, sidecarId Id) error
	// Whether an own pick may be an app host, which a wake may summon. No row says which device is a phone, so the
	// product names the member's other devices, and api pushes only to one that holds a wake token, never a desktop.
	// Nil names none, so with no source of it no one is summoned, the closed default.
	AppHost func(sidecarId Id) bool
}

// Refuses an env missing a field.
func (self *HeadCheckEnv) validate() error {
	switch {
	case self == nil:
		return fmt.Errorf("%w: none", errHeadCheckEnv)
	case self.Stop == nil:
		return fmt.Errorf("%w: no stop state", errHeadCheckEnv)
	case self.Candidates == nil:
		return fmt.Errorf("%w: no candidates", errHeadCheckEnv)
	case self.Identity == nil:
		return fmt.Errorf("%w: no identity lookup", errHeadCheckEnv)
	}
	return nil
}

// One client generation's HeadCheck: its dispatcher, the network's stop state, and what it keeps per
// peer. Safe for concurrent use.
type headCheckTransport struct {
	ctx         context.Context
	cancel      context.CancelFunc
	subprotocol *Subprotocol
	env         *HeadCheckEnv
	stop        *HeadStopState
	sources     *HeadCheckSources
	settings    *SidecarProtocolSettings
	clock       Clock
	random      func(n int) int

	// every goroutine the transport starts: the run loop, exchanges, and acts that outlive the exchange
	// that found them
	workers sync.WaitGroup
	// asks the run loop for a round now
	roundRequests chan struct{}
	// exchanges finished, either way, an initiator's once its witness is asked and a responder's once
	// its acts have run: what a test waits on, with no sleep
	exchangeCount *MonitorValue[uint64]
	// responder halves still running off their handlers, each from its answer until its acts have run,
	// its witness was asked and, where it was behind and caught up, its own check of the peer has ended:
	// what AwaitHeadCheckResponders joins
	responderCount *MonitorValue[int]
	// rounds finished
	roundCount *MonitorValue[uint64]
	// summonses of silent own app hosts finished, either way (rpc_headcheck_wake.go)
	wakeCount *MonitorValue[uint64]
	wakes     headCheckWakes

	stateLock sync.Mutex
	// where each peer's lists rotate from
	peerRotations map[Id]*headCheckRotation
	// the last answer each peer was given
	peerAnswers map[Id]headCheckAnswer
	// the last exchange with each peer, either way, which the first-exchange hook reads
	peerExchangeTimes map[Id]time.Time
	// peers an exchange runs with now, so a hook does not start a second
	peerExchangesRunning map[Id]bool
}

// Where one peer's lists start next.
type headCheckRotation struct {
	gens int
	refs int
	// this device's own vetoes, and those it holds for others
	ownVetoes  int
	peerVetoes int
}

// An answer to a peer: the request it answered, and where its lists started.
type headCheckAnswer struct {
	requestId uint64
	from      headCheckRotation
}

// The next message's vetoes. A peer hears this device's own at each exchange, however many a stolen device had this one
// hold beside them; others' take turns in the places left, one at least.
func (self *headCheckRotation) vetoes(own [][]byte, peers [][]byte) [][]byte {
	ownCount := min(len(own), HeadCheckMaxVetoCount)
	if 0 < len(peers) {
		ownCount = min(ownCount, HeadCheckMaxVetoCount-1)
	}
	return slices.Concat(
		headCheckRotate(own, &self.ownVetoes, ownCount),
		headCheckRotate(peers, &self.peerVetoes, HeadCheckMaxVetoCount-ownCount),
	)
}

// Joins HeadCheck to this dispatcher until the answer is called: the HEAD_CHECK and
// HEAD_CHECK_PROOF_REQUEST handlers, the rounds, and the first-exchange hook. The detach unregisters
// them, ends the run loop and joins every exchange and act still running. One at a time per
// dispatcher.
func (self *Subprotocol) AttachHeadCheck(env *HeadCheckEnv) (detach func(), err error) {
	if self.role == SubprotocolRoleEdge {
		// edges never run HeadCheck (stream_edge.go)
		return nil, errSubprotocolEdgeRole
	}
	if err := env.validate(); err != nil {
		return nil, err
	}
	random := env.Random
	if random == nil {
		random = cryptoRandomInt
	}
	ctx, cancel := context.WithCancel(self.ctx)
	transport := &headCheckTransport{
		ctx:                  ctx,
		cancel:               cancel,
		subprotocol:          self,
		env:                  env,
		stop:                 env.Stop,
		sources:              env.Stop.env.Sources,
		settings:             self.settings,
		clock:                self.clock,
		random:               random,
		roundRequests:        make(chan struct{}, 1),
		exchangeCount:        NewMonitorValue[uint64](0),
		responderCount:       NewMonitorValue[int](0),
		roundCount:           NewMonitorValue[uint64](0),
		wakeCount:            NewMonitorValue[uint64](0),
		peerRotations:        map[Id]*headCheckRotation{},
		peerAnswers:          map[Id]headCheckAnswer{},
		peerExchangeTimes:    map[Id]time.Time{},
		peerExchangesRunning: map[Id]bool{},
	}
	if !self.headCheck.CompareAndSwap(nil, transport) {
		cancel()
		return nil, errHeadCheckAttached
	}
	removeHeadCheck, err := self.Handle(protocol.MessageType_HEAD_CHECK, transport.handleHeadCheck, nil)
	if err != nil {
		self.headCheck.CompareAndSwap(transport, nil)
		cancel()
		return nil, err
	}
	removeProof, err := self.Handle(protocol.MessageType_HEAD_CHECK_PROOF_REQUEST, transport.handleProofRequestInStore, nil)
	if err != nil {
		removeHeadCheck()
		self.headCheck.CompareAndSwap(transport, nil)
		cancel()
		return nil, err
	}
	transport.workers.Add(1)
	go transport.run()
	var once sync.Once
	return func() {
		once.Do(func() {
			removeHeadCheck()
			removeProof()
			self.headCheck.CompareAndSwap(transport, nil)
			cancel()
			transport.workers.Wait()
		})
	}, nil
}

// Starts work the transport joins at its detach, unless it is ending.
func (self *headCheckTransport) goWorker(work func()) bool {
	if self.ctx.Err() != nil {
		return false
	}
	self.workers.Add(1)
	go func() {
		defer self.workers.Done()
		work()
	}()
	return true
}

// The next window of items, rotating from where the peer's last one ended: at most
// maxCount, in the source's stable order, wrapping at its end.
func headCheckRotate[T any](items []T, offset *int, maxCount int) []T {
	if len(items) <= maxCount {
		*offset = 0
		return items
	}
	start := *offset % len(items)
	window := make([]T, 0, maxCount)
	for i := 0; i < maxCount; i += 1 {
		window = append(window, items[(start+i)%len(items)])
	}
	*offset = (start + maxCount) % len(items)
	return window
}

// This side's HeadCheck to a peer: its pin, the next rotation of each list, its vetoes and the relay
// rows; to a peer of another current store (otherStore) the gens and refs alone, with no auth pin, veto,
// proven or unverified pin (D-PROTO-26). errHeadCheckNoState when this device holds no verified
// state, since there is nothing to send.
//
// answers is the peer's request_id where the message is its result's, else 0. A call whose answer the peer's gate
// refused goes again under its request_id (rpc_call.go), and the peer read nothing of the first answer: the second
// carries the same items, or those of the first would wait a whole turn. giveBack puts the rotation back where this
// message found it, for one that no peer compared; it leaves a rotation that another message moved on.
func (self *headCheckTransport) message(peerSidecarId Id, otherStore bool, answers uint64) (message *protocol.HeadCheck, giveBack func(), err error) {
	pin := self.sources.Auth.Pin()
	if !headCheckPinValid(pin) {
		return nil, nil, errHeadCheckNoState
	}
	var ownVetoes, peerVetoes [][]byte
	gens := self.sources.Gens.GenHeads(peerSidecarId)
	refs := self.sources.Refs.RefHeads(peerSidecarId)
	message = &protocol.HeadCheck{NetworkId: self.stop.env.NetworkId.Bytes()}
	if !otherStore {
		ownVetoes, peerVetoes = headCheckVetoOrigins(self.sources.Auth)
		message.Auth = headCheckPinCopy(pin)
		message.Proven, message.Unverified = self.stop.relayed(peerSidecarId)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rotation := self.peerRotations[peerSidecarId]
	if rotation == nil {
		rotation = &headCheckRotation{}
		self.peerRotations[peerSidecarId] = rotation
	}
	from := *rotation
	answer := self.peerAnswers[peerSidecarId]
	again := answers != 0 && answer.requestId == answers
	if again {
		from = answer.from
	}
	next := from
	message.Gens = headCheckRotate(gens, &next.gens, HeadCheckMaxListCount)
	message.Refs = headCheckRotate(refs, &next.refs, HeadCheckMaxListCount)
	if !otherStore {
		message.Vetoes = next.vetoes(ownVetoes, peerVetoes)
	}
	if again {
		// the first answer moved the rotation on
		return message, func() {}, nil
	}
	*rotation = next
	if answers != 0 {
		self.peerAnswers[peerSidecarId] = headCheckAnswer{requestId: answers, from: from}
	}
	return message, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if *rotation == next {
			*rotation = from
		}
	}, nil
}

// The same fields as a HeadCheckResult (§6.5: the same fields and numbers).
func headCheckResultOf(message *protocol.HeadCheck) *protocol.HeadCheckResult {
	return &protocol.HeadCheckResult{
		NetworkId:  message.NetworkId,
		Auth:       message.Auth,
		Gens:       message.Gens,
		Refs:       message.Refs,
		Vetoes:     message.Vetoes,
		Proven:     message.Proven,
		Unverified: message.Unverified,
	}
}

// Records an exchange with the peer, either way, now.
func (self *headCheckTransport) noteExchanged(peerSidecarId Id) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peerExchangeTimes[peerSidecarId] = now
}

// Hands the heads the peer named to a ref source that keeps them, never on a dispatcher's handler. A peer that showed a
// fork is not taken at its word.
func (self *headCheckTransport) notePeerRefs(peerSidecarId Id, refs []*protocol.RefHead, forked bool) {
	if noter, ok := self.sources.Refs.(headCheckPeerRefNoter); ok && !forked {
		noter.NotePeerRefs(peerSidecarId, refs)
	}
}

// The responder's half: reconciles the peer's HeadCheck and answers HeadCheckResult with this side's
// pins, then runs the acts reconcile asked for and asks whether the exchange counts, off the handler,
// since a fetch may wait out HeadCheckFetchTimeout. A message reconcile refuses changes nothing and is
// answered with its code.
func (self *headCheckTransport) handleHeadCheck(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if request.Peer == nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAUTHENTICATED}
	}
	peerSidecarId := request.Peer.SidecarId
	received := &protocol.HeadCheck{}
	if err := proto.Unmarshal(request.Body, received); err != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	message := headCheckSessionMessage{headCheckMessage: received, otherStore: peerSessionOtherStore(request.Peer)}
	step, err := self.stop.reconcile(peerSidecarId, message)
	if err != nil {
		return nil, headCheckRefusal(err)
	}
	self.noteExchanged(peerSidecarId)
	otherStore := self.otherStore(peerSidecarId, request.Peer)
	reply, _, err := self.message(peerSidecarId, otherStore, request.RequestId)
	if err != nil {
		return nil, headCheckRefusal(err)
	}
	if !self.headCheckCallPeer(request.SourceId, peerSidecarId, otherStore) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	body, err := proto.Marshal(headCheckResultOf(reply))
	if err != nil {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	}
	ended := func() {
		self.responderCount.Update(func(count int) int {
			return count - 1
		})
	}
	self.responderCount.Update(func(count int) int {
		return count + 1
	})
	started := self.goWorker(func() {
		defer ended()
		defer self.exchangeCount.Update(func(count uint64) uint64 {
			return count + 1
		})
		forked := step.forked
		if self.runActs(self.ctx, step.acts) {
			forked = true
		}
		self.stop.witness(peerSidecarId, message, forked)
		self.notePeerRefs(peerSidecarId, message.GetRefs(), forked)
		if !forked && self.caughtUp(reply.GetAuth(), message.GetAuth()) {
			// the peer compared the pin of the reply: it hears of the one reached since from a check of this side's
			if _, err := self.exchange(self.ctx, connect.Id(request.SourceId), true); err != nil && self.subprotocol.log.V(1).Enabled() {
				self.subprotocol.log.Infof("[headcheck]repeat with %s: %s\n", peerSidecarId, err)
			}
		}
	})
	if !started {
		ended()
	}
	return body, nil
}

// Whether the peer is of another current store than this device's (D-PROTO-26): this device's state
// holds it so, or its session shows it, restricted or standing by a bit-5 admission.
func (self *headCheckTransport) otherStore(peerSidecarId Id, peer *SubprotocolPeerIdentity) bool {
	return self.sources.Peers.HeadCheckPeer(peerSidecarId).OtherStore || peerSessionOtherStore(peer)
}

// Rechecks the live Hello and store before using a body prepared for this peer.
func (self *headCheckTransport) headCheckCallPeer(clientId Id, sidecarId Id, otherStoreAllowed bool) bool {
	peer, _ := self.subprotocol.PeerIdentity(clientId)
	return self.headCheckPeerMayRead(peer, sidecarId, otherStoreAllowed)
}

// Whether this exchange may still use its prepared data with peer. Only the filtered request allows another store.
func (self *headCheckTransport) headCheckPeerMayRead(peer *SubprotocolPeerIdentity, sidecarId Id, otherStoreAllowed bool) bool {
	if peer == nil || peer.SidecarId != sidecarId || peer.Restricted || !headCheckPinValid(self.sources.Auth.Pin()) {
		return false
	}
	standing := self.sources.Peers.HeadCheckPeer(sidecarId)
	return headCheckStanding(standing) && (otherStoreAllowed || (!standing.OtherStore && !peerSessionOtherStore(peer)))
}

// HEAD_CHECK_PROOF_REQUEST's handler as registered: a peer of another current store is refused
// PERMISSION_DENIED, since a proof is of this store's log (D-PROTO-26); any other is answered as
// handleProofRequest does.
func (self *headCheckTransport) handleProofRequestInStore(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	if request.Peer != nil && self.otherStore(request.Peer.SidecarId, request.Peer) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	body, err := self.handleProofRequest(ctx, request)
	if err == nil && !self.headCheckCallPeer(request.SourceId, request.Peer.SidecarId, false) {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	return body, err
}

// The code a refused HeadCheck answers with.
func headCheckRefusal(err error) error {
	switch {
	case errors.Is(err, errHeadCheckMalformed):
		return &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	case errors.Is(err, errHeadCheckPeer):
		return &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	}
	return &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
}

// The initiator's half, with a peer whose Hello this side runs first: HeadCheck out, its result
// reconciled, the acts run, and the witness asked. Answers the witness the exchange made, nil for none.
// A scheduled exchange (exclusive) is skipped when another with the peer is running. Where this side was behind the
// peer and caught up, the check runs once more in the same exchange (§6.4's auth row), and the first witness of the two
// counts.
func (self *headCheckTransport) exchange(ctx context.Context, clientId connect.Id, exclusive bool) (*headCheckWitness, error) {
	defer self.exchangeCount.Update(func(count uint64) uint64 {
		return count + 1
	})
	if err := self.subprotocol.ensurePeerVerified(ctx, clientId); err != nil {
		return nil, err
	}
	peer, ok := self.subprotocol.PeerIdentity(Id(clientId))
	if !ok || peer.Restricted {
		// a restricted peer is never a witness (D-PROTO-25)
		return nil, errHeadCheckPeerUnresolved
	}
	peerSidecarId := peer.SidecarId
	if exclusive {
		if !self.claimExchange(peerSidecarId) {
			return nil, nil
		}
		defer self.releaseExchange(peerSidecarId)
	}
	witness, caughtUp, err := self.check(ctx, clientId, peer)
	if err != nil || !caughtUp {
		return witness, err
	}
	repeated, _, err := self.check(ctx, clientId, peer)
	if err != nil && self.subprotocol.log.V(1).Enabled() {
		self.subprotocol.log.Infof("[headcheck]repeat with %s: %s\n", peerSidecarId, err)
	}
	if witness == nil {
		witness = repeated
	}
	return witness, nil
}

// One HeadCheck and its result: the witness it made, nil for none, and whether this side was behind the peer as it
// sent its pin and has caught up since.
func (self *headCheckTransport) check(ctx context.Context, clientId connect.Id, peer *SubprotocolPeerIdentity) (witness *headCheckWitness, caughtUp bool, returnErr error) {
	peerSidecarId := peer.SidecarId
	otherStore := self.otherStore(peerSidecarId, peer)
	message, giveBack, err := self.message(peerSidecarId, otherStore, 0)
	if err != nil {
		return nil, false, err
	}
	compared := false
	defer func() {
		if !compared {
			giveBack()
		}
	}()
	body, err := proto.Marshal(message)
	if err != nil {
		return nil, false, err
	}
	testHookBarrier("rpc.head_check.before", peerSidecarId.String())
	resultBody, err := self.subprotocol.Call(ctx, Id(clientId), protocol.MessageType_HEAD_CHECK, body, &CallOptions{
		Timeout: self.settings.HeadCheckTimeout,
		checkPeer: func(peer *SubprotocolPeerIdentity) bool {
			return self.headCheckPeerMayRead(peer, peerSidecarId, otherStore)
		},
	})
	testHookBarrier("rpc.head_check.after", peerSidecarId.String())
	if err != nil {
		return nil, false, err
	}
	received := &protocol.HeadCheckResult{}
	if err := proto.Unmarshal(resultBody, received); err != nil {
		return nil, false, fmt.Errorf("%w: %w", errHeadCheckMalformed, err)
	}
	peer, _ = self.subprotocol.PeerIdentity(Id(clientId))
	if !self.headCheckPeerMayRead(peer, peerSidecarId, otherStore) {
		return nil, false, errHeadCheckPeerUnresolved
	}
	result := headCheckSessionMessage{headCheckMessage: received, otherStore: otherStore || self.otherStore(peerSidecarId, peer)}
	self.noteExchanged(peerSidecarId)
	step, err := self.stop.reconcile(peerSidecarId, result)
	if err != nil {
		return nil, false, err
	}
	compared = true
	forked := step.forked
	if self.runActs(ctx, step.acts) {
		forked = true
	}
	self.notePeerRefs(peerSidecarId, result.GetRefs(), forked)
	return self.stop.witness(peerSidecarId, result, forked), !forked && self.caughtUp(message.GetAuth(), result.GetAuth()), nil
}

// Whether this side sent a pin behind the peer's and now holds the peer's or one past it on the same chain.
func (self *headCheckTransport) caughtUp(sentPin *bridge.AuthPin, peerPin *bridge.AuthPin) bool {
	if !headCheckPinValid(sentPin) || !headCheckPinValid(peerPin) || peerPin.GetVersion() <= sentPin.GetVersion() {
		return false
	}
	relation := headCheckRelate(self.sources.Auth, self.sources.Auth.Pin(), peerPin)
	return relation == headCheckRelationSame || relation == headCheckRelationOnChain
}

// Marks an exchange with the peer running, false if one already is.
func (self *headCheckTransport) claimExchange(peerSidecarId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.peerExchangesRunning[peerSidecarId] {
		return false
	}
	self.peerExchangesRunning[peerSidecarId] = true
	return true
}

// Ends the mark claimExchange set.
func (self *headCheckTransport) releaseExchange(peerSidecarId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.peerExchangesRunning, peerSidecarId)
}

// Runs acts in order, each with no lock held, feeding each outcome back to the stop state and running
// what that asks for in turn. Answers whether any step found a fork. A fetch api has not served is
// followed to its deadline in the background (followFetch), so the caller's witness is asked at once.
func (self *headCheckTransport) runActs(ctx context.Context, acts []headCheckAct) bool {
	forked := false
	for len(acts) != 0 {
		act := acts[0]
		acts = acts[1:]
		if !self.sources.allowsAct(act) {
			continue
		}
		var step headCheckStep
		switch act.kind {
		case headCheckActFetch:
			if self.sources.Peers.HeadCheckPeer(act.peerId).OtherStore {
				continue
			}
			fetchCtx, cancel := self.clockContext(ctx, self.settings.HeadCheckTimeout)
			err := self.sources.Auth.FetchAuth(fetchCtx, act.pin)
			cancel()
			if err != nil && self.subprotocol.log.V(1).Enabled() {
				self.subprotocol.log.Infof("[headcheck]fetch through %d: %s\n", act.pin.GetVersion(), err)
			}
			step = self.stop.fetched()
			if headCheckRelate(self.sources.Auth, self.sources.Auth.Pin(), act.pin) == headCheckRelationAhead {
				// the second try's wait is taken here, before the exchange answers, so the schedule
				// is fixed by the time the caller moves on
				fetch := act
				halfway := fetch.deadline.Add(-self.settings.HeadCheckFetchTimeout / 2)
				halfwayFire := ClockAfterAt(self.clock, halfway)
				self.goWorker(func() {
					self.followFetch(fetch, halfwayFire)
				})
			}
		case headCheckActAskProof:
			step = self.askProof(ctx, act)
		case headCheckActCatchUpGen:
			outcome, err := self.sources.Gens.CatchUpGen(ctx, act.gen)
			if err != nil {
				outcome = HeadCheckCatchUpUnserved
			}
			step = self.stop.caughtUp(act, outcome)
		case headCheckActCatchUpRef:
			outcome, err := self.sources.Refs.CatchUpRef(ctx, act.ref)
			if err != nil {
				outcome = HeadCheckCatchUpUnserved
			}
			step = self.stop.caughtUp(act, outcome)
		case headCheckActHoldVeto:
			if self.sources.Peers.HeadCheckPeer(act.peerId).OtherStore {
				continue
			}
			if err := self.sources.Auth.HoldVeto(ctx, act.veto); err != nil && self.subprotocol.log.V(1).Enabled() {
				self.subprotocol.log.Infof("[headcheck]veto from %s refused: %s\n", act.peerId, err)
			}
		}
		if step.forked {
			forked = true
		}
		acts = append(acts, step.acts...)
	}
	return forked
}

// A fetch api did not serve at once: the second try halfway to its deadline, when halfwayFire fires,
// then at the deadline the fetch rows judge it, which asks its claimant for a proof (§6.4's auth row).
// Ends early once api has served it, or with the transport: a halfway or a deadline whose timer fired as the
// transport ended tries, judges and asks nothing, and an ended transport asks the clock for nothing.
func (self *headCheckTransport) followFetch(act headCheckAct, halfwayFire <-chan time.Time) {
	select {
	case <-halfwayFire:
	case <-self.ctx.Done():
	}
	// select takes either of two ready cases at random: a halfway taken as the transport ended reads as the end
	if self.ctx.Err() != nil || self.sources.Peers.HeadCheckPeer(act.peerId).OtherStore {
		return
	}
	fetchCtx, cancel := self.clockContext(self.ctx, self.settings.HeadCheckTimeout)
	self.sources.Auth.FetchAuth(fetchCtx, act.pin)
	cancel()
	step := self.stop.fetched()
	self.runActs(self.ctx, step.acts)
	if headCheckRelate(self.sources.Auth, self.sources.Auth.Pin(), act.pin) != headCheckRelationAhead {
		return
	}
	if self.ctx.Err() != nil {
		return
	}
	if self.clock.Now().Before(act.deadline) {
		select {
		case <-ClockAfterAt(self.clock, act.deadline):
		case <-self.ctx.Done():
		}
		// a deadline taken as the transport ended reads as the end
		if self.ctx.Err() != nil {
			return
		}
	}
	step = self.stop.fetched()
	self.runActs(self.ctx, step.acts)
}

// A ctx that ends with parent or once timeout passes on this side's clock, so a fake clock bounds the
// sources' I/O as it bounds everything else here.
func (self *headCheckTransport) clockContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	expire := self.clock.After(timeout)
	go func() {
		select {
		case <-expire:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// The client this side reaches the sidecar at: a standing Hello's, else its current binding from api,
// which counts only once it verifies, names this network and the sidecar, and its identity key is the
// sidecar's admission's in this side's state (§6.4's round row: checked before dialing).
func (self *headCheckTransport) resolve(ctx context.Context, sidecarId Id) (connect.Id, error) {
	if self.sources.Peers.HeadCheckPeer(sidecarId).OtherStore {
		return connect.Id{}, errHeadCheckPeerUnresolved
	}
	if clientId, ok := self.subprotocol.verifiedClientOf(sidecarId); ok {
		return clientId, nil
	}
	admissions := self.subprotocol.admissions
	if admissions == nil {
		return connect.Id{}, errHeadCheckPeerUnresolved
	}
	authority := admissions.Authority()
	if authority == nil {
		return connect.Id{}, errHeadCheckPeerUnresolved
	}
	admission := admissionForKeyHash(authority, sidecarId)
	if admissionStanding(admission, sidecarId, self.clock.Now().UnixMilli()) != nil || configRowPaired(admission.Row) {
		return connect.Id{}, errHeadCheckPeerUnresolved
	}
	record, err := self.env.Identity(ctx, sidecarId)
	if err != nil {
		return connect.Id{}, fmt.Errorf("%w: %w", errHeadCheckPeerUnresolved, err)
	}
	binding, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil {
		return connect.Id{}, fmt.Errorf("%w: %w", errHeadCheckPeerUnresolved, err)
	}
	admittedKeyHash, known := admissionIdentityKeySha256(admission)
	if binding.SidecarId != sidecarId || binding.NetworkId != self.stop.env.NetworkId ||
		!known || admittedKeyHash != binding.IdentityKeySha256() {
		return connect.Id{}, errHeadCheckPeerUnresolved
	}
	return connect.Id(binding.ClientId), nil
}

// The client whose standing Hello showed sidecarId, if one stands.
func (self *Subprotocol) verifiedClientOf(sidecarId Id) (connect.Id, bool) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for sourceId, identity := range self.sourceIdIdentities {
		if identity.peer != nil && !peerSessionOtherStore(identity.peer) && identity.peer.SidecarId == sidecarId && now.Before(identity.expireTime) {
			return sourceId, true
		}
	}
	return connect.Id{}, false
}

// Runs one HeadCheck exchange with the peer behind clientId now, its Hello first, whatever the round
// schedule says. Answers whether it counted as a consistent witness (§6.4's witness row), which
// refreshed witnessed_at. errHeadCheckEnv when no HeadCheck is attached.
func (self *Subprotocol) HeadCheckNow(ctx context.Context, clientId Id) (bool, error) {
	transport := self.headCheck.Load()
	if transport == nil {
		return false, fmt.Errorf("%w: not attached", errHeadCheckEnv)
	}
	witness, err := transport.exchange(ctx, connect.Id(clientId), false)
	if err != nil {
		return false, err
	}
	return witness != nil, nil
}

// Waits until no responder half of a HeadCheck exchange runs on this dispatcher: each HeadCheck it has
// answered has run its acts and asked whether it counts, off the handler, as the initiator's half has by
// the time HeadCheckNow returns. A fetch's later tries, which wait on the clock in the background
// (followFetch), are not waited for. A fixed schedule joins the responders before it moves the clock, so
// that a responder's witness carries the time of the exchange it ends and not a later step's, with
// HeadCheck still attached, where the detach's join ends it. nil at once when no HeadCheck is attached,
// ctx's error if ctx ends first.
func (self *Subprotocol) AwaitHeadCheckResponders(ctx context.Context) error {
	transport := self.headCheck.Load()
	if transport == nil {
		return nil
	}
	for {
		count, changed := transport.responderCount.Get()
		if count == 0 {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
