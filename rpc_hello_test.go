//go:build !sidecar_http && !js

// §6.4's Hello between two dispatchers, each with an identity of its own: the exchange that opens both
// gates, the identity check's refusals one at a time beside a twin that passes, the pin's first use
// surviving a restart, generations, the floor, feature bits, two Hellos crossing, and a fresh Hello run on a
// HelloResult nothing awaited from a peer this side holds no Hello with, one between such HelloResults that come
// together, and a HelloResult waiting for a session connect has not yet established, within its Hello's timeout_ms
// and a bound a peer, ending with its dispatcher (QD-1464). A pair delivers
// each side's sends to the other's inline handler as connect would, under the C15 key its binding
// names, on clocks the test moves.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pair's C15 reader: the key the Peer's Principal holds in hex, and none for an empty one.
func testRpcClientPublicKeyOf(peer connect.Peer) ([ed25519.PublicKeySize]byte, bool) {
	var key [ed25519.PublicKeySize]byte
	keyHex, _, _ := strings.Cut(peer.Principal, "/")
	decoded, err := hex.DecodeString(keyHex)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return key, false
	}
	copy(key[:], decoded)
	return key, true
}

// The session a pair's frame rode, as its Peer names it after the C15 key (peerTo): one session between two sides,
// at the epoch the pair holds for them, on the client role's slot, so a Hello either way proves the one session both
// sides send on, as one connect session would (rpc_session_proof.go). A frame from a side that presents the server
// slot (presentsServerSlot) names that slot after the epoch, as a frame of the session its sender started arrives at
// its receiver in connect.
func testRpcSessionOf(peer connect.Peer) subprotocolSession {
	_, sessionText, found := strings.Cut(peer.Principal, "/")
	epochHex, slotText, _ := strings.Cut(sessionText, "/")
	decoded, err := hex.DecodeString(epochHex)
	slot := ownSessionSlot()
	if slotText == testRpcServerSlotText {
		slot.role = connectprotocol.SequenceRole_SequenceRoleServer
	}
	if !found || err != nil || len(decoded) != len(connect.Id{}) {
		return subprotocolSession{slot: slot}
	}
	return subprotocolSession{slot: slot, epoch: connect.Id(decoded), ok: true}
}

// What a Peer's Principal carries after the epoch for the server slot (testRpcSessionOf).
const testRpcServerSlotText = "s"

// The exporter both ends of a pair's session at epoch compute: a hash of the two clients and the epoch, so another
// pair or another epoch gives another. Synthetic.
func testRpcExporter(a connect.Id, b connect.Id, epoch connect.Id) []byte {
	if bytes.Compare(b[:], a[:]) < 0 {
		a, b = b, a
	}
	digest := sha256.New()
	digest.Write([]byte("urnetwork-sidecar-v1 test exporter\x00"))
	digest.Write(a[:])
	digest.Write(b[:])
	digest.Write(epoch[:])
	return digest.Sum(nil)
}

// Two or more dispatchers of one network, each delivering its sends to the side they name.
type testRpcPair struct {
	t         testing.TB
	networkId Id

	stateLock sync.Mutex
	sides     map[connect.Id]*testRpcSide
	// what delivery does to each message: nil delivers it as sent; a hook may rewrite it, or drop it by
	// answering nil. A hook sees each message whole, a chunked one's chunks held for it (testWholeDeliver)
	deliver func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope
	// the network's verified state every side added from now on reads for M2's admission check; nil
	// runs M1's first-use pins (rpc_admission_test.go)
	authority *testAdmissionAuthority
	// sides added from now on read real time, as net.Conn's deadlines do (stream_conn_test.go)
	realClock bool
	// each two sides' session epoch, by the lower client id first (epochOf)
	epochs map[[2]connect.Id]connect.Id
	// two sides each holding a session of its own with a party in the middle, as two sessions joined there are
	// (joinInTheMiddle), and each side's epoch of its own, by the viewing side first (viewEpochOf)
	middles    map[[2]connect.Id]bool
	viewEpochs map[[2]connect.Id]connect.Id
}

func newTestRpcPair(t testing.TB) *testRpcPair {
	return &testRpcPair{
		t:          t,
		networkId:  NewId(),
		sides:      map[connect.Id]*testRpcSide{},
		epochs:     map[[2]connect.Id]connect.Id{},
		middles:    map[[2]connect.Id]bool{},
		viewEpochs: map[[2]connect.Id]connect.Id{},
	}
}

// The two sides' key in epochs.
func testRpcPairKey(a connect.Id, b connect.Id) [2]connect.Id {
	if bytes.Compare(b[:], a[:]) < 0 {
		a, b = b, a
	}
	return [2]connect.Id{a, b}
}

// The epoch of a's and b's session, a fresh one at first use.
func (self *testRpcPair) epochOf(a connect.Id, b connect.Id) connect.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := testRpcPairKey(a, b)
	epoch, ok := self.epochs[key]
	if !ok {
		epoch = connect.NewId()
		self.epochs[key] = epoch
	}
	return epoch
}

// Moves a's and b's session to a new epoch, as a rekey does, answering it.
func (self *testRpcPair) rekey(a connect.Id, b connect.Id) connect.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	epoch := connect.NewId()
	self.epochs[testRpcPairKey(a, b)] = epoch
	return epoch
}

// The epoch of the session viewer holds for other: their one session's, or with a party in the middle the epoch of
// viewer's own session with that party, which other's never shares.
func (self *testRpcPair) viewEpochOf(viewer connect.Id, other connect.Id) connect.Id {
	self.stateLock.Lock()
	middle := self.middles[testRpcPairKey(viewer, other)]
	if middle {
		defer self.stateLock.Unlock()
		key := [2]connect.Id{viewer, other}
		epoch, ok := self.viewEpochs[key]
		if !ok {
			epoch = connect.NewId()
			self.viewEpochs[key] = epoch
		}
		return epoch
	}
	self.stateLock.Unlock()
	return self.epochOf(viewer, other)
}

// Puts a party in the middle of a and b, or takes it away: a and b each hold a session of its own with it, and it
// carries each side's frames, binding and C15 key included, unchanged onto the other session, as a party holding both
// ClientKeys' private halves could (§6.4's session proof, D-PROTO-28).
func (self *testRpcPair) joinInTheMiddle(a connect.Id, b connect.Id, middle bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.middles[testRpcPairKey(a, b)] = middle
}

// One side: its dispatcher, identity, keys, store and clock, with what it sent and raised.
type testRpcSide struct {
	pair            *testRpcPair
	subprotocol     *Subprotocol
	clientId        connect.Id
	sidecarId       Id
	identitySeed    []byte
	clientKeySeed   []byte
	generation      int64
	binding         []byte
	clientPublicKey [ed25519.PublicKeySize]byte
	clock           *testEnvelopeClock
	store           *testMemoryStore
	settings        *SidecarProtocolSettings
	events          chan SidecarEvent
	cancel          context.CancelFunc

	stateLock sync.Mutex
	// what this side's host was told of its peers' words (SubprotocolEnv.PeerHeard), in order
	heardWords []testRpcHeardWord
	// envelopes this side sent, in order, and their count, which a test waits on
	sentEnvelopes []*protocol.Envelope
	sentCount     *MonitorValue[int]
	// sends left to refuse at once
	refuseCount int
	// a frame's C15 key, if not its binding's
	presentedKey *[ed25519.PublicKeySize]byte
	// frames carry no C15 key at all
	presentsNoKey bool
	// frames name no session epoch, as connect names none for a frame no verified session opened
	presentsNoSession bool
	// frames arrive on the receiver's server-role slot, as those of a session this side started do in connect, rather
	// than the one client-role slot a pair otherwise shares (testRpcSessionOf)
	presentsServerSlot bool
	// the class C13 sealed on the contract this side's frames ride; data unless a test sets another
	contractClass connectprotocol.ContractClass
	// an edge's side (stream_edge.go): its frames, and a sidecar's to it, ride Service contracts
	edge bool
	// set before the side runs: hears each send before it is delivered or dropped
	onSend func(envelope *protocol.Envelope, destinationId connect.Id)
	// what the dispatcher subscribed to connect's notice that a peer lost its session with this client, which a test
	// calls as connect would (rpc_peer_session.go)
	peerSessionLost func(peerId connect.Id)
	// set by a test: hears each ask for a new contract with a silent peer (stream_keepalive.go), where connect would
	// ask the platform for one
	onRenewContract func(peerId connect.Id)
	// what the dispatcher subscribed to connect's word that a session may have moved to a new epoch, by subscription,
	// which a test calls as connect would (stream_session.go; a failed Hello's wait, rpc_hello.go)
	sessionsMoved map[int]func()
	movedCount    int
	// set by a test: this side's word on its session with peerId at epoch, or on the one its own sends ride for a zero
	// one, in place of the pair's: the epoch it holds, or connect's error
	onSessionEpoch func(peerId connect.Id, epoch connect.Id) (connect.Id, error)
	// set by a test: whether connect is renewing this side's session with peerId; nil for never
	onSessionRenewing func(peerId connect.Id) bool
	// sessions to peers that connect has not established for sending, each holding this side's sends to its peer as
	// connect's Required gate would (testRpcPendingSession)
	pendingSessions map[connect.Id]*testRpcPendingSession
	// this side's sends go to its own Required client, which has no route, rather than to the other sides, so connect's
	// gate holds each, as for a peer no session to ever establishes
	throughConnect bool
}

// The session one side's sends to a peer ride while connect has not established it for sending, as connect's Required
// gate holds it (QD-1464): a send with zero wait is refused ErrEncryptionRequiredNotEstablished at once, and one with a
// wait waits on the side's clock until the session is established, the wait's timeout passes or the ctx connect.Ctx
// gave it ends, which a waiting send must carry. Each send's timeout is reported as it reaches the gate.
type testRpcPendingSession struct {
	t     testing.TB
	clock *testEnvelopeClock
	// closed once the session is established, after which every send passes
	established   chan struct{}
	establishOnce sync.Once
	// each send's timeout as it reaches the gate, a waiting one's once its wait is set on the clock
	sends chan time.Duration
}

// connect's error for a send whose ctx ended while it waited, which connect gives with no type.
var errTestRpcSendDone = errors.New("Done.")

// Holds every send of this side's to peerId at a session not yet established, until the test establishes it.
func (self *testRpcSide) holdSession(peerId connect.Id) *testRpcPendingSession {
	session := &testRpcPendingSession{
		t:           self.pair.t,
		clock:       self.clock,
		established: make(chan struct{}),
		sends:       make(chan time.Duration, 64),
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pendingSessions == nil {
		self.pendingSessions = map[connect.Id]*testRpcPendingSession{}
	}
	self.pendingSessions[peerId] = session
	return session
}

// Has this side's sends go to its own Required client from now on (throughConnect).
func (self *testRpcSide) sendThroughConnect() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.throughConnect = true
}

// Establishes the session: a send waiting at it passes, and so does every later one.
func (self *testRpcPendingSession) establish() {
	self.establishOnce.Do(func() {
		close(self.established)
	})
}

// Holds one send at the gate, answering whether it was refused, with the error connect would give.
func (self *testRpcPendingSession) gate(timeout time.Duration, opts []any) (refused bool, err error) {
	select {
	case <-self.established:
		self.sends <- timeout
		return false, nil
	default:
	}
	if timeout <= 0 {
		self.sends <- timeout
		return true, connect.ErrEncryptionRequiredNotEstablished
	}
	ctx := testConnectCtxOf(opts)
	if ctx == nil {
		self.t.Errorf("a send waiting %s carries no ctx that ends its wait", timeout)
		self.sends <- timeout
		return true, connect.ErrEncryptionRequiredNotEstablished
	}
	expired := self.clock.After(timeout)
	self.sends <- timeout
	select {
	case <-self.established:
		return false, nil
	case <-expired:
		return true, connect.ErrEncryptionRequiredNotEstablished
	case <-ctx.Done():
		return true, errTestRpcSendDone
	}
}

// The ctx a connect.Ctx among a send's options carries, which ends connect's wait, or nil for none.
func testConnectCtxOf(opts []any) context.Context {
	ctxType := reflect.TypeOf(connect.Ctx(context.Background()))
	for _, opt := range opts {
		if reflect.TypeOf(opt) == ctxType {
			ctx, _ := reflect.ValueOf(opt).Field(0).Interface().(context.Context)
			return ctx
		}
	}
	return nil
}

// The side's identity for a new side: fresh seeds and ids.
type testRpcIdentity struct {
	sidecarId     Id
	identitySeed  []byte
	clientKeySeed []byte
	generation    int64
	store         *testMemoryStore
}

func newTestRpcIdentity() *testRpcIdentity {
	identitySeed := make([]byte, bridge.SigningSeedByteCount)
	clientKeySeed := make([]byte, ed25519.SeedSize)
	rand.Read(identitySeed)
	rand.Read(clientKeySeed)
	return &testRpcIdentity{sidecarId: NewId(), identitySeed: identitySeed, clientKeySeed: clientKeySeed, generation: 1, store: newTestMemoryStore()}
}

// A binding for identity on clientId, signed with its seeds, its network networkId.
func testRpcBinding(t testing.TB, networkId Id, clientId connect.Id, identity *testRpcIdentity) []byte {
	t.Helper()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId:  networkId,
		SidecarId:  identity.sidecarId,
		ClientId:   Id(clientId),
		Generation: identity.generation,
		IssuedAt:   time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
	}, identity.identitySeed, identity.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	return binding
}

// Adds a side with identity, nil for a fresh one, its settings adjusted by adjust.
func (self *testRpcPair) add(identity *testRpcIdentity, adjust func(settings *SidecarProtocolSettings)) *testRpcSide {
	return self.addClient(connect.NewId(), identity, adjust)
}

func (self *testRpcPair) addClient(clientId connect.Id, identity *testRpcIdentity, adjust func(settings *SidecarProtocolSettings)) *testRpcSide {
	t := self.t
	t.Helper()
	if identity == nil {
		identity = newTestRpcIdentity()
	}
	binding := testRpcBinding(t, self.networkId, clientId, identity)
	verified, err := VerifySidecarIdentityBinding(binding)
	if err != nil {
		t.Fatal(err)
	}
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	var subprotocolClock Clock = clock
	if self.realClock {
		subprotocolClock = nil
	}
	settings := DefaultSidecarProtocolSettings()
	if adjust != nil {
		adjust(settings)
	}
	ctx, cancel := context.WithCancel(context.Background())
	side := &testRpcSide{
		pair:          self,
		clientId:      clientId,
		sidecarId:     identity.sidecarId,
		identitySeed:  identity.identitySeed,
		clientKeySeed: identity.clientKeySeed,
		generation:    identity.generation,
		binding:       binding,
		clock:         clock,
		store:         identity.store,
		settings:      settings,
		events:        make(chan SidecarEvent, 16),
		cancel:        cancel,
		contractClass: connectprotocol.ContractClass_ContractClassData,
		sentCount:     NewMonitorValue(0),
	}
	copy(side.clientPublicKey[:], verified.ClientPublicKey)
	client := newTestRequiredClient(t, ctx)
	subprotocol, err := newSubprotocol(ctx, &SubprotocolEnv{
		Client:    client,
		Store:     identity.store,
		Log:       NewNoopLogger(),
		Settings:  settings,
		Budget:    NewSubprotocolBudget(settings, 128*1024*1024),
		Clock:     subprotocolClock,
		Inbound:   SubprotocolInboundWithoutPolicy,
		NetworkId: self.networkId,
		Binding:   binding,
		SignSessionProof: func(body []byte) ([]byte, error) {
			return testRpcSigningKey(t, identity.identitySeed).Sign(SessionProofPurpose, bridge.SignedType_SIGNED_SESSION_PROOF, body)
		},
		Event: func(event SidecarEvent) {
			side.events <- event
		},
		Admissions: self.admissionsFor(identity.sidecarId, clock),
		PeerHeard: func(peer *SubprotocolPeerIdentity, answer bool) {
			side.stateLock.Lock()
			defer side.stateLock.Unlock()
			side.heardWords = append(side.heardWords, testRpcHeardWord{sidecarId: peer.SidecarId, answer: answer})
		},
	}, &subprotocolSeams{
		clientPublicKeyOf: testRpcClientPublicKeyOf,
		sessionOf:         testRpcSessionOf,
		sessionExporter:   side.sessionExporter,
		sessionReady:      testRpcSessionReady,
		send:              side.send,
		renewContract:     side.renewContract,
		clientId:          clientId,
		peerSessionLost:   side.subscribePeerSessionLost,
		sessionsMoved:     side.subscribeSessionsMoved,
		sessionRenewing:   side.sessionRenewing,
	})
	if err != nil {
		t.Fatal(err)
	}
	side.subprotocol = subprotocol
	t.Cleanup(func() {
		subprotocol.Close()
		cancel()
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sides[clientId] = side
	return side
}

// The double key of an identity seed, for a side's session proofs: the product's, hedged.
func testRpcSigningKey(t testing.TB, identitySeed []byte) *bridge.SigningKey {
	key, err := bridge.NewSigningKey(identitySeed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The side's session exporters (subprotocolSessionExporterFunction): the pair's session with peerId at epoch, or at
// its current epoch for a zero one, unless a test has another word on it.
func (self *testRpcSide) sessionExporter(peerId connect.Id, epoch connect.Id) ([]byte, connect.Id, error) {
	self.stateLock.Lock()
	onSessionEpoch := self.onSessionEpoch
	self.stateLock.Unlock()
	if onSessionEpoch != nil {
		epoch, err := onSessionEpoch(peerId, epoch)
		if err != nil {
			return nil, connect.Id{}, err
		}
		return testRpcExporter(self.clientId, peerId, epoch), epoch, nil
	}
	if epoch == (connect.Id{}) {
		epoch = self.pair.viewEpochOf(self.clientId, peerId)
	}
	return testRpcExporter(self.clientId, peerId, epoch), epoch, nil
}

// Whether connect is renewing this side's session with peerId, as a test has it.
func (self *testRpcSide) sessionRenewing(peerId connect.Id) bool {
	self.stateLock.Lock()
	onSessionRenewing := self.onSessionRenewing
	self.stateLock.Unlock()
	return onSessionRenewing != nil && onSessionRenewing(peerId)
}

// A pair's sessions are established from the start, but for one a test holds (holdSession), whose sends wait.
func testRpcSessionReady(ctx context.Context, clientId connect.Id, deadline time.Time) error {
	return nil
}

// The dispatcher's subscription to connect's notice that a peer lost its session with this client, kept for a test
// to call.
func (self *testRpcSide) subscribePeerSessionLost(lost func(peerId connect.Id)) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peerSessionLost = lost
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.peerSessionLost = nil
	}
}

// The dispatcher's ask for a new contract with a silent peer, which goes out always.
func (self *testRpcSide) renewContract(peerId connect.Id) bool {
	renew := func() func(peerId connect.Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.onRenewContract
	}()
	if renew != nil {
		renew(peerId)
	}
	return true
}

// The dispatcher's subscription to connect's word that a session may have moved, kept for a test to call.
func (self *testRpcSide) subscribeSessionsMoved(moved func()) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sessionsMoved == nil {
		self.sessionsMoved = map[int]func(){}
	}
	self.movedCount += 1
	key := self.movedCount
	self.sessionsMoved[key] = moved
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.sessionsMoved, key)
	}
}

// Tells this side's dispatcher, as connect would once a session's new epoch establishes, that a session may have
// moved.
func (self *testRpcSide) moveSessions() {
	self.stateLock.Lock()
	subscribed := slices.Collect(maps.Values(self.sessionsMoved))
	self.stateLock.Unlock()
	for _, moved := range subscribed {
		moved()
	}
}

// Tells this side's dispatcher, as connect would, that peerId lost its session with this client.
func (self *testRpcSide) losePeerSession(peerId connect.Id) {
	self.stateLock.Lock()
	lost := self.peerSessionLost
	self.stateLock.Unlock()
	if lost != nil {
		lost(peerId)
	}
}

// Adds an edge's side (stream_edge.go): a dispatcher in SubprotocolRoleEdge with no binding, store or
// network, on a clock of its own, its settings adjusted by adjust.
func (self *testRpcPair) addEdge(adjust func(settings *SidecarProtocolSettings)) *testRpcSide {
	return self.addEdgeClient(connect.NewId(), newTestRpcIdentity(), adjust)
}

func (self *testRpcPair) addEdgeClient(clientId connect.Id, identity *testRpcIdentity, adjust func(settings *SidecarProtocolSettings)) *testRpcSide {
	t := self.t
	t.Helper()
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	var subprotocolClock Clock = clock
	if self.realClock {
		subprotocolClock = nil
	}
	settings := DefaultSidecarProtocolSettings()
	if adjust != nil {
		adjust(settings)
	}
	ctx, cancel := context.WithCancel(context.Background())
	client := newTestRequiredClient(t, ctx)
	clientKeySeed := identity.clientKeySeed
	side := &testRpcSide{
		pair:          self,
		clientId:      clientId,
		clientKeySeed: clientKeySeed,
		clock:         clock,
		settings:      settings,
		events:        make(chan SidecarEvent, 16),
		cancel:        cancel,
		contractClass: connectprotocol.ContractClass_ContractClassData,
		edge:          true,
		sentCount:     NewMonitorValue(0),
	}
	copy(side.clientPublicKey[:], ed25519.NewKeyFromSeed(clientKeySeed).Public().(ed25519.PublicKey))
	subprotocol, err := newSubprotocol(ctx, &SubprotocolEnv{
		Client:               client,
		Log:                  NewNoopLogger(),
		Settings:             settings,
		Budget:               NewSubprotocolBudget(settings, 128*1024*1024),
		Clock:                subprotocolClock,
		Inbound:              SubprotocolInboundWithoutPolicy,
		Role:                 SubprotocolRoleEdge,
		ReserveStreamIdRange: func(context.Context) (uint64, error) { return reserveStoredStreamIds(identity.store) },
	}, &subprotocolSeams{
		clientPublicKeyOf: testRpcClientPublicKeyOf,
		sessionOf:         testRpcSessionOf,
		sessionExporter:   side.sessionExporter,
		sessionReady:      testRpcSessionReady,
		send:              side.send,
		clientId:          clientId,
	})
	if err != nil {
		t.Fatal(err)
	}
	side.subprotocol = subprotocol
	t.Cleanup(func() {
		subprotocol.Close()
		cancel()
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sides[clientId] = side
	return side
}

// The Peer a frame from this side arrives with: same network, on h1, on the contract class set, under
// its binding's client key or the one presentedKey names.
func (self *testRpcSide) peer() connect.Peer {
	return self.peerTo(nil)
}

// The Peer a frame from this side arrives at to with: as peer's, on a Service contract when either side
// is an edge's.
func (self *testRpcSide) peerTo(to *testRpcSide) connect.Peer {
	provideMode := connectprotocol.ProvideMode_Network
	if self.edge || (to != nil && to.edge) {
		provideMode = connectprotocol.ProvideMode_Service
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := self.clientPublicKey
	if self.presentedKey != nil {
		key = *self.presentedKey
	}
	principal := hex.EncodeToString(key[:])
	if self.presentsNoKey {
		principal = ""
	}
	if to != nil && !self.presentsNoSession {
		// the session the frame arrives on, as to holds it, after the key (testRpcSessionOf)
		epoch := self.pair.viewEpochOf(to.clientId, self.clientId)
		principal += "/" + hex.EncodeToString(epoch[:])
		if self.presentsServerSlot {
			principal += "/" + testRpcServerSlotText
		}
	}
	return connect.Peer{
		ProvideMode:   provideMode,
		ContractClass: self.contractClass,
		TransportType: connect.TransportTypeH1,
		Principal:     principal,
	}
}

// Sets the class of the contract this side's frames ride from now on, as a pair's contracts change.
func (self *testRpcSide) setContractClass(class connectprotocol.ContractClass) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.contractClass = class
}

// The side's send: to its own client once it sends through connect; held at a pending session to the side it
// names, which may refuse it; refused while refuseCount lasts; else it records the envelope and hands a copy to the
// side it names, through the pair's deliver hook.
func (self *testRpcSide) send(destinationId connect.Id, envelope *protocol.Envelope, ack connect.AckFunction, timeout time.Duration, opts ...any) (bool, error) {
	if self.onSend != nil {
		self.onSend(envelope, destinationId)
	}
	var session *testRpcPendingSession
	throughConnect := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		session = self.pendingSessions[destinationId]
		throughConnect = self.throughConnect
	}()
	if throughConnect {
		return self.subprotocol.connectSend(destinationId, envelope, ack, timeout, opts...)
	}
	if session != nil {
		if refused, err := session.gate(timeout, opts); refused {
			return false, err
		}
	}
	refused := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sentEnvelopes = append(self.sentEnvelopes, proto.Clone(envelope).(*protocol.Envelope))
		if 0 < self.refuseCount {
			self.refuseCount -= 1
			refused = true
		}
	}()
	self.sentCount.Update(func(count int) int { return count + 1 })
	if refused {
		return false, nil
	}
	var to *testRpcSide
	var deliver func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope
	func() {
		self.pair.stateLock.Lock()
		defer self.pair.stateLock.Unlock()
		to = self.pair.sides[destinationId]
		deliver = self.pair.deliver
	}()
	if to == nil {
		return true, nil
	}
	delivered := proto.Clone(envelope).(*protocol.Envelope)
	if deliver != nil {
		delivered = deliver(self, to, delivered)
	}
	if delivered != nil {
		to.subprotocol.receive(connect.SourceId(self.clientId), delivered, self.peerTo(to))
	}
	return true, nil
}

// What this side sent so far.
func (self *testRpcSide) sent() []*protocol.Envelope {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sentEnvelopes)
}

// Sets the pair's deliver hook, which sees each message whole (testWholeDeliver); nil delivers as sent.
func (self *testRpcSide) setDeliver(deliver func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope) {
	if deliver != nil {
		deliver = testWholeDeliver(deliver)
	}
	self.pair.stateLock.Lock()
	defer self.pair.stateLock.Unlock()
	self.pair.deliver = deliver
}

// A chunked message's chunks in flight from one side to another, by what reassembly groups them by.
type testChunkGroupKey struct {
	from        connect.Id
	to          connect.Id
	messageType uint32
	requestId   uint64
	response    bool
}

// hook, seeing each message whole: a Hello or HelloResult under the double-signed binding is about 5.6 KB, past one
// envelope's body, and rides two or three chunks (§6.5), so the chunks of a chunked body are held until its last, and
// hook gets one envelope with the whole body and no Chunk. What hook answers goes on cut as the sender cuts it, the
// chunks before the last delivered here in order. An envelope hook keeps to hand over later itself may go whole,
// which receive takes as reassembly's own answer.
func testWholeDeliver(hook func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope) func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
	stateLock := sync.Mutex{}
	held := map[testChunkGroupKey][]*protocol.Envelope{}
	return func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if envelope.Chunk != nil {
			key := testChunkGroupKey{
				from: from.clientId, to: to.clientId, messageType: envelope.Type, requestId: envelope.RequestId,
				response: envelope.Flags&EnvelopeFlagResponse != 0,
			}
			var chunks []*protocol.Envelope
			func() {
				stateLock.Lock()
				defer stateLock.Unlock()
				if envelope.Chunk.Index == 0 {
					held[key] = nil
				}
				held[key] = append(held[key], envelope)
				if envelope.Flags&EnvelopeFlagMore == 0 {
					chunks = held[key]
					delete(held, key)
				}
			}()
			if chunks == nil {
				return nil
			}
			envelope = testWholeOf(chunks)
		}
		delivered := hook(from, to, envelope)
		if delivered == nil || delivered.Chunk != nil || len(delivered.Body) <= MaxEnvelopeBodyByteCount {
			return delivered
		}
		chunks, err := chunkBody(delivered, delivered.Body)
		if err != nil {
			return delivered
		}
		for _, chunk := range chunks[:len(chunks)-1] {
			to.subprotocol.receive(connect.SourceId(from.clientId), chunk, from.peerTo(to))
		}
		return chunks[len(chunks)-1]
	}
}

// One envelope of a message's envelopes as sent: its first's header with the final's flags, the bodies in order, no
// Chunk.
func testWholeOf(envelopes []*protocol.Envelope) *protocol.Envelope {
	whole := proto.Clone(envelopes[0]).(*protocol.Envelope)
	whole.Chunk = nil
	whole.Flags = envelopes[len(envelopes)-1].Flags
	whole.Body = nil
	for _, envelope := range envelopes {
		whole.Body = append(whole.Body, envelope.Body...)
	}
	return whole
}

// The messages of messageType among sent, each once by its first envelope: a chunked message's later chunks are not
// counted again.
func testSentMessages(sent []*protocol.Envelope, messageType protocol.MessageType) []*protocol.Envelope {
	messages := []*protocol.Envelope{}
	for _, envelope := range sent {
		if envelope.Type == uint32(messageType) && envelope.GetChunk().GetIndex() == 0 {
			messages = append(messages, envelope)
		}
	}
	return messages
}

// The first message of messageType among sent, whole (testWholeOf), or nil while none, or none of its chunks past the
// first, has been sent.
func testFirstSentMessage(sent []*protocol.Envelope, messageType protocol.MessageType) *protocol.Envelope {
	for i, envelope := range sent {
		if envelope.Type != uint32(messageType) || envelope.GetChunk().GetIndex() != 0 {
			continue
		}
		if envelope.Chunk == nil {
			return proto.Clone(envelope).(*protocol.Envelope)
		}
		chunks := []*protocol.Envelope{}
		for _, later := range sent[i:] {
			if later.Type == envelope.Type && later.RequestId == envelope.RequestId && later.Chunk != nil &&
				later.Flags&EnvelopeFlagResponse == envelope.Flags&EnvelopeFlagResponse && int(later.Chunk.Index) == len(chunks) {
				chunks = append(chunks, later)
				if later.Flags&EnvelopeFlagMore == 0 {
					return testWholeOf(chunks)
				}
			}
		}
		return nil
	}
	return nil
}

// One word of a peer's, as SubprotocolEnv.PeerHeard tells it.
type testRpcHeardWord struct {
	sidecarId Id
	answer    bool
}

// What this side's host was told since the last look.
func (self *testRpcSide) heard() []testRpcHeardWord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	words := self.heardWords
	self.heardWords = nil
	return words
}

// The host hears of a peer's Hello once it verified, of its answers and of its calls, each by the sidecar the Hello showed,
// and of nothing a peer says whose Hello was refused or stands restricted.
func TestHelloTellsTheHostOfItsPeersWords(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(newTestRpcIdentity(), nil)
	b := pair.add(newTestRpcIdentity(), nil)
	expect := func(what string, side *testRpcSide, words ...testRpcHeardWord) {
		t.Helper()
		if heard := side.heard(); !slices.Equal(heard, words) {
			t.Fatalf("%s: %+v, not %+v", what, heard, words)
		}
	}
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	expect("the Hello, where it came", b, testRpcHeardWord{sidecarId: a.sidecarId})
	expect("its answer", a, testRpcHeardWord{sidecarId: b.sidecarId, answer: true})
	remove, err := b.subprotocol.Handle(testCallType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		return nil, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if _, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, nil, nil); err != nil {
		t.Fatal(err)
	}
	expect("a call, where it came", b, testRpcHeardWord{sidecarId: a.sidecarId})
	expect("the call's answer", a, testRpcHeardWord{sidecarId: b.sidecarId, answer: true})

	// a stranger's Hello, which names another network
	stranger := newTestRpcPair(t)
	other := stranger.add(newTestRpcIdentity(), nil)
	other.pair = pair
	pair.stateLock.Lock()
	pair.sides[other.clientId] = other
	pair.stateLock.Unlock()
	if err := other.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err == nil {
		t.Fatal("a Hello of another network verified")
	}
	expect("a stranger's Hello", b)

	_, _, joiner, admitted := newTestRestrictedPair(t, true)
	if err := joiner.subprotocol.EnsureHello(t.Context(), Id(admitted.clientId)); err != nil {
		t.Fatal(err)
	}
	expect("a restricted session's Hello", admitted)
}

// One side runs Hello with another; both gates open and each side holds the other's identity.
func TestHelloOpensBothGates(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		from *testRpcSide
		to   *testRpcSide
	}{{from: a, to: b}, {from: b, to: a}} {
		peer, ok := c.from.subprotocol.PeerIdentity(Id(c.to.clientId))
		if !ok {
			t.Fatalf("no identity for the peer")
		}
		if peer.SidecarId != c.to.sidecarId || peer.Generation != 1 || !bytes.Equal(peer.Binding, c.to.binding) ||
			peer.MaxBodyByteCount != uint32(c.to.settings.ReassemblyMaxBodyByteCount) || peer.Features != SubprotocolFeatureReadsHostedStorage {
			t.Errorf("peer %+v", peer)
		}
	}
	// a second EnsureHello sends nothing more
	sentCount := len(a.sent())
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	if len(a.sent()) != sentCount {
		t.Errorf("a standing Hello was run again")
	}
	// Hello and HelloResult each fit §6.5's row under the double-signed binding (owner decision 821): each envelope
	// within MaxEnvelopeByteCount, and each message within HelloMaxBodyByteCount in at most three envelopes
	messages := map[uint32]struct {
		envelopeCount int
		byteCount     int
	}{}
	for _, envelope := range append(a.sent(), b.sent()...) {
		if size := proto.Size(envelope); MaxEnvelopeByteCount < size {
			t.Errorf("type %d: an envelope of %d B", envelope.Type, size)
		}
		message := messages[envelope.Type]
		message.envelopeCount++
		message.byteCount += len(envelope.GetBody())
		messages[envelope.Type] = message
	}
	for _, messageType := range []protocol.MessageType{protocol.MessageType_HELLO, protocol.MessageType_HELLO_RESULT} {
		message := messages[uint32(messageType)]
		if message.envelopeCount == 0 || 3 < message.envelopeCount || a.settings.HelloMaxBodyByteCount < int64(message.byteCount) {
			t.Errorf("%v: %d B in %d envelopes", messageType, message.byteCount, message.envelopeCount)
		}
	}
}

// Hello's checks, each failing alone beside the twin that passes: the responder refuses each with its
// code and opens nothing, and the initiator's call fails.
func TestHelloRefusesEachCheckAlone(t *testing.T) {
	cases := []struct {
		name string
		// changes the initiator's Hello as it is delivered
		edit func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello)
		// changes the initiator's frames' C15 key
		presented func(a *testRpcSide) *[ed25519.PublicKeySize]byte
		code      protocol.ErrorCode
	}{
		{name: "the twin that passes", code: protocol.ErrorCode_ERR_OK},
		{
			name: "wrong network",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.Binding = testRpcBinding(t, NewId(), a.clientId, &testRpcIdentity{sidecarId: a.sidecarId, identitySeed: a.identitySeed, clientKeySeed: a.clientKeySeed, generation: 1})
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
		{
			name: "client id not the source",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.Binding = testRpcBinding(t, pair.networkId, connect.NewId(), &testRpcIdentity{sidecarId: a.sidecarId, identitySeed: a.identitySeed, clientKeySeed: a.clientKeySeed, generation: 1})
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
		{
			name: "a bad client signature",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.Binding = testTamperBinding(t, hello.Binding, func(signed *bridge.SignedSidecarIdentityBinding) {
					signed.ClientSignature[0] ^= 1
				})
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
		{
			name: "a bad identity signature",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.Binding = testTamperBinding(t, hello.Binding, func(signed *bridge.SignedSidecarIdentityBinding) {
					signed.IdentitySignature[0] ^= 1
				})
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
		{
			name: "no binding",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.Binding = nil
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
		{
			name: "the binding's key is not C15's",
			presented: func(a *testRpcSide) *[ed25519.PublicKeySize]byte {
				key := testClientKey("another session")
				return &key
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
		{
			name: "no C15 key",
			presented: func(a *testRpcSide) *[ed25519.PublicKeySize]byte {
				return nil
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
		{
			name: "a secure_version below the floor",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.SecureVersion = MinSecureVersion - 1
			},
			code: protocol.ErrorCode_ERR_VERSION,
		},
		{
			name: "an unknown major",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.MinVersion = WireVersionMajor + 1
				hello.MaxVersion = WireVersionMajor + 1
			},
			code: protocol.ErrorCode_ERR_VERSION,
		},
		{
			name: "every feature bit set changes nothing",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.Features = ^uint64(0)
			},
			code: protocol.ErrorCode_ERR_OK,
		},
		{
			name: "every feature bit set saves no binding",
			edit: func(t testing.TB, pair *testRpcPair, a *testRpcSide, b *testRpcSide, hello *protocol.Hello) {
				hello.Features = ^uint64(0)
				hello.Binding = nil
			},
			code: protocol.ErrorCode_ERR_UNAUTHENTICATED,
		},
	}
	for _, c := range cases {
		pair := newTestRpcPair(t)
		a := pair.add(nil, nil)
		b := pair.add(nil, nil)
		if c.presented != nil {
			key := c.presented(a)
			func() {
				a.stateLock.Lock()
				defer a.stateLock.Unlock()
				if key == nil {
					a.presentsNoKey = true
				} else {
					a.presentedKey = key
				}
			}()
		}
		if c.edit != nil {
			a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
				if from != a || envelope.Type != uint32(protocol.MessageType_HELLO) {
					return envelope
				}
				hello := &protocol.Hello{}
				if err := proto.Unmarshal(envelope.Body, hello); err != nil {
					t.Fatal(err)
				}
				c.edit(t, pair, a, b, hello)
				body, err := proto.Marshal(hello)
				if err != nil {
					t.Fatal(err)
				}
				envelope.Body = body
				return envelope
			})
		}
		err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
		code, _ := SubprotocolErrorCode(err)
		if c.code == protocol.ErrorCode_ERR_OK {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			if !b.subprotocol.peerVerified(a.clientId) {
				t.Errorf("%s: the responder's gate stayed closed", c.name)
			}
			continue
		}
		if code != c.code {
			t.Errorf("%s: code %v, err %v", c.name, code, err)
		}
		if b.subprotocol.peerVerified(a.clientId) || a.subprotocol.peerVerified(b.clientId) {
			t.Errorf("%s: a gate opened", c.name)
		}
	}
}

// The marshalled binding with edit applied to its wrapper, the body as it was.
func testTamperBinding(t testing.TB, binding []byte, edit func(signed *bridge.SignedSidecarIdentityBinding)) []byte {
	t.Helper()
	signed := &bridge.SignedSidecarIdentityBinding{}
	if err := proto.Unmarshal(binding, signed); err != nil {
		t.Fatal(err)
	}
	edit(signed)
	tampered, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return tampered
}

// The first Hello of a sidecar_id pins its identity key: a second identity key for that sidecar_id is
// refused with key_changed, a lower generation is refused, and generation n+1 on a new client under the
// same identity key passes. The pin outlives a restart of the dispatcher on the same store.
func TestHelloPinsTheIdentityKey(t *testing.T) {
	pair := newTestRpcPair(t)
	b := pair.add(nil, nil)
	identity := newTestRpcIdentity()
	identity.generation = 2
	a := pair.add(identity, nil)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}

	// another identity key under the same sidecar_id
	impostor := newTestRpcIdentity()
	impostor.sidecarId = identity.sidecarId
	impostor.generation = 3
	c := pair.add(impostor, nil)
	err := c.subprotocol.EnsureHello(t.Context(), Id(b.clientId))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Fatalf("a second identity key: %v", err)
	}
	event := testAwait(t, b.events, "key_changed")
	if event.Kind != SidecarEventKeyChanged || event.SidecarId == nil || *event.SidecarId != identity.sidecarId {
		t.Errorf("event %+v", event)
	}

	// a lower generation of the pinned identity
	older := &testRpcIdentity{sidecarId: identity.sidecarId, identitySeed: identity.identitySeed, clientKeySeed: identity.clientKeySeed, generation: 1, store: newTestMemoryStore()}
	d := pair.add(older, nil)
	if code, _ := SubprotocolErrorCode(d.subprotocol.EnsureHello(t.Context(), Id(b.clientId))); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Errorf("a lower generation: %v", code)
	}

	// generation n+1 on a new client and a new client key, the same identity key
	newClientKeySeed := make([]byte, ed25519.SeedSize)
	rand.Read(newClientKeySeed)
	repaired := &testRpcIdentity{sidecarId: identity.sidecarId, identitySeed: identity.identitySeed, clientKeySeed: newClientKeySeed, generation: 3, store: newTestMemoryStore()}
	e := pair.add(repaired, nil)
	if err := e.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatalf("generation n+1: %v", err)
	}

	// a restart of b on its store keeps the pin and the generation it reached
	restarted := pair.add(&testRpcIdentity{sidecarId: b.sidecarId, identitySeed: b.identitySeed, clientKeySeed: b.clientKeySeed, generation: 1, store: b.store}, nil)
	f := pair.add(&testRpcIdentity{sidecarId: identity.sidecarId, identitySeed: impostor.identitySeed, clientKeySeed: impostor.clientKeySeed, generation: 4, store: newTestMemoryStore()}, nil)
	if code, _ := SubprotocolErrorCode(f.subprotocol.EnsureHello(t.Context(), Id(restarted.clientId))); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Errorf("after a restart, a second identity key: %v", code)
	}
	g := pair.add(&testRpcIdentity{sidecarId: identity.sidecarId, identitySeed: identity.identitySeed, clientKeySeed: identity.clientKeySeed, generation: 2, store: newTestMemoryStore()}, nil)
	if code, _ := SubprotocolErrorCode(g.subprotocol.EnsureHello(t.Context(), Id(restarted.clientId))); code != protocol.ErrorCode_ERR_UNAUTHENTICATED {
		t.Errorf("after a restart, a generation below the one reached: %v", code)
	}
}

// A store that cannot answer pins nothing and opens nothing: the Hello is refused UNAVAILABLE.
func TestHelloRefusesWhenThePinStoreFails(t *testing.T) {
	pair := newTestRpcPair(t)
	b := pair.add(nil, nil)
	a := pair.add(nil, nil)
	func() {
		b.store.shared.stateLock.Lock()
		defer b.store.shared.stateLock.Unlock()
		b.store.shared.failing = true
	}()
	if code, _ := SubprotocolErrorCode(a.subprotocol.EnsureHello(t.Context(), Id(b.clientId))); code != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Errorf("code %v", code)
	}
	if b.subprotocol.peerVerified(a.clientId) {
		t.Errorf("a failed pin opened the gate")
	}
}

// A HelloResult that fails the initiator's checks leaves its gate closed, though the responder opened
// its own, and a later call through the responder's open gate is refused at the initiator's.
func TestHelloResultCheckedByTheInitiator(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	b.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from == b && envelope.Type == uint32(protocol.MessageType_HELLO_RESULT) {
			result := &protocol.HelloResult{}
			proto.Unmarshal(envelope.Body, result)
			result.Binding = testTamperBinding(t, result.Binding, func(signed *bridge.SignedSidecarIdentityBinding) {
				signed.IdentitySignature[1] ^= 1
			})
			envelope.Body, _ = proto.Marshal(result)
		}
		return envelope
	})
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); !errors.Is(err, ErrSidecarBindingInvalid) {
		t.Fatalf("err %v", err)
	}
	if a.subprotocol.peerVerified(b.clientId) {
		t.Errorf("a bad HelloResult opened the initiator's gate")
	}
	if !b.subprotocol.peerVerified(a.clientId) {
		t.Errorf("the responder did not open its gate for a good Hello")
	}
}

// Both sides send Hello at once: each answers the other's, and both gates open.
func TestSimultaneousHellosConverge(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	errs := make(chan error, 2)
	go func() {
		errs <- a.subprotocol.EnsureHello(context.Background(), Id(b.clientId))
	}()
	go func() {
		errs <- b.subprotocol.EnsureHello(context.Background(), Id(a.clientId))
	}()
	for range 2 {
		if err := testAwait(t, errs, "hello"); err != nil {
			t.Fatal(err)
		}
	}
	if !a.subprotocol.peerVerified(b.clientId) || !b.subprotocol.peerVerified(a.clientId) {
		t.Errorf("the gates did not both open")
	}
}

// Concurrent EnsureHellos to one peer run one Hello.
func TestEnsureHelloRunsOneHelloAtATime(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	// hold the first Hello's delivery until both callers wait
	release := make(chan struct{})
	a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from == a && envelope.Type == uint32(protocol.MessageType_HELLO) {
			go func() {
				<-release
				to.subprotocol.receive(connect.SourceId(from.clientId), envelope, from.peerTo(to))
			}()
			return nil
		}
		return envelope
	})
	waitCount, _ := a.clock.waitCount.Get()
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			errs <- a.subprotocol.EnsureHello(context.Background(), Id(b.clientId))
		}()
	}
	// the owner waits on its response timer; the joiner on the flight
	a.clock.awaitWaitCount(waitCount + 1)
	close(release)
	for range 2 {
		if err := testAwait(t, errs, "hello"); err != nil {
			t.Fatal(err)
		}
	}
	if helloCount := len(testSentMessages(a.sent(), protocol.MessageType_HELLO)); helloCount != 1 {
		t.Errorf("%d Hellos", helloCount)
	}
}

// A ctx that tells when its holder first waits on it, which a caller that joins a Hello in flight does only once it has
// joined.
type testWaitedContext struct {
	context.Context
	waited     chan struct{}
	waitedOnce sync.Once
}

// That ctx over the background.
func newTestWaitedContext() *testWaitedContext {
	return &testWaitedContext{Context: context.Background(), waited: make(chan struct{})}
}

// Tells the first wait.
func (self *testWaitedContext) Done() <-chan struct{} {
	self.waitedOnce.Do(func() {
		close(self.waited)
	})
	return self.Context.Done()
}

// A Hello that ends because the caller that ran it cancelled, or was given less time, fails no other caller that waits
// on it: the one that joined runs another in its place and passes.
func TestHelloGoesOnWithoutTheCallerThatRanIt(t *testing.T) {
	for _, cancels := range []bool{true, false} {
		pair := newTestRpcPair(t)
		a := pair.add(nil, nil)
		b := pair.add(nil, nil)
		// the first Hello is lost
		var lost atomic.Bool
		a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
			if from == a && envelope.Type == uint32(protocol.MessageType_HELLO) && lost.CompareAndSwap(false, true) {
				return nil
			}
			return envelope
		})
		ownerCtx, cancelOwner := context.WithCancel(context.Background())
		defer cancelOwner()
		// due before the wait for the contract's ack, which the same Hello sets on this clock first
		ownerTimeout := a.settings.ContractAckTimeout / 2
		ownerDeadline := a.clock.Now().Add(ownerTimeout)
		waitCount, _ := a.clock.waitCount.Get()
		owners := make(chan error, 1)
		go func() {
			owners <- a.subprotocol.ensurePeerVerifiedWithin(ownerCtx, b.clientId, ownerDeadline)
		}()
		a.clock.awaitWaitDue(waitCount, ownerDeadline)
		joinerCtx := newTestWaitedContext()
		joiners := make(chan error, 1)
		go func() {
			joiners <- a.subprotocol.EnsureHello(joinerCtx, Id(b.clientId))
		}()
		testAwait(t, joinerCtx.waited, "second caller waiting on the first's Hello")
		wantCode := protocol.ErrorCode_ERR_DEADLINE_EXCEEDED
		if cancels {
			wantCode = protocol.ErrorCode_ERR_CANCELLED
			cancelOwner()
		} else {
			a.clock.Advance(ownerTimeout)
		}
		if code, _ := SubprotocolErrorCode(testAwait(t, owners, "end of the first caller's wait")); code != wantCode {
			t.Errorf("cancels %t: the first caller got %s", cancels, code)
		}
		if err := testAwait(t, joiners, "end of the second caller's wait"); err != nil {
			t.Errorf("cancels %t: the second caller, with time left, got %v", cancels, err)
		}
		if helloCount := len(testSentMessages(a.sent(), protocol.MessageType_HELLO)); helloCount != 2 {
			t.Errorf("cancels %t: %d Hellos", cancels, helloCount)
		}
		if !a.subprotocol.peerVerified(b.clientId) {
			t.Errorf("cancels %t: no Hello stands", cancels)
		}
	}
}

// A caller that joined another's Hello ends at its own deadline, however long the Hello runs, and the Hello goes on.
func TestHelloJoinerEndsAtItsOwnDeadline(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	a.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from == a && envelope.Type == uint32(protocol.MessageType_HELLO) {
			return nil
		}
		return envelope
	})
	ownerCtx, cancelOwner := context.WithCancel(context.Background())
	defer cancelOwner()
	start := a.clock.Now()
	waitCount, _ := a.clock.waitCount.Get()
	owners := make(chan error, 1)
	go func() {
		owners <- a.subprotocol.EnsureHello(ownerCtx, Id(b.clientId))
	}()
	a.clock.awaitWaitDue(waitCount, start.Add(a.settings.DefaultCallTimeout))
	joinerCtx := newTestWaitedContext()
	joiners := make(chan error, 1)
	go func() {
		joiners <- a.subprotocol.ensurePeerVerifiedWithin(joinerCtx, b.clientId, start.Add(time.Second))
	}()
	testAwait(t, joinerCtx.waited, "second caller waiting on the first's Hello")
	a.clock.Advance(time.Second)
	if code, _ := SubprotocolErrorCode(testAwait(t, joiners, "end of the second caller's wait at its own deadline")); code != protocol.ErrorCode_ERR_DEADLINE_EXCEEDED {
		t.Errorf("the second caller got %s", code)
	}
	select {
	case err := <-owners:
		t.Errorf("the Hello ended with the caller that joined it: %v", err)
	default:
	}
	cancelOwner()
	testAwait(t, owners, "end of the first caller's wait")
}

// A send's ack error ends the peer's Hello (reading 1).
func TestAckErrorEndsTheHello(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	a.subprotocol.forgetPeerOnAckError(b.clientId)(nil)
	if !a.subprotocol.peerVerified(b.clientId) {
		t.Fatalf("an ack with no error ended the Hello")
	}
	a.subprotocol.forgetPeerOnAckError(b.clientId)(errors.New("synthetic ack timeout"))
	if a.subprotocol.peerVerified(b.clientId) {
		t.Errorf("an ack error left the Hello standing")
	}
}

// core's raise of the floor applies live and never past this release's own SecureVersion (QD-032).
func TestRaisedSecureFloorIsClamped(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	if floor := a.subprotocol.secureFloor(); floor != MinSecureVersion {
		t.Errorf("floor %d", floor)
	}
	a.subprotocol.SetRaisedSecureFloor(SecureVersion + 100)
	if floor := a.subprotocol.secureFloor(); floor != SecureVersion {
		t.Errorf("a raise past this release: floor %d", floor)
	}
	a.subprotocol.SetRaisedSecureFloor(0)
	if floor := a.subprotocol.secureFloor(); floor != MinSecureVersion {
		t.Errorf("a dropped raise: floor %d", floor)
	}
}

//go:embed testdata/wire/hello.json
var testHelloVectorsJson []byte

var updateHelloVectors = flag.Bool("update-hello-vectors", false, "rewrite testdata/wire/hello.json's envelopes")

// testdata/wire/hello.json: a Hello and a HelloResult over the first vector binding of
// testdata/binding/vectors.json, and the envelopes each goes as: the body, about 5.6 KB under the double-signed
// binding (owner decision 821), within HelloMaxBodyByteCount and cut into at most three chunks (§6.5).
type testHelloVector struct {
	Name          string `json:"name"`
	Type          uint32 `json:"type"`
	RequestId     uint64 `json:"request_id"`
	Flags         uint32 `json:"flags"`
	TimeoutMs     uint32 `json:"timeout_ms"`
	SecureVersion uint32 `json:"secure_version"`
	MaxBody       uint32 `json:"max_body_byte_count"`
	InitialWindow uint32 `json:"initial_window"`
	Binding       string `json:"binding"`
	// each envelope's bytes, as the sender cuts the body
	Envelopes []string `json:"envelopes"`
	// the body's
	BodyByteCount int `json:"body_byte_count"`
}

func TestHelloVectors(t *testing.T) {
	vectors := []*testHelloVector{}
	if err := json.Unmarshal(testHelloVectorsJson, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 2 {
		t.Fatalf("%d vectors", len(vectors))
	}
	if *updateHelloVectors {
		// each vector over the first binding vector as testdata/binding/vectors.json holds it now
		for _, vector := range vectors {
			vector.Binding = readBindingVectors(t)[0].SignedBinding
		}
	}
	settings := DefaultSidecarProtocolSettings()
	for _, vector := range vectors {
		binding, err := hex.DecodeString(vector.Binding)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySidecarIdentityBinding(binding); err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		fields := &helloFields{
			minVersion:       WireVersionMajor,
			maxVersion:       WireVersionMajor,
			secureVersion:    vector.SecureVersion,
			maxBodyByteCount: vector.MaxBody,
			initialWindow:    vector.InitialWindow,
			binding:          binding,
		}
		var message proto.Message = fields.hello()
		if vector.Type == uint32(protocol.MessageType_HELLO_RESULT) {
			message = fields.helloResult()
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		header := &protocol.Envelope{
			Version:   WireVersionMajor,
			Type:      vector.Type,
			RequestId: vector.RequestId,
			Flags:     vector.Flags,
			TimeoutMs: vector.TimeoutMs,
		}
		// the sender's cut: one envelope within 4,016 B of body, chunks past it
		chunks := []*protocol.Envelope{{Version: header.Version, Type: header.Type, RequestId: header.RequestId, Flags: header.Flags,
			TimeoutMs: header.TimeoutMs, Body: body}}
		if MaxEnvelopeBodyByteCount < len(body) {
			if chunks, err = chunkBody(header, body); err != nil {
				t.Fatal(err)
			}
		}
		envelopes := []string{}
		for _, chunk := range chunks {
			envelope, err := proto.MarshalOptions{Deterministic: true}.Marshal(chunk)
			if err != nil {
				t.Fatal(err)
			}
			if MaxEnvelopeByteCount < len(envelope) {
				t.Errorf("%s: an envelope of %d B", vector.Name, len(envelope))
			}
			envelopes = append(envelopes, hex.EncodeToString(envelope))
		}
		if settings.HelloMaxBodyByteCount < int64(len(body)) || 3 < len(envelopes) {
			t.Errorf("%s: a body of %d B in %d envelopes", vector.Name, len(body), len(envelopes))
		}
		if *updateHelloVectors {
			vector.Envelopes, vector.BodyByteCount = envelopes, len(body)
		} else if !slices.Equal(envelopes, vector.Envelopes) || len(body) != vector.BodyByteCount {
			t.Errorf("%s: a body of %d B in %d envelopes, other bytes", vector.Name, len(body), len(envelopes))
		}
	}
	if *updateHelloVectors {
		encoded, err := json.MarshalIndent(vectors, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("testdata/wire/hello.json", append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Skip("rewrote testdata/wire/hello.json; run again to check it")
	}
}

// A HelloResult no Hello of this side's awaits, from a sidecar this side holds no Hello with, as a peer restarted under
// its identity sends when connect replays this side's earlier Hello to it after connect's report ended this side's own
// (QD-1197). The restarted gate holds a Hello this side does not, so the restarted peer's opens to this side met INVALID
// under it, which QD-1185 reads as the listener's own, until HelloCacheTimeout. This side runs one fresh Hello at once,
// which EnsureHello joins, and the restarted peer's open is accepted. Under a Hello that stands, an unasked HelloResult
// runs none. The peer answers a Hello from its reply queue's sender and a call from its handler's goroutine, so its
// answer to the replay could reach this side after the call's, which left the count read after the call short of it,
// and after the restart below, where it started a fresh Hello beside the replay's answer: the call goes only once that
// answer is in this side's queue, ahead of the call's answer.
func TestUnaskedHelloResultRunsAFreshHello(t *testing.T) {
	pair := newTestRpcPair(t)
	calleeIdentity := newTestRpcIdentity()
	callee := pair.addClient(connect.NewId(), calleeIdentity, nil)
	caller := pair.add(nil, nil)
	testEchoHandler(t, callee, nil)
	if err := caller.subprotocol.EnsureHello(t.Context(), Id(callee.clientId)); err != nil {
		t.Fatal(err)
	}
	earlierHello := testFirstSentMessage(caller.sent(), protocol.MessageType_HELLO)
	replay := func(to *testRpcSide) {
		to.subprotocol.receive(connect.SourceId(caller.clientId), proto.Clone(earlierHello).(*protocol.Envelope), caller.peerTo(to))
	}
	countHellos := func(sent []*protocol.Envelope) int {
		return len(testSentMessages(sent, protocol.MessageType_HELLO))
	}

	// under the Hello that stands, the callee's answer to the replay runs nothing. The answer goes into the caller's
	// queue before the call goes, so the caller's worker for the callee takes it before the call's answer, and once
	// the call returns the count holds it and nothing of it is left for the restart
	replayAnswered := make(chan struct{}, 1)
	caller.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from != callee || envelope.Type != uint32(protocol.MessageType_HELLO_RESULT) || envelope.RequestId != earlierHello.RequestId {
			return envelope
		}
		to.subprotocol.receive(connect.SourceId(from.clientId), envelope, from.peerTo(to))
		replayAnswered <- struct{}{}
		return nil
	})
	replay(callee)
	testAwait(t, replayAnswered, "answer to the replayed Hello")
	caller.setDeliver(nil)
	if response, err := caller.subprotocol.Call(t.Context(), Id(callee.clientId), testCallType, []byte("x"), nil); err != nil || string(response) != "x!" {
		t.Fatalf("%q, %v", response, err)
	}
	if unasked := caller.subprotocol.stats.helloUnaskedCount.Load(); unasked != 0 || countHellos(caller.sent()) != 1 {
		t.Fatalf("an unasked HelloResult under a standing Hello started %d Hellos", unasked)
	}

	// restarted under its identity: connect's report ends the caller's Hello, and the replay opens the restarted gate
	restarted := testRestartRpcSide(pair, callee, calleeIdentity)
	testStreamAccepting(t, caller, testStreamTarget)
	caller.losePeerSession(restarted.clientId)
	replay(restarted)
	testAwaitSent(t, caller, func(sent []*protocol.Envelope) bool {
		return 2 <= countHellos(sent)
	})
	if err := caller.subprotocol.EnsureHello(t.Context(), Id(restarted.clientId)); err != nil {
		t.Fatal(err)
	}
	if hellos := countHellos(caller.sent()); hellos != 2 {
		t.Errorf("%d Hellos, want the first and one fresh", hellos)
	}
	if unasked := caller.subprotocol.stats.helloUnaskedCount.Load(); unasked != 1 {
		t.Errorf("%d fresh Hellos on unasked HelloResults", unasked)
	}
	stream, err := restarted.subprotocol.OpenStream(t.Context(), Id(caller.clientId), &StreamOpenRequest{Target: testStreamTarget})
	if err != nil {
		t.Fatalf("the restarted callee's open: %v", err)
	}
	stream.Close()
}

// A callee that restarts between its check of a Hello and its answer takes the answer along: every envelope of the Hello
// was acknowledged, so no ack error ends it, as sidecartest's
// TestWaitingRestartedSidecarAnswersACallAtOnceUnderItsKeptGeneration met it over connect. Connect's report that the
// callee lost its session with this client ends the wait, and the Hello runs once more, toward the restarted callee. A
// call that joined it is answered then, with no time passing. Before, the Hello waited out DefaultCallTimeout, and each
// call and open to the callee with it.
func TestAHelloWhoseAnswerWentWithItsPeerRunsAgainAtOnce(t *testing.T) {
	pair := newTestRpcPair(t)
	calleeIdentity := newTestRpcIdentity()
	callee := pair.addClient(connect.NewId(), calleeIdentity, nil)
	caller := pair.add(nil, nil)
	answered := make(chan struct{}, 1)
	caller.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from == callee && envelope.Type == uint32(protocol.MessageType_HELLO_RESULT) {
			answered <- struct{}{}
			return nil
		}
		return envelope
	})
	ctx, cancel := context.WithTimeout(t.Context(), testSubprotocolAwaitTimeout)
	defer cancel()
	ensured := make(chan error, 1)
	go func() {
		ensured <- caller.subprotocol.EnsureHello(ctx, Id(callee.clientId))
	}()
	testAwait(t, answered, "answer to the Hello")

	restarted := testRestartRpcSide(pair, callee, calleeIdentity)
	testEchoHandler(t, restarted, nil)
	// connect starts a new session as it reports the loss of the one before
	pair.rekey(caller.clientId, restarted.clientId)
	caller.losePeerSession(restarted.clientId)
	if response, err := caller.subprotocol.Call(ctx, Id(restarted.clientId), testCallType, []byte("x"), nil); err != nil || string(response) != "x!" {
		t.Errorf("the call that joined the Hello: %q, %v", response, err)
	}
	if err := testAwait(t, ensured, "end of the Hello"); err != nil {
		t.Errorf("the Hello: %v", err)
	}
	if hellos := len(testSentMessages(caller.sent(), protocol.MessageType_HELLO)); hellos != 2 {
		t.Errorf("%d Hellos, want the one whose answer was lost and one more", hellos)
	}
}

// Two HelloResults no Hello of this side's awaits come from a peer restarted under its identity before the fresh Hello
// the first starts has its answer, as the replay's answer and a late one from before the restart can (QD-1197).
// Finding no Hello standing or in flight and starting one are one step on this side's worker for the peer, so the
// second finds the first's Hello in flight and starts nothing: one fresh Hello goes, and only it is counted. Before,
// the check and the start were two steps, and each answer passed the check before the first's Hello was registered,
// so each was counted and each started a goroutine for that one Hello. The restarted peer's answer to the fresh Hello
// is held until both unasked answers are in this side's queue, so the second is taken while no Hello stands, whatever
// the scheduler does.
func TestUnaskedHelloResultsTogetherStartOneFreshHello(t *testing.T) {
	pair := newTestRpcPair(t)
	calleeIdentity := newTestRpcIdentity()
	callee := pair.addClient(connect.NewId(), calleeIdentity, nil)
	caller := pair.add(nil, nil)
	if err := caller.subprotocol.EnsureHello(t.Context(), Id(callee.clientId)); err != nil {
		t.Fatal(err)
	}
	earlierHello := testFirstSentMessage(caller.sent(), protocol.MessageType_HELLO)
	restarted := testRestartRpcSide(pair, callee, calleeIdentity)
	caller.losePeerSession(restarted.clientId)

	// the restarted callee's HelloResults come to the test rather than the caller: its answers to the replays, then
	// its answer to the fresh Hello; any past those is delivered as sent, for the counts below to show
	unaskedAnswers := make(chan *protocol.Envelope, 2)
	freshAnswers := make(chan *protocol.Envelope, 1)
	caller.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from != restarted || envelope.Type != uint32(protocol.MessageType_HELLO_RESULT) {
			return envelope
		}
		answers := freshAnswers
		if envelope.RequestId == earlierHello.RequestId {
			answers = unaskedAnswers
		}
		select {
		case answers <- envelope:
			return nil
		default:
			return envelope
		}
	})
	for range 2 {
		restarted.subprotocol.receive(connect.SourceId(caller.clientId), proto.Clone(earlierHello).(*protocol.Envelope), caller.peerTo(restarted))
	}
	firstUnasked := testAwait(t, unaskedAnswers, "answer to the first replayed Hello")
	secondUnasked := testAwait(t, unaskedAnswers, "answer to the second replayed Hello")

	// the first starts the fresh Hello, whose answer then goes into the caller's queue behind the second
	caller.subprotocol.receive(connect.SourceId(restarted.clientId), firstUnasked, restarted.peerTo(caller))
	caller.subprotocol.receive(connect.SourceId(restarted.clientId), secondUnasked, restarted.peerTo(caller))
	freshAnswer := testAwait(t, freshAnswers, "answer to the fresh Hello")
	caller.subprotocol.receive(connect.SourceId(restarted.clientId), freshAnswer, restarted.peerTo(caller))
	// joins the fresh Hello, which ends once its answer, taken after both unasked ones, verifies
	if err := caller.subprotocol.EnsureHello(t.Context(), Id(restarted.clientId)); err != nil {
		t.Fatal(err)
	}
	if unasked := caller.subprotocol.stats.helloUnaskedCount.Load(); unasked != 1 {
		t.Errorf("%d fresh Hellos on two unasked HelloResults, want 1", unasked)
	}
	if hellos := testSentMessages(caller.sent(), protocol.MessageType_HELLO); len(hellos) != 2 {
		t.Errorf("%d Hellos, want the first and one fresh", len(hellos))
	}
	if _, ok := caller.subprotocol.PeerIdentity(Id(restarted.clientId)); !ok {
		t.Error("no Hello stands with the restarted callee")
	}
}

// A Hello from from, under requestId and timeoutMs, delivered to to's inline handler as from's send would deliver it.
func testDeliverHello(t testing.TB, from *testRpcSide, to *testRpcSide, requestId uint64, timeoutMs uint32) {
	t.Helper()
	body := testHelloBody(t, from, to)
	to.subprotocol.receive(connect.SourceId(from.clientId), &protocol.Envelope{
		Version:   WireVersionMajor,
		Type:      uint32(protocol.MessageType_HELLO),
		RequestId: requestId,
		TimeoutMs: timeoutMs,
		Body:      body,
	}, from.peerTo(to))
}

// from's Hello to to as its runHello would send it: its fields and its session proof over their session (D-PROTO-28).
func testHelloBody(t testing.TB, from *testRpcSide, to *testRpcSide) []byte {
	t.Helper()
	fields := from.subprotocol.ownHelloFields(to.clientId)
	sessionProof, _, err := from.subprotocol.sessionProofToward(to.clientId, connect.Id{})
	if err != nil {
		t.Fatal(err)
	}
	fields.sessionProof = sessionProof
	body, err := proto.Marshal(fields.hello())
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// Keeps side's HelloResults from the sides they name: those sides sent no Hello of their own to read them by, so each
// would start a fresh Hello on it (QD-1197), traffic the test does not count.
func testHoldHelloResults(side *testRpcSide) {
	side.setDeliver(func(from *testRpcSide, to *testRpcSide, envelope *protocol.Envelope) *protocol.Envelope {
		if from == side && envelope.Type == uint32(protocol.MessageType_HELLO_RESULT) {
			return nil
		}
		return envelope
	})
}

// The initiator's Hello reaches a responder whose session back to it connect has not yet established for sending, as
// when the Hello arrives on a session still being set up: connect refuses a send with zero wait there (QD-1464). The
// responder's HelloResult waits for connect on a goroutine of its own, with the Hello's timeout_ms as connect's timeout,
// and goes once the session is established, though just inside that timeout, so the initiator's Hello verifies and both
// gates open. Before, it went with zero wait like every other reply, was dropped, and the initiator waited out its whole
// Hello, on a fake clock nothing moves for good: the stall FS-17's exchanges caught under load.
func TestHelloResultWaitsForItsSession(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	session := b.holdSession(a.clientId)
	errs := make(chan error, 1)
	go func() {
		errs <- a.subprotocol.EnsureHello(context.Background(), Id(b.clientId))
	}()
	timeout := testAwait(t, session.sends, "send of the HelloResult")
	hello := testFirstSent(a.sent(), protocol.MessageType_HELLO)
	if want := time.Duration(hello.TimeoutMs) * time.Millisecond; timeout != want || want != a.settings.DefaultCallTimeout {
		t.Fatalf("the HelloResult waits %s for connect, its Hello's timeout_ms %s", timeout, want)
	}
	b.clock.Advance(timeout - time.Millisecond)
	session.establish()
	if err := testAwait(t, errs, "end to the initiator's Hello"); err != nil {
		t.Fatal(err)
	}
	if !a.subprotocol.peerVerified(b.clientId) || !b.subprotocol.peerVerified(a.clientId) {
		t.Errorf("the gates did not both open")
	}
	// b runs no handler but the HelloResult's goroutine, so once it ends every count below is final
	b.subprotocol.handlers.Wait()
	stats := b.subprotocol.Stats()
	if stats.ReplySentCount != 1 || stats.ReplyFailedCount != 0 {
		t.Errorf("%d replies sent, %d failed, want the HelloResult sent", stats.ReplySentCount, stats.ReplyFailedCount)
	}
	if waited, unwaited := b.subprotocol.stats.helloResultWaitCount.Load(), b.subprotocol.stats.helloResultUnwaitedCount.Load(); waited != 1 || unwaited != 0 {
		t.Errorf("%d HelloResults waited and %d went with zero wait, want 1 and 0", waited, unwaited)
	}
}

// A HelloResult whose session connect still has not established when its Hello's timeout_ms has passed, here the
// Hello's own 2 s rather than the default, is dropped there, and the failed reply shows in Stats; nothing reaches the
// initiator. Its wait ended, the peer's next HelloResult waits again.
func TestHelloResultDroppedAtItsHellosTimeout(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	testHoldHelloResults(b)
	session := b.holdSession(a.clientId)
	testDeliverHello(t, a, b, newRequestId(), 2000)
	if timeout := testAwait(t, session.sends, "send of the HelloResult"); timeout != 2*time.Second {
		t.Fatalf("the HelloResult waits %s for connect, its Hello's timeout_ms 2s", timeout)
	}
	b.clock.Advance(2 * time.Second)
	// b runs no handler but the HelloResult's goroutines, so once they end every count below is final
	b.subprotocol.handlers.Wait()
	stats := b.subprotocol.Stats()
	if stats.ReplyFailedCount != 1 || stats.ReplySentCount != 0 {
		t.Errorf("%d replies failed, %d sent, want the HelloResult failed", stats.ReplyFailedCount, stats.ReplySentCount)
	}
	if results := testSentOfType(b, protocol.MessageType_HELLO_RESULT); len(results) != 0 {
		t.Errorf("%d HelloResults went", len(results))
	}

	// the dropped HelloResult's wait no longer counts toward the peer's bound
	testDeliverHello(t, a, b, newRequestId(), 15000)
	if timeout := testAwait(t, session.sends, "send of the next HelloResult"); timeout != 15*time.Second {
		t.Fatalf("the next HelloResult waits %s for connect, want its Hello's 15s", timeout)
	}
	session.establish()
	b.subprotocol.handlers.Wait()
	if waited, unwaited := b.subprotocol.stats.helloResultWaitCount.Load(), b.subprotocol.stats.helloResultUnwaitedCount.Load(); waited != 2 || unwaited != 0 {
		t.Errorf("%d HelloResults waited and %d went with zero wait, want 2 and 0", waited, unwaited)
	}
	if stats := b.subprotocol.Stats(); stats.ReplyFailedCount != 1 || stats.ReplySentCount != 1 {
		t.Errorf("%d replies failed, %d sent, want the first failed and the next sent", stats.ReplyFailedCount, stats.ReplySentCount)
	}
}

// HelloResults waiting on one peer's session are held to HelloResultPeerWaitCount: one Hello past the bound has its
// HelloResult go with zero wait, as every other reply does, and connect refuses it while the session is not
// established, a failed reply. Another peer's HelloResult waits beside them, the bound being each peer's, and the
// waiting ones go once their sessions are established.
func TestHelloResultWaitsAreHeldToAPeersBound(t *testing.T) {
	for _, bound := range []int{1, 2} {
		pair := newTestRpcPair(t)
		a := pair.add(nil, nil)
		c := pair.add(nil, nil)
		b := pair.add(nil, func(settings *SidecarProtocolSettings) {
			settings.HelloResultPeerWaitCount = bound
		})
		testHoldHelloResults(b)
		sessionA := b.holdSession(a.clientId)
		sessionC := b.holdSession(c.clientId)
		for range bound + 1 {
			testDeliverHello(t, a, b, newRequestId(), 15000)
		}
		// the waiting goroutines and the reply queue's sender reach the gate in either order
		timeouts := []time.Duration{}
		for range bound + 1 {
			timeouts = append(timeouts, testAwait(t, sessionA.sends, "send of a HelloResult"))
		}
		slices.Sort(timeouts)
		want := []time.Duration{0}
		for range bound {
			want = append(want, 15*time.Second)
		}
		if !slices.Equal(timeouts, want) {
			t.Errorf("bound %d: a's HelloResults wait %v, want %v", bound, timeouts, want)
		}
		testDeliverHello(t, c, b, newRequestId(), 15000)
		if timeout := testAwait(t, sessionC.sends, "send of c's HelloResult"); timeout != 15*time.Second {
			t.Errorf("bound %d: another peer's HelloResult waits %s, want 15s", bound, timeout)
		}

		sessionA.establish()
		sessionC.establish()
		b.subprotocol.handlers.Wait()
		// the sender, which counted the refusal past the bound, has ended once Close returns
		b.subprotocol.Close()
		stats := b.subprotocol.Stats()
		if stats.ReplyFailedCount != 1 || stats.ReplySentCount != uint64(bound)+1 {
			t.Errorf("bound %d: %d replies failed and %d sent, want 1 and %d", bound, stats.ReplyFailedCount, stats.ReplySentCount, bound+1)
		}
		if waited, unwaited := b.subprotocol.stats.helloResultWaitCount.Load(), b.subprotocol.stats.helloResultUnwaitedCount.Load(); waited != uint64(bound)+1 || unwaited != 1 {
			t.Errorf("bound %d: %d HelloResults waited and %d went with zero wait, want %d and 1", bound, waited, unwaited, bound+1)
		}
		if results := testSentMessages(b.sent(), protocol.MessageType_HELLO_RESULT); len(results) != bound+1 {
			t.Errorf("bound %d: %d HelloResults went, want %d", bound, len(results), bound+1)
		}
	}
}

// A HelloResult waiting for connect ends with its dispatcher. The responder's sends here go to its own Required client,
// which has no route, so connect's gate holds the HelloResult for the whole of its Hello's 55 s; the responder's Close,
// which joins the goroutine, returns at once, as connect.Ctx carries the dispatcher's ctx into connect's wait, and the
// HelloResult counts as a failed reply. Without that ctx, Close would wait out connect's 55 s, past this test's wait.
func TestHelloResultWaitEndsWithItsDispatcher(t *testing.T) {
	pair := newTestRpcPair(t)
	a := pair.add(nil, nil)
	b := pair.add(nil, nil)
	sending := make(chan struct{}, 1)
	b.onSend = func(envelope *protocol.Envelope, destinationId connect.Id) {
		if envelope.Type == uint32(protocol.MessageType_HELLO_RESULT) {
			sending <- struct{}{}
		}
	}
	b.sendThroughConnect()
	testDeliverHello(t, a, b, newRequestId(), uint32(MaxCallTimeout/time.Millisecond))
	testAwait(t, sending, "send of the HelloResult")
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		b.subprotocol.Close()
	}()
	testAwait(t, closed, "return from the responder's Close")
	if failed := b.subprotocol.Stats().ReplyFailedCount; failed != 1 {
		t.Errorf("%d replies failed, want the HelloResult", failed)
	}
	if waited := b.subprotocol.stats.helloResultWaitCount.Load(); waited != 1 {
		t.Errorf("%d HelloResults waited, want 1", waited)
	}
}
