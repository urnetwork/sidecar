//go:build !sidecar_http

// §6's dispatcher (D-PROTO-1): one Subprotocol per client generation, registered on that client's id
// 21842 by NewSubprotocol and unregistered by Close, so constructing it is registering it, and a second
// one on the same client is connect's error. It runs only on a sidecar-owned Required client (X10,
// I-3), whose settings went through ApplySidecarClientSettings. Sidecar-to-server calls never ride it:
// they are HTTPS (D-PROTO-3).
//
// connect calls the inline handler on its receive goroutine, so the handler never blocks and never
// sends (R-PROTO-7; connect/CODESTYLE.md, receive callbacks). Its checks run in this fixed order, each
// allocation-light and free of I/O:
//
//  1. size: envelopeCodec refused a frame past §6.5's limits before connect called the handler;
//  2. the version major, else Error{VERSION};
//  3. the source guard (D-PROTO-8, rpc_guard.go);
//  4. the provide mode: Network, and an edge's Service-mode traffic (rpc_guard.go, stream_edge.go);
//  5. the identity gate (rpc_peer.go), closed to a peer until its Hello verifies (D-PROTO-13); an edge's
//     frames pass it, since edges send no Hello, and a frame of an open stream is held instead to the
//     key its stream opened under (stream_peer.go) and to the session its open went on, at an epoch a Hello
//     proved (stream_session.go);
//  6. the contract class C13 sealed, control's narrow list on a control or unset class (rpc_contract_class.go);
//  7. SubprotocolEnv.Inbound, §8's hook (rpc_inbound.go).
//
// A stream frame through all seven goes straight to its stream (stream_peer.go), never through a queue,
// since stream bytes cannot be dropped and skipped. Any other envelope through all seven is copied into a
// pool buffer and offered to its source's bounded queue with zero wait (rpc_peer.go). Refusing a request
// answers it through the reply queue (rpc_send.go); refusing anything else drops it. Both are counted. A
// worker per active source drains its queue in order, reassembles chunked bodies
// (envelope_reassembly.go) and dispatches by Envelope.type: a Ping
// gets its Pong here, a Hello its check (rpc_hello.go), a Cancel the run it names (rpc_handle.go), a
// response the request it echoes (rpc_call.go), a request the function its type registered (Handle), or
// UNIMPLEMENTED, and at an edge a sidecar's NO_REPLY envelope the function its type registered
// (HandleNoReply; owner decision 624).
//
// ControlId's frames are the platform's hints, not a peer's (§6.8). Only push types pass the guard, and
// they skip steps 4 to 7, which ask about peers and contracts. Nothing is ever sent to ControlId.
//
// Safe for concurrent use. A dispatched function must never call Close, since Close joins the workers.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A SubprotocolEnv missing something the dispatcher cannot run without.
	errSubprotocolEnv = errors.New("invalid subprotocol env")
	// A client that is not Required, which no sidecar traffic ever rides (I-3).
	errSubprotocolNotRequired = errors.New("subprotocol client is not EncryptionModeRequired")
	// A second dispatch for one type, or one for a type the dispatcher answers itself.
	errSubprotocolDispatchTaken = errors.New("subprotocol dispatch already taken")
)

// What NewSubprotocol takes: its own env, not SidecarEnv, which holds the Subprotocol, so the
// dependency runs one way (CORE-M1-08 builds this from its generation).
type SubprotocolEnv struct {
	// The generation's client: sidecar-owned and EncryptionModeRequired (X10, I-3), from settings that
	// went through ApplySidecarClientSettings. NewSubprotocol refuses any other.
	Client *connect.Client
	// The network's component store, where PROTO-M1-04 keeps first-use pins (§2.8 EX6). Required: with
	// nowhere to write a pin, no peer could ever verify.
	Store SidecarStore
	// Reserve a strictly increasing value in [1, 2^42) for the lifetime of
	// this client ID, across process restarts. A sidecar uses Store when
	// nil. An edge that only accepts streams needs neither.
	ReserveStreamIdRange func(context.Context) (uint64, error)
	// Nil logs to connect's default logger.
	Log Logger
	// §6.6's bounds, which validate holds to their maximums and to positive values.
	Settings *SidecarProtocolSettings
	// The process's share of §5's budget, shared with every other Subprotocol the host runs (§6.6).
	Budget *SubprotocolBudget
	// Nil reads real time.
	Clock Clock
	// §8's hook, the last inline check. Required, never an implied allow: M1's core passes
	// SubprotocolInboundWithoutPolicy, and ACL its AclEngine.AllowInbound.
	Inbound SubprotocolInboundFunction
	// This sidecar's network, which a peer's binding must name (§6.4). Unset, every peer's binding
	// names another, so no Hello verifies.
	NetworkId Id
	// This client generation's marshalled SignedSidecarIdentityBinding, which its Hello and HelloResult
	// carry (§5.5). Empty, every peer refuses this side's Hello.
	Binding []byte
	// Signs a session proof's body with this sidecar's identity key, the key Binding names (§6.4, D-PROTO-28;
	// rpc_session_proof.go): the double signature over §6.9's signed bytes of body, purpose session-proof, type
	// SIGNED_SESSION_PROOF. A sidecar's Hello and HelloResult each carry a proof, so with none this side runs no Hello,
	// refusing it UNAUTHENTICATED, and answers none, refusing it UNAVAILABLE. An edge runs no Hello and needs none.
	SignSessionProof func(body []byte) ([]byte, error)
	// Where Hello raises key_changed. Nil drops events.
	Event SidecarEventFunction
	// The verified state Hello's admission check reads (rpc_admission.go): from M2 a peer's identity key
	// must be its SidecarAdmit's, and a sidecar not itself admitted takes no peer. Nil keeps M1's
	// first-use pins (§2.8 EX6), which only a dispatcher with no state behind it runs on.
	Admissions SubprotocolAdmissions
	// D-PROTO-25's predicate (rpc_restricted.go): true on Community, where a peer whose admission does not
	// stand, or any peer while this side holds no state, holds a restricted session rather than being refused.
	// Nil or false keeps Pro and Team as they were.
	RestrictedSessions func() bool
	// Told that peer spoke on its verified session, answer for an answer to something this side sent and else a word of the
	// peer's own: its Hello once it verified, and each whole call or answer its gate lets through, but no stream's frames.
	// A restricted session's peer is not told of. It runs where the frame is handled, so it must not block. Nil tells
	// nothing.
	PeerHeard func(peer *SubprotocolPeerIdentity, answer bool)
	// The dispatcher's side of §6.10.1 (stream_edge.go): a sidecar, the zero value, or an edge's engine,
	// which runs no Hello and no HeadCheck and needs no Store, Binding or NetworkId.
	Role SubprotocolRole
}

// One client generation's dispatcher. See the file header.
type Subprotocol struct {
	ctx         context.Context
	cancel      context.CancelFunc
	client      *connect.Client
	store       SidecarStore
	log         Logger
	settings    *SidecarProtocolSettings
	budget      *SubprotocolBudget
	clock       Clock
	inbound     SubprotocolInboundFunction
	reassembler *reassembler
	// what RegisterSubprotocol returned
	unregister func()
	// ends the subscription to connect's notice that a peer lost its session with this client (rpc_peer_session.go)
	removePeerSessionLost func()
	// the C15 key a frame carries: connect.Peer.VerifiedClientPublicKey outside internal tests
	clientPublicKeyOf func(peer connect.Peer) ([ed25519.PublicKeySize]byte, bool)
	// the session that opened a frame, and its epoch (C25): connectSessionOf outside internal tests
	sessionOf func(peer connect.Peer) subprotocolSession
	// a session's exporter under §6.4's label, and the wait for this side's own session before a Hello names it:
	// connect's outside internal tests (rpc_session_proof.go)
	sessionExporter subprotocolSessionExporterFunction
	sessionReady    subprotocolSessionReadyFunction
	// whether connect is renewing a session with a peer: connect's outside internal tests (rpc_session_proof.go)
	sessionRenewing subprotocolSessionRenewingFunction
	send            subprotocolSendFunction
	// asks for a new contract with a silent peer (stream_keepalive.go, rpc_contract_ack.go): the client's RenewContract
	// outside internal tests
	renewContract func(peerId connect.Id) bool
	// when rpc_contract_ack.go last asked for one with each peer
	contractAsks contractAsks
	// subscribes to connect's word that an established session may have moved to a new epoch, and ends this dispatcher's
	// own subscription (stream_session.go)
	subscribeMoved      func(moved func()) (remove func())
	removeSessionsMoved func()

	// the reply queue, which runSender drains
	replies    chan subprotocolReply
	senderDone chan struct{}
	// one per running source worker
	workers   sync.WaitGroup
	closeOnce sync.Once

	stateLock sync.Mutex
	closed    bool
	// sources with a queue, which is to say a worker
	sourceIdPeers      map[connect.Id]*subprotocolPeer
	sourceIdIdentities map[connect.Id]subprotocolPeerIdentity
	// the sessions of each peer whose proof this side's gate ended, until a Hello proves them again (sessionEndedUnproved)
	sourceIdEndedSessions map[connect.Id]map[subprotocolSessionSlot]struct{}
	// the last verified Hello's serial, one up per Hello this dispatcher verified (rpc_peer.go)
	helloSerial uint64
	// request types and their functions, as setMessageTypeDispatch registered them
	messageTypeDispatches map[uint32]*subprotocolDispatch
	responseDispatch      *subprotocolDispatch
	// one Hello in flight a peer, which every EnsureHello to it joins (rpc_hello.go)
	helloFlights map[connect.Id]*helloFlight
	// HelloResults waiting for connect to take them, how many each peer has, held to HelloResultPeerWaitCount
	// (rpc_hello.go)
	helloResultWaitCounts map[connect.Id]int
	// requests this side waits on, Hellos and calls (rpc_call.go)
	pendingRequests map[rpcPendingKey]*rpcPending
	// handler runs, for Cancel, and how many each peer has (rpc_handle.go)
	runningCalls      map[rpcCallKey]context.CancelCauseFunc
	sourceIdRunCounts map[connect.Id]int
	// an app host's asking role beside bit 1: whether its host is in the foreground, and the first-choice
	// own search indexer HeadCheck's round counts there (rpc_features.go)
	searchForeground bool
	searchIndexerId  Id

	// Hello's identity: this side's network, binding and event sink, and the pins (rpc_identity.go)
	networkId Id
	binding   []byte
	event     SidecarEventFunction
	pins      identityPinSource
	// what binding binds, nil for none or one that does not verify, and the identity key's signer, which a Hello's
	// session proof needs both of (rpc_session_proof.go)
	ownBinding       *SidecarIdentityBinding
	signSessionProof func(body []byte) ([]byte, error)
	// what the admission check reads; nil under M1's first-use pins
	admissions SubprotocolAdmissions
	// D-PROTO-25's predicate and the restricted peers' first-use pins (rpc_restricted.go)
	restrictedSessions func() bool
	// the host's ear for its peers' words (SubprotocolEnv.PeerHeard), nil for none
	peerHeard      func(peer *SubprotocolPeerIdentity, answer bool)
	restrictedPins *firstUseIdentityPins
	// core's live raise of the secure floor, 0 for none (QD-032)
	raisedSecureFloor atomic.Uint32
	// mutating handlers' answers (rpc_idempotency.go)
	idempotency *idempotencyCache
	// one per handler run or joined retry, which Close waits for
	handlers sync.WaitGroup
	// the PushClient serving this dispatcher's push, which Subscribe reaches (push_client.go)
	pushClient atomic.Pointer[PushClient]
	// HeadCheck's transport while one is attached (rpc_headcheck.go)
	headCheck atomic.Pointer[headCheckTransport]
	// the feature bits this side sends, which the inline handler reads with no lock (rpc_features.go)
	features atomic.Pointer[subprotocolFeatureSet]

	// §6.10.1's side this dispatcher runs as (stream_edge.go)
	role SubprotocolRole
	// §6.7's streams: each peer's, the listeners and the stream sender's queue (stream_peer.go)
	streams subprotocolStreams
	// the provide modes owners hold on top of the client's own (stream_edge.go)
	provideModes subprotocolProvideModes
	// the client id peers reach this side at, which internal tests set where the client's own is not the
	// one their pair routes by; zero reads the client's
	streamClientId connect.Id
	// the credit's memory pressure reading, which internal tests set; nil reads the process's
	streamPressureOf func() bool
	// the time the stream keepalive's armed wait ends at, zero for none, so a test steps its clock to it
	// with no sleep (stream_keepalive.go)
	streamKeepaliveArmed *MonitorValue[time.Time]

	stats subprotocolStats
}

// One registered dispatch function. A pointer, so remove can tell its own registration from a later
// one for the same type.
type subprotocolDispatch struct {
	function subprotocolDispatchFunction
}

// Receives one complete envelope on its source's worker, so it may take time, holding up only that
// source, but must return once ctx ends, which is when the Subprotocol closes. message is borrowed for
// the call.
type subprotocolDispatchFunction func(ctx context.Context, message *subprotocolMessage)

// One complete envelope as a worker hands it on. Borrowed for the call: envelope and its body are
// valid only until the function returns, so a function that keeps either copies it.
type subprotocolMessage struct {
	// the authenticated source; ControlId for a push
	sourceId connect.Id
	// the source's peer.TransferKey, which a reply passes through replyLane
	transferKey connect.TransferKey
	// C15's key on the frame that completed the message, which Hello's check compares (PROTO-M1-04)
	clientPublicKey    [ed25519.PublicKeySize]byte
	hasClientPublicKey bool
	// the session that opened that frame, whose exporter a Hello's session proof is checked against (D-PROTO-28)
	session subprotocolSession
	// whole: no Chunk and no MORE
	envelope *protocol.Envelope
	// when its last envelope passed the inline handler, from which a request's timeout_ms runs
	arrivalTime time.Time
}

// Whether the message asks for an answer: a request from a peer, which ControlId never sends.
func (self *subprotocolMessage) answerable() bool {
	return self.sourceId != connect.ControlId && self.envelope.Flags&(EnvelopeFlagResponse|EnvelopeFlagNoReply) == 0
}

// What the dispatcher has counted, each a running total. Everything dropped or refused is counted under
// one reason.
type subprotocolStats struct {
	// step 2: another wire major
	versionRefusedCount atomic.Uint64
	// step 3: the source guard
	sourceDroppedCount atomic.Uint64
	// step 4: a provide mode other than Network
	provideModeDroppedCount atomic.Uint64
	// step 5: the identity gate
	identityRefusedCount atomic.Uint64
	// step 6: what a control or unset contract class does not carry
	contractClassRefusedCount atomic.Uint64
	// step 7: §8's hook
	inboundRefusedCount atomic.Uint64
	// a full source queue
	queueFullCount atomic.Uint64
	// arrived as Close ran
	closedDroppedCount atomic.Uint64
	queuedCount        atomic.Uint64
	dispatchedCount    atomic.Uint64
	// frames from a restricted peer that step 5b refused or dropped (rpc_restricted.go)
	restrictedRefusedCount atomic.Uint64
	// requests of a type nothing registered, answered UNIMPLEMENTED
	unimplementedCount atomic.Uint64
	// complete envelopes nothing takes and nothing answers: responses with no response dispatch, pushes
	// and NO_REPLY envelopes of a type nothing registered
	unroutedCount atomic.Uint64
	// a dispatched function or a handler that panicked
	panicCount atomic.Uint64
	// Hellos this side refused
	helloRefusedCount atomic.Uint64
	// fresh Hellos started on a HelloResult no Hello of this side's awaited, from a sidecar it held no Hello with and
	// had none in flight to (QD-1197): one a Hello, however many such HelloResults came while it was in flight
	helloUnaskedCount atomic.Uint64
	// HelloResults that waited for connect to take them, each on a goroutine of its own, and those past a peer's
	// HelloResultPeerWaitCount that went with zero wait (QD-1464); either kind connect did not take is a reply failed
	helloResultWaitCount     atomic.Uint64
	helloResultUnwaitedCount atomic.Uint64
	// call sends connect refused before the deadline, sent again
	callSendRetryCount atomic.Uint64
	// Cancels connect would not take at once
	cancelDroppedCount atomic.Uint64
	// handler runs a peer's Cancel reached
	cancelledCount atomic.Uint64
	// retries of mutating calls answered from memory, and those that joined a live run
	idempotentAnswerCount atomic.Uint64
	idempotentJoinCount   atomic.Uint64

	replyQueuedCount  atomic.Uint64
	replyDroppedCount atomic.Uint64
	replySentCount    atomic.Uint64
	replyFailedCount  atomic.Uint64

	// pool buffers queued items hold now, which every drop and Close bring back to 0
	heldBufferCount atomic.Int64
}

// The dispatcher's counters as they stand, each a running total since NewSubprotocol: what Sidecar.Stats
// shows for the running generation, and what a test on another module's exchange reads.
func (self *Subprotocol) Stats() SidecarSubprotocolStats {
	stats := &self.stats
	return SidecarSubprotocolStats{
		VersionRefusedCount:     stats.versionRefusedCount.Load(),
		SourceDroppedCount:      stats.sourceDroppedCount.Load(),
		ProvideModeDroppedCount: stats.provideModeDroppedCount.Load(),
		IdentityRefusedCount:    stats.identityRefusedCount.Load(),
		InboundRefusedCount:     stats.inboundRefusedCount.Load(),
		QueueFullCount:          stats.queueFullCount.Load(),
		QueuedCount:             stats.queuedCount.Load(),
		DispatchedCount:         stats.dispatchedCount.Load(),
		UnroutedCount:           stats.unroutedCount.Load(),
		PanicCount:              stats.panicCount.Load(),
		ReplyDroppedCount:       stats.replyDroppedCount.Load(),
		ReplySentCount:          stats.replySentCount.Load(),
		ReplyFailedCount:        stats.replyFailedCount.Load(),
	}
}

// The settings a sidecar's connect client runs on, set here and nowhere else (D-PROTO-6, D-PROTO-10):
// Required, never Opportunistic or Off, so a peer that cannot seal gets no application data (I-3); C15's
// verified key exposed on every Peer, which Hello's identity check compares (D-PROTO-13); no P2P stream
// asked for by the client itself, the dispatcher asking for one per peer (FS-126; peerLaneOpts), and none
// taken from a source outside this network, a guest of a share's among them, since it would show the one's
// address to the other, nor a frame over one that names another source than its peer; and 21842 the one id a
// Service-mode source reaches it on (C9). CORE-M1-08's client
// generations and the edges' platform clients call it on the settings they build a client from. A nil
// EncryptionSettings gets connect's defaults first.
func ApplySidecarClientSettings(clientSettings *connect.ClientSettings) {
	if clientSettings.EncryptionSettings == nil {
		clientSettings.EncryptionSettings = connect.DefaultEncryptionSettings()
	}
	clientSettings.EncryptionSettings.Mode = connect.EncryptionModeRequired
	clientSettings.EncryptionSettings.ExposeVerifiedPeerClientKey = true
	clientSettings.EncryptionSettings.GateReceiveOnSignedIdentity = true
	// what is under way to a peer that restarted is kept and arrives there, instead of ending at once (owner
	// decisions 691 and 692); a client that dials its exits by hand keeps connect's default
	clientSettings.EncryptionSettings.KeepSendsOnPeerSessionLoss = true
	// sessions on X25519MLKEM768 alone (C24; §6.9, D-PROTO-29): a peer without it gets no session, which Required
	// reports as UNAVAILABLE (ENCRYPTION)
	clientSettings.EncryptionSettings.KeyExchangeGroups = []tls.CurveID{tls.X25519MLKEM768}
	clientSettings.DefaultTransferOpts.ForceStream = false
	clientSettings.ProviderStreamPolicy = true
	clientSettings.ProviderStreamNetworkOnly = true
	clientSettings.P2pPeerSourceOnly = true
	// a Service-mode source reaches this client on id 21842 alone, and nothing else of it, IP included,
	// gets in (C9; stream_edge.go); connect names no id, so the owner lists its own
	clientSettings.ServiceSubprotocolIds = []connect.SubprotocolId{SubprotocolId}
}

// The send options an initiated send to destinationId rides (D-PROTO-10; FS-126): connect's stream lane, which a
// P2P route may carry, while SidecarProtocolSettings.EnablePeerP2p and the network's direct_links are on, this is a
// sidecar's dispatcher and the peer is a sidecar whose Hello verified, so a same-network admitted one, neither paired
// from another network nor on a restricted session; none otherwise, so the pair stays relay-only.
// An edge says no Hello and never gets the lane, nor does the Hello a peer's identity waits on. A stream takes its
// lane once, at its open (stream_open.go), so none of its frames reorders across lanes. Push is unaffected:
// ControlId's frames are taken only over platform carriers (D-PROTO-8), whatever lane a peer rides.
func (self *Subprotocol) peerLaneOpts(destinationId connect.Id) []any {
	if !self.settings.EnablePeerP2p || self.role != SubprotocolRoleSidecar || destinationId == connect.ControlId {
		return nil
	}
	peer, verified := self.PeerIdentity(Id(destinationId))
	if !verified || !self.peerMayGoDirect(peer) {
		return nil
	}
	return []any{connect.ForceStream()}
}

// The send option a reply to peerId rides: the request's own lane and encryption session, as connect's reply rule has it
// (connect/CODESTYLE.md, routing keys), on a contract that is no companion, since a same-network reply rides the
// reach rules like any other send (plan-ACL-network-reply-contracts). The stream lane stays only where a send of this
// side's own to the peer takes it (peerLaneOpts): whoever this side has not verified, or reaches over the relay alone, may
// ask on that lane, and an answer there would show it this device's address (D-PROTO-10). So a forcing peer moves only its
// own sends. An answer of several envelopes takes its lane once, since its chunks are put together in order.
func (self *Subprotocol) replyLane(peerId connect.Id, transferKey connect.TransferKey) connect.TransferKey {
	transferKey.CompanionContract = false
	if transferKey.ForceStream && len(self.peerLaneOpts(peerId)) == 0 {
		transferKey.ForceStream = false
	}
	return transferKey
}

// What internal tests put in place of connect's side of the dispatcher: how a frame's C15 key is read,
// how an envelope is sent, and where pins are kept. A nil field takes the real one.
type subprotocolSeams struct {
	clientPublicKeyOf func(peer connect.Peer) ([ed25519.PublicKeySize]byte, bool)
	sessionOf         func(peer connect.Peer) subprotocolSession
	sessionExporter   subprotocolSessionExporterFunction
	sessionReady      subprotocolSessionReadyFunction
	sessionRenewing   subprotocolSessionRenewingFunction
	send              subprotocolSendFunction
	renewContract     func(peerId connect.Id) bool
	pins              identityPinSource
	clientId          connect.Id
	streamPressure    func() bool
	// subscribes lost to the client's notice that a peer holds no session with it, answering the
	// unsubscribe: connect's EncryptionEventPeerSessionLost outside internal tests (rpc_peer_session.go)
	peerSessionLost func(lost func(peerId connect.Id)) (remove func())
	// subscribes moved to the client's word that an established session may have moved to a new epoch, answering
	// the unsubscribe: connect's peer identity change outside internal tests (stream_session.go)
	sessionsMoved func(moved func()) (remove func())
}

// A running dispatcher, registered on env.Client's id 21842 with C3's opt-in for ControlId's frames
// (WithSubprotocolControlSource), until Close or ctx ends its goroutines. Refuses an env missing a
// required field, settings past their bounds, and a client that is not Required. A client that already
// has id 21842 gets connect's registration error, and nothing is left running.
func NewSubprotocol(ctx context.Context, env *SubprotocolEnv) (*Subprotocol, error) {
	return newSubprotocol(ctx, env, &subprotocolSeams{})
}

// NewSubprotocol, with seams.
func newSubprotocol(ctx context.Context, env *SubprotocolEnv, seams *subprotocolSeams) (*Subprotocol, error) {
	if env == nil || env.Client == nil || env.Settings == nil || env.Budget == nil {
		return nil, fmt.Errorf("%w: Client, Settings and Budget are required", errSubprotocolEnv)
	}
	switch env.Role {
	case SubprotocolRoleSidecar:
		if env.Store == nil {
			return nil, fmt.Errorf("%w: a sidecar's Store is required", errSubprotocolEnv)
		}
	case SubprotocolRoleEdge:
	default:
		return nil, fmt.Errorf("%w: role %d", errSubprotocolEnv, env.Role)
	}
	if env.Inbound == nil {
		return nil, fmt.Errorf("%w: no Inbound function, which is never read as allow", errSubprotocolEnv)
	}
	if err := checkSettingsNumbers("ProtocolSettings", reflect.ValueOf(env.Settings), false); err != nil {
		return nil, err
	}
	if err := env.Settings.validate(); err != nil {
		return nil, err
	}
	if !env.Client.EncryptionSessionManager().RequireEncryption() {
		return nil, errSubprotocolNotRequired
	}

	log := loggerOrDefault(env.Log)
	clock := clockOrReal(env.Clock)
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &Subprotocol{
		ctx:                   cancelCtx,
		cancel:                cancel,
		client:                env.Client,
		store:                 env.Store,
		log:                   log,
		settings:              env.Settings,
		budget:                env.Budget,
		clock:                 clock,
		inbound:               env.Inbound,
		reassembler:           newReassembler(cancelCtx, env.Settings, env.Budget, clock, log),
		clientPublicKeyOf:     seams.clientPublicKeyOf,
		sessionOf:             seams.sessionOf,
		sessionExporter:       seams.sessionExporter,
		sessionReady:          seams.sessionReady,
		sessionRenewing:       seams.sessionRenewing,
		subscribeMoved:        seams.sessionsMoved,
		send:                  seams.send,
		renewContract:         seams.renewContract,
		replies:               make(chan subprotocolReply, env.Settings.PeerQueueMessageCount),
		senderDone:            make(chan struct{}),
		sourceIdPeers:         map[connect.Id]*subprotocolPeer{},
		sourceIdIdentities:    map[connect.Id]subprotocolPeerIdentity{},
		sourceIdEndedSessions: map[connect.Id]map[subprotocolSessionSlot]struct{}{},
		messageTypeDispatches: map[uint32]*subprotocolDispatch{},
		helloFlights:          map[connect.Id]*helloFlight{},
		helloResultWaitCounts: map[connect.Id]int{},
		pendingRequests:       map[rpcPendingKey]*rpcPending{},
		runningCalls:          map[rpcCallKey]context.CancelCauseFunc{},
		sourceIdRunCounts:     map[connect.Id]int{},
		networkId:             env.NetworkId,
		binding:               bytes.Clone(env.Binding),
		signSessionProof:      env.SignSessionProof,
		event:                 env.Event,
		pins:                  seams.pins,
		admissions:            env.Admissions,
		restrictedSessions:    env.RestrictedSessions,
		peerHeard:             env.PeerHeard,
		idempotency:           newIdempotencyCache(env.Settings, env.Budget, clock),
		role:                  env.Role,
		streams: subprotocolStreams{
			outboundWake: make(chan struct{}, 1),
			change:       NewMonitorValue[uint64](0),
			reserveIds:   env.ReserveStreamIdRange,
		},
		streamClientId:       seams.clientId,
		streamPressureOf:     seams.streamPressure,
		streamKeepaliveArmed: NewMonitorValue(time.Time{}),
	}
	if env.Store != nil {
		self.restrictedPins = newRestrictedIdentityPins(env.Store)
	}
	if store := env.Store; self.streams.reserveIds == nil && store != nil {
		self.streams.reserveIds = func(context.Context) (uint64, error) {
			return reserveStoredStreamIds(store)
		}
	}
	if self.clientPublicKeyOf == nil {
		self.clientPublicKeyOf = connect.Peer.VerifiedClientPublicKey
	}
	if self.sessionOf == nil {
		self.sessionOf = connectSessionOf
	}
	if self.sessionExporter == nil {
		self.sessionExporter = self.connectSessionExporter
	}
	if self.sessionReady == nil {
		self.sessionReady = self.connectSessionReady
	}
	if self.sessionRenewing == nil {
		self.sessionRenewing = self.connectSessionRenewing
	}
	if self.subscribeMoved == nil {
		self.subscribeMoved = connectSessionsMoved(env.Client)
	}
	if 0 < len(env.Binding) {
		// a binding that does not verify leaves no proof to show, and every peer refuses it anyway
		if binding, err := VerifySidecarIdentityBinding(env.Binding); err == nil {
			self.ownBinding = binding
		}
	}
	if self.send == nil {
		self.send = self.connectSend
	}
	if self.renewContract == nil {
		self.renewContract = env.Client.RenewContract
	}
	if self.pins == nil {
		if env.Role == SubprotocolRoleEdge {
			// an edge checks no Hello, and one that reached a check would find nothing pinned
			self.pins = edgeIdentityPins{}
		} else if env.Admissions != nil {
			self.pins = newAdmissionIdentityPins(cancelCtx, env.Admissions, env.Store, env.Settings, clock, self.raiseEvent)
		} else {
			self.pins = newFirstUseIdentityPins(env.Store)
		}
	}
	// the dispatcher's own: Hello's check, which an edge runs with no one, Cancel and every response
	for _, register := range []func() error{
		func() error {
			if env.Role == SubprotocolRoleEdge {
				return nil
			}
			_, err := self.setMessageTypeDispatch(protocol.MessageType_HELLO, self.dispatchHello)
			return err
		},
		func() error {
			_, err := self.setMessageTypeDispatch(protocol.MessageType_CANCEL, self.dispatchCancel)
			return err
		},
		func() error {
			_, err := self.setResponseDispatch(self.dispatchResponse)
			return err
		},
	} {
		if err := register(); err != nil {
			cancel()
			self.reassembler.close()
			return nil, err
		}
	}
	go self.runSender()
	if env.Role == SubprotocolRoleSidecar {
		subscribe := seams.peerSessionLost
		if subscribe == nil {
			subscribe = connectPeerSessionLost(env.Client)
		}
		self.removePeerSessionLost = subscribe(self.peerSessionLost)
		self.removeSessionsMoved = self.subscribeMoved(self.sessionsMoved)
	}

	// last, so connect calls the handler only on a dispatcher that is whole
	unregister, err := connect.RegisterSubprotocol(
		env.Client,
		SubprotocolId,
		envelopeCodec{},
		self.receive,
		connect.WithSubprotocolControlSource(),
	)
	if err != nil {
		self.stop()
		return nil, err
	}
	self.unregister = unregister
	return self, nil
}

// Unregisters from the client, ends the sender and every worker, and waits for them: each worker gives
// back its queued pool buffers without running them, and a dispatched function sees its ctx end and
// must return. Safe to call more than once; every call returns once the first has finished. Never call
// it from a dispatched function, which it would wait for.
func (self *Subprotocol) Close() {
	self.closeOnce.Do(func() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.closed = true
		}()
		self.unregister()
		// every stream ends here, so its readers and writers return before the join
		self.closeStreams()
		self.stop()
	})
}

// Cancels, then joins the workers, the handler runs, the sender and the reassembler, and gives back
// what the idempotency cache held. closed is set first, or nothing was ever registered, so no worker
// starts after the join begins.
func (self *Subprotocol) stop() {
	if self.removePeerSessionLost != nil {
		self.removePeerSessionLost()
	}
	if self.removeSessionsMoved != nil {
		self.removeSessionsMoved()
	}
	self.cancel()
	self.workers.Wait()
	self.handlers.Wait()
	<-self.senderDone
	self.reassembler.close()
	self.idempotency.close()
}

// The inline handler connect calls with each envelope from id 21842. Runs the file header's seven
// checks in order and queues what passes them. Never blocks, never sends, and keeps nothing of
// envelope past its return.
func (self *Subprotocol) receive(source connect.TransferPath, envelope *protocol.Envelope, peer connect.Peer) {
	sourceId := source.SourceId
	answerable := sourceId != connect.ControlId && envelope.Flags&(EnvelopeFlagResponse|EnvelopeFlagNoReply) == 0
	refuse := func(code protocol.ErrorCode) {
		if answerable {
			self.offerReply(refusalReply(sourceId, peer.TransferKey, envelope.RequestId, envelope.StreamId, code))
		}
	}

	// (1) size: envelopeCodec refused anything past §6.5's limits before this ran
	// (2) the version major (§6.4), refused with this side's range (plan-PROTO-version-error-range.md)
	if envelope.Version != WireVersionMajor {
		self.stats.versionRefusedCount.Add(1)
		refuse(protocol.ErrorCode_ERR_VERSION)
		return
	}
	// (3) the source guard (D-PROTO-8)
	if !sourceAdmits(source, envelope.Type, peer.TransportType) {
		self.stats.sourceDroppedCount.Add(1)
		if self.log.V(1).Enabled() {
			self.log.Infof("[subprotocol]type %d from %s carrier=%s dropped by the source guard\n", envelope.Type, sourceId, peer.TransportType)
		}
		return
	}
	var clientPublicKey [ed25519.PublicKeySize]byte
	hasClientPublicKey := false
	var session subprotocolSession
	if sourceId != connect.ControlId {
		// (4) the provide mode: Network, and a Service-mode source for what an edge sends (stream_edge.go)
		if !provideModeAdmits(self.role, peer.ProvideMode, envelope.Type, envelope.Flags) {
			self.stats.provideModeDroppedCount.Add(1)
			return
		}
		// the stream keepalive's inbound traffic: the peer's client is sending, whatever the gate says
		self.noteStreamInbound(sourceId)
		// (5) the identity gate (D-PROTO-13), with the session that opened the frame (D-PROTO-28)
		clientPublicKey, hasClientPublicKey = self.clientPublicKeyOf(peer)
		session = self.sessionOf(peer)
		switch {
		case peer.ProvideMode == connectprotocol.ProvideMode_Service || self.role == SubprotocolRoleEdge:
			// an edge sends no Hello and carries no binding (§6.4): its open is admitted on its ticket by
			// the listener, and step 4 kept the rest to its streams, keepalive and answers
		case streamMessageType(envelope.Type) && protocol.MessageType(envelope.Type) != protocol.MessageType_STREAM_OPEN:
			// a frame of a stream already open is held to the C15 key the stream opened under (stream_peer.go) and
			// to the session its open went on, at an epoch a Hello proved (stream_session.go; QD-1864), so the
			// stream outlives the Hello that opened it while that epoch holds. Like any frame, one at another epoch
			// of a proven session ends that proof (rpc_peer.go): its stream holds it while a fresh Hello proves the
			// new epoch, and an open the peer's gate refused when the epoch moved meets it the same way
			// (stream_open.go)
			self.endMovedSession(sourceId, session)
		case !self.identityAdmits(sourceId, envelope.Type, envelope.Flags, clientPublicKey, hasClientPublicKey, session):
			self.stats.identityRefusedCount.Add(1)
			if protocol.MessageType(envelope.Type) == protocol.MessageType_STREAM_OPEN {
				// no stream before a verified Hello: an open is rejected INVALID (§6.4)
				if self.sessionEndedUnproved(sourceId, session) {
					self.offerReply(streamProofEndedRejectReply(sourceId, peer.TransferKey, envelope.StreamId))
					return
				}
				self.offerReply(streamRejectReply(sourceId, peer.TransferKey, envelope.StreamId, protocol.StreamRejectCode_SR_INVALID))
				return
			}
			if envelope.Flags&EnvelopeFlagResponse != 0 {
				// an answer to a call that went under a Hello which ended while it was in flight: nothing answers a
				// response, so the call hears of it here and meets it with a fresh Hello (rpc_call.go)
				self.noteAnswerRefused(sourceId, envelope.RequestId)
			}
			refuse(protocol.ErrorCode_ERR_UNAUTHENTICATED)
			return
		}
		// (5b) a restricted session (D-PROTO-25, rpc_restricted.go): only its list crosses; a stream's own frames
		// passed step 5 above under the key the stream opened with, and edges hold none
		if peer.ProvideMode != connectprotocol.ProvideMode_Service && self.role != SubprotocolRoleEdge &&
			(!streamMessageType(envelope.Type) || protocol.MessageType(envelope.Type) == protocol.MessageType_STREAM_OPEN) {
			switch self.restrictedGate(sourceId, envelope.Type, envelope.Flags) {
			case restrictedRefuse:
				self.stats.restrictedRefusedCount.Add(1)
				refuse(protocol.ErrorCode_ERR_PERMISSION_DENIED)
				return
			case restrictedRejectStream:
				self.stats.restrictedRefusedCount.Add(1)
				self.offerReply(streamRejectReply(sourceId, peer.TransferKey, envelope.StreamId, protocol.StreamRejectCode_SR_INVALID))
				return
			case restrictedDrop:
				self.stats.restrictedRefusedCount.Add(1)
				return
			}
		}
		// (6) the contract class C13 sealed, read from this frame's Peer (rpc_contract_class.go): on
		// control, or unset, only §6.4's list and SEARCH at a sidecar serving it; other requests
		// refused PERMISSION_DENIED, a StreamOpen StreamReject{DENIED}, anything else dropped
		switch contractClassAdmits(peer.ContractClass, envelope.Type, envelope.Flags, self.servesSearch()) {
		case contractClassRefuse:
			self.stats.contractClassRefusedCount.Add(1)
			refuse(protocol.ErrorCode_ERR_PERMISSION_DENIED)
			return
		case contractClassRejectStream:
			self.stats.contractClassRefusedCount.Add(1)
			self.offerReply(streamRejectReply(sourceId, peer.TransferKey, envelope.StreamId, protocol.StreamRejectCode_SR_DENIED))
			return
		case contractClassDrop:
			self.stats.contractClassRefusedCount.Add(1)
			return
		}
		// (7) §8's hook
		inbound := SubprotocolInbound{
			SourceId:    Id(sourceId),
			MessageType: protocol.MessageType(envelope.Type),
			StreamId:    envelope.StreamId,
			Response:    envelope.Flags&EnvelopeFlagResponse != 0,
		}
		if !self.inbound(inbound) {
			self.stats.inboundRefusedCount.Add(1)
			if protocol.MessageType(envelope.Type) == protocol.MessageType_STREAM_OPEN {
				self.offerReply(streamRejectReply(sourceId, peer.TransferKey, envelope.StreamId, protocol.StreamRejectCode_SR_DENIED))
				return
			}
			refuse(protocol.ErrorCode_ERR_PERMISSION_DENIED)
			return
		}
		// stream frames go straight to their streams' buffers, never through the queue (stream_peer.go)
		if streamMessageType(envelope.Type) {
			self.receiveStreamFrame(source, envelope, peer, clientPublicKey, hasClientPublicKey, session)
			return
		}
	}

	switch self.enqueue(sourceId, peer.TransferKey, clientPublicKey, hasClientPublicKey, session, envelope) {
	case subprotocolQueueFull:
		self.stats.queueFullCount.Add(1)
		if sourceId == connect.ControlId {
			self.notePushDropped(protocol.MessageType(envelope.Type))
		}
		refuse(protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED)
	case subprotocolEnqueueClosed:
		self.stats.closedDroppedCount.Add(1)
	}
}

// Runs one queued envelope on its source's worker: reassembly first, then dispatch of what completes.
// The item's pool buffer goes back when this returns, after dispatch, since an unchunked envelope is
// dispatched borrowing it.
func (self *Subprotocol) process(item *subprotocolInbound, barrierKey string) {
	defer item.release(&self.stats)
	whole, err := self.reassembler.offerBounded(Id(item.sourceId), item.envelope(), self.reassemblyBoundOf(item))
	if err != nil {
		// a request's body over a cap answers RESOURCE_EXHAUSTED at its first chunk, and a Hello past
		// HelloMaxBodyByteCount TOO_LARGE (§6.5); anything else that broke a group is dropped, and the
		// reassembler counted it
		if code, ok := envelopeErrorCode(err); ok && item.answerable() {
			self.offerReply(refusalReply(item.sourceId, item.transferKey, item.requestId, item.streamId, code))
		}
		return
	}
	if whole == nil {
		return
	}
	message := &subprotocolMessage{
		sourceId:           item.sourceId,
		transferKey:        item.transferKey,
		clientPublicKey:    item.clientPublicKey,
		hasClientPublicKey: item.hasClientPublicKey,
		session:            item.session,
		envelope:           whole,
		arrivalTime:        item.arrivalTime,
	}
	// a peer whose admission the state has since revoked or parked loses its gate here, off the inline
	// path, before anything of it is dispatched (rpc_admission.go)
	if item.sourceId != connect.ControlId && !helloExchange(whole.Type, whole.Flags) && !self.peerAdmissionStands(item.sourceId) {
		self.stats.identityRefusedCount.Add(1)
		if message.answerable() {
			self.offerReply(refusalReply(item.sourceId, item.transferKey, whole.RequestId, whole.StreamId, protocol.ErrorCode_ERR_UNAUTHENTICATED))
		} else if whole.Flags&EnvelopeFlagResponse != 0 {
			// an answer to a call this side made, which the gate just closed under: the call hears of it, as at the
			// inline gate, and its fresh Hello meets the state's refusal (rpc_call.go)
			self.noteAnswerRefused(item.sourceId, whole.RequestId)
		}
		return
	}
	if item.sourceId != connect.ControlId && !helloExchange(whole.Type, whole.Flags) {
		self.noteHeard(item.sourceId, whole.Flags&EnvelopeFlagResponse != 0)
	}
	testHookBarrier("rpc.dispatch.before", barrierKey)
	self.dispatch(message)
	testHookBarrier("rpc.dispatch.after", barrierKey)
}

// What bounds the body item starts or extends (§6.5). A solicited HeadCheckProof uses the proof's wire limit.
// A Hello or HelloResult is held to HelloMaxBodyByteCount, and from a peer with no verified Hello to one partial body of each at
// a time, for HelloPartialTimeout from its first chunk. Each source's groups are its own, so no two peers share one.
// An unchunked envelope needs no bound.
func (self *Subprotocol) reassemblyBoundOf(item *subprotocolInbound) reassemblyBound {
	if !item.hasChunk || item.sourceId == connect.ControlId {
		return reassemblyBound{}
	}
	response := item.flags&EnvelopeFlagResponse != 0
	switch protocol.MessageType(item.messageType) {
	case protocol.MessageType_HELLO:
		if response {
			return reassemblyBound{}
		}
	case protocol.MessageType_HELLO_RESULT:
		if !response {
			return reassemblyBound{}
		}
	case protocol.MessageType_HEAD_CHECK_PROOF:
		if item.chunkIndex != 0 {
			return reassemblyBound{}
		}
		self.stateLock.Lock()
		expecting := self.expectingHeadCheckProofWithLock(item)
		self.stateLock.Unlock()
		if expecting {
			return reassemblyBound{maxBodyByteCount: self.settings.headCheckMaxProofBodyByteCount(), headCheckProof: true}
		}
		return reassemblyBound{}
	default:
		return reassemblyBound{}
	}
	bound := reassemblyBound{maxBodyByteCount: self.settings.HelloMaxBodyByteCount}
	if !self.peerVerified(item.sourceId) {
		bound.holdTimeout = self.settings.HelloPartialTimeout
		bound.solitary = true
	}
	return bound
}

// Whether this chunk answers a pending proof request to the same peer. The caller holds stateLock.
func (self *Subprotocol) expectingHeadCheckProofWithLock(item *subprotocolInbound) bool {
	if !item.hasChunk || protocol.MessageType(item.messageType) != protocol.MessageType_HEAD_CHECK_PROOF ||
		item.flags&(EnvelopeFlagResponse|EnvelopeFlagError|EnvelopeFlagNoReply) != EnvelopeFlagResponse {
		return false
	}
	pending := self.pendingRequests[rpcPendingKey{peerId: item.sourceId, requestId: item.requestId}]
	return pending != nil && pending.resultType == protocol.MessageType_HEAD_CHECK_PROOF
}

// Routes one complete envelope: a response to the response dispatch, a Ping to its Pong, a request to
// its type's function, or UNIMPLEMENTED (§6.4). ControlId's hints answer nothing this side asked, so
// they go by type whatever their flags. What nothing takes and nothing may answer is counted.
func (self *Subprotocol) dispatch(message *subprotocolMessage) {
	envelope := message.envelope
	if message.sourceId != connect.ControlId && envelope.Flags&EnvelopeFlagResponse != 0 {
		var dispatch *subprotocolDispatch
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			dispatch = self.responseDispatch
		}()
		if dispatch == nil {
			self.stats.unroutedCount.Add(1)
			return
		}
		self.callDispatch(dispatch, message)
		return
	}
	if protocol.MessageType(envelope.Type) == protocol.MessageType_PING {
		// Ping carries no body, and Pong echoes its request_id with none (§6.5)
		if !message.answerable() {
			self.stats.unroutedCount.Add(1)
			return
		}
		if 0 < len(envelope.Body) {
			self.offerReply(refusalReply(message.sourceId, message.transferKey, envelope.RequestId, envelope.StreamId, protocol.ErrorCode_ERR_INVALID_ARGUMENT))
			return
		}
		self.offerReply(subprotocolReply{
			destinationId: message.sourceId,
			transferKey:   message.transferKey,
			messageType:   protocol.MessageType_PONG,
			requestId:     envelope.RequestId,
			streamId:      envelope.StreamId,
		})
		return
	}
	var dispatch *subprotocolDispatch
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		dispatch = self.messageTypeDispatches[envelope.Type]
	}()
	if dispatch == nil {
		if message.answerable() {
			self.stats.unimplementedCount.Add(1)
			self.offerReply(refusalReply(message.sourceId, message.transferKey, envelope.RequestId, envelope.StreamId, protocol.ErrorCode_ERR_UNIMPLEMENTED))
		} else {
			self.stats.unroutedCount.Add(1)
		}
		return
	}
	self.callDispatch(dispatch, message)
}

// Calls a dispatch function, keeping its panic to this message: the worker logs it and goes on to the
// next, as connect isolates a handler's panic from its receive goroutine.
func (self *Subprotocol) callDispatch(dispatch *subprotocolDispatch, message *subprotocolMessage) {
	defer func() {
		if r := recover(); r != nil {
			self.stats.panicCount.Add(1)
			self.log.Errorf("[subprotocol]dispatch of type %d from %s panic = %v\n", message.envelope.Type, message.sourceId, r)
		}
	}()
	self.stats.dispatchedCount.Add(1)
	dispatch.function(self.ctx, message)
}

// Sends every complete request of messageType, from any source, to function, on that source's
// worker; remove takes it away again. One function per type, and none for Ping, which is answered
// here. PROTO-M1-05's Handle, PROTO-M1-04's Hello and PROTO-M1-06's push client build on this.
func (self *Subprotocol) setMessageTypeDispatch(messageType protocol.MessageType, function subprotocolDispatchFunction) (remove func(), err error) {
	if function == nil || messageType == protocol.MessageType_PING {
		return nil, errSubprotocolDispatchTaken
	}
	key := uint32(messageType)
	dispatch := &subprotocolDispatch{function: function}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.messageTypeDispatches[key] != nil {
		return nil, errSubprotocolDispatchTaken
	}
	self.messageTypeDispatches[key] = dispatch
	remove = func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.messageTypeDispatches[key] == dispatch {
			delete(self.messageTypeDispatches, key)
		}
	}
	return remove, nil
}

// Sends every complete response, from any source, to function: PROTO-M1-05 matches each to its call by
// request_id. One function; remove takes it away again.
func (self *Subprotocol) setResponseDispatch(function subprotocolDispatchFunction) (remove func(), err error) {
	if function == nil {
		return nil, errSubprotocolDispatchTaken
	}
	dispatch := &subprotocolDispatch{function: function}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.responseDispatch != nil {
		return nil, errSubprotocolDispatchTaken
	}
	self.responseDispatch = dispatch
	remove = func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.responseDispatch == dispatch {
			self.responseDispatch = nil
		}
	}
	return remove, nil
}
