//go:build !sidecar_http && !ios_extension

// §9.6's listener admission (R-SOCK-1, R-SOCK-4, D-SOCK-4, D-SOCK-12, D-SOCK-14, I-3, I-4, I-5): what a listener runs on
// every StreamOpen of its target before a byte of it reaches AcceptSocket (FI-11), in step order, each refusal exact:
//
//	1  the ticket's MAC verifies under a ticket_key this listen's registration answers gave   invalid
//	   (D-SOCK-23), and its evidence under a service key they published
//	2  it names this client as its listener, and this listen; a listen that ended is retry,   invalid; retry
//	   as a racing ticket after an unlisten (the tcp_migrate_req analog)
//	3  its dialer is the Required session's source, always (D-SOCK-12); a sidecar passed       invalid
//	   §6.4's Hello and dials within the network, an edge (dialer_network_id urnetwork-edge)
//	   sent none and names a tls/ or smtp/ name, and nothing else dials an edge name
//	4  unexpired by the local clock plus the service's offset, and its ticket_id unseen,      invalid
//	   kept until the ticket expires
//	5  in flight below max_streams while serving; §20 has not stopped new streams             busy; quota
//	6  this device's own evaluation of its config, at the ticket's position or later, allows  denied; retry
//	   the dial (owner decision 6): a dial grant on an application or share/ name for the
//	   dialer's sidecar; on tls/ the listener's own listen and publish (on the system publish
//	   its smtp/25/mx listen, below), on smtp/ its listen, since an edge's visitor is
//	   autogroup:public and the edge holds no config. A device behind the ticket's position
//	   waits ListenPositionWait for its state, else retry
//
// Step 6 never trusts the ticket's grant, only its position, which the state must reach. The replay set holds each
// ticket_id until its expiry and no longer, so it is bounded by the ticket lifetime times the rate tickets arrive.
//
// §13.9's system publish, tls/443/mta-sts (§9.10, §15.5; SOCK-M8-01), is the one exception to step 6's tls/ rule: a
// mail receiver serves its network's MTA-STS policy there with no tls/ grant of its own, its own approved smtp/25/mx
// listen grant standing in for the tls/ listen and publish grants. So step 6, and each live stream's re-check, ask
// that listen alone, and its expiry or revocation ends the publish here: a ticket's grant_expire_time_millis is the
// grant's (the service signs it from the same stand-in), and PolicyChanged resets the streams of a receiver that lost
// it. The listener's registration, through Sidecar.ListenSystemPublish alone (a receiver's own component's; Listen
// refuses the name), takes the same stand-in in place of §5.4's gate (socketSystemPublishListenable): the grant's I-8
// approval is the publish's, and the name serves app mode http alone. No other name takes this path, a
// tls/443/mta-sts listener's own tls/ grants count for nothing, and the service holds its half (socketsservice's
// system_publish.go).
//
// A program share host, tls/443/programs-<h> or tls/443/programs-<h>.<scope> (DESIGN-COMPUTE §29.11, §13.9's second
// system publish; PROG-M13-16), is the other exception: a member's devices serve their active shares there with no
// tls/ grant, the member's consent standing in, which the sockets service judges at registration and Find
// (PROG-M13-17). On the listener step 6, and each live stream's re-check, ask the share server whether this device
// still holds an active share naming the host under a programs.share that is not off (socketProgramShareListen's
// held), so a revocation or off ends the streams. Its registration is Sidecar.ListenProgramSharePublish's alone: every
// other listen refuses a programs- host label, reserved to that path (second pass entry 27 item 16).
//
// The store socket, evs/store (§9.9, §11.13.1's socket and caller rows; D-SOCK-17, D-PROTO-25), is the one namespace a
// restricted Hello reaches: every other refuses a restricted peer at step 3, denied. Its step 6 reads no config and no
// grant, since a Community holder's store judges its own callers: the listener asks the storage service's
// StorageCallerClassifier at the store's tip. An unloaded state asks the dialer to retry, and a refusal is denied.
// A ticket on evs/store carries policy_version 0 (owner decision 816), so no position wait runs. Each live stream's re-check
// asks the classifier again, never the policy (storage_listen.go's StoreChanged).
//
// A platform listener on ur/<service> (SocketPlatformListener; SOCK-M9-01) runs steps 1 to 5 and 7: its dialer is a
// sidecar that sent it no Hello and no edge, and it holds no config, since the service authorizes what comes through
// it (§14.5). §20's stop it is told is urnetwork-edge's own, which stops no dialer's stream; Find judged the dialer's.
//
// socketAdmission is the logic, every input an argument and its clock passed in, so a T1 table steps it by hand; the
// listener (socket_listen.go) holds it with the state it reads. Nothing here logs a name (I-13). Safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// §13.9's system publish (§9.10, §15.5): the one name a mail receiver serves on its own smtp/25/mx listen grant with no
// tls/ grant of its own, and the name whose listen grant stands in. Identifiers, the same ones ACL's publish check reads
// (AclState.PublishGrant), so the gates and both ends of a socket agree on them.
const (
	SocketSystemPublishName       = aclSystemPublishName
	SocketSystemPublishListenName = aclSystemPublishListen
)

// A peer the store refuses every route: another network's, a client naming none, a binding whose key is not its
// admission's, or a sidecar whose admission no longer stands.
var ErrStoragePeerRefused = errors.New("storage peer refused")

// The store's newest verified state is not loaded, so it cannot judge the peer: unavailable, never an allow.
var ErrStoragePeerUnknown = errors.New("storage peer unknown: the store's state is not loaded")

// The storage service's word on a caller of evs/store at the store's tip (storage_listen.go adapts the service to it):
// nil when the store reaches the caller at any route, ErrStoragePeerUnknown while the store's state is unloaded,
// and another error when admission must deny it. The arguments identify the dialer's network, its client, its
// sidecar and the identity key its Hello proved. Must not block on I/O.
type StorageCallerClassifier func(networkId Id, clientId Id, sidecarId Id, identityPublicKey []byte) error

// One open as admission judges it.
type socketAdmissionRequest struct {
	// StreamOpen.ticket as received.
	ticketBytes []byte
	// The session's source, as connect authenticated it.
	sourceId Id
	// The source's verified Hello, nil when it sent none.
	peer *SubprotocolPeerIdentity
	// The source is a Service-mode platform client (§6.10.1).
	edge bool
}

// What a listener admits against, read once per open.
type socketAdmissionInputs struct {
	// The registrar's newest answer: the service's evidence keys, its clock offset, urnetwork-edge and §20's stop.
	admission *socketAdmissionState
	// The ticket_keys this listen's leases hold now, a ticket's MAC under one of which admits (§9.6's step 1,
	// D-SOCK-23): the registrar's listenTicketKeys. None admits nothing.
	listenTicketKeys [][]byte
	// This generation's client, which a ticket must name as its listener.
	clientId Id
	// This listener's own sidecar, the subject of its own standing on an edge name.
	sidecarId Id
	// This device's evaluation of its config, nil before any.
	policy SocketPolicy
	// Streams in flight now, and whether the listener takes new ones.
	inflight int
	serving  bool
}

// What admission came to: the ticket on an accept, or the refusal's code.
type socketAdmissionVerdict struct {
	ticket *protocol.SocketTicket
	// SR_UNSPECIFIED on an accept.
	code protocol.StreamRejectCode
}

// The listener's half that every open's admission shares: what it listens on and the replay set.
type socketAdmission struct {
	settings  *SidecarSocketSettings
	clock     Clock
	networkId Id
	listenId  Id
	namespace SocketNamespace
	name      string
	// the token paths this listener registers under, newest first; nil for an edge name
	nameTokens func() [][]byte
	maxStreams int
	// evs/store alone: the storage service's word on each caller, which stands in for step 6; nil denies every open
	classifier StorageCallerClassifier
	// a program share host alone: whether this device still serves an active share naming the host at now, which
	// stands in for step 6's tls/ grants; nil for every other name
	programShareHeld func(now time.Time) bool

	stateLock sync.Mutex
	// ticket_id to its expiry in the service's milliseconds
	seenTicketIds map[Id]uint64
}

// The refusal for code.
func socketAdmissionRefusal(code protocol.StreamRejectCode) *socketAdmissionVerdict {
	return &socketAdmissionVerdict{code: code}
}

// Records a ticket_id until expireMillis, unless it was already seen: false then. Expired ids are dropped first, so
// the set holds only tickets that could still be presented.
func (self *socketAdmission) recordTicket(ticketId Id, expireMillis uint64, nowMillis uint64) bool {
	testHookBarrier("socket.admission.replay.before", self.listenId.String())
	defer testHookBarrier("socket.admission.replay.after", self.listenId.String())
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for seenTicketId, seenExpireMillis := range self.seenTicketIds {
		if seenExpireMillis <= nowMillis {
			delete(self.seenTicketIds, seenTicketId)
		}
	}
	if _, seen := self.seenTicketIds[ticketId]; seen {
		return false
	}
	self.seenTicketIds[ticketId] = expireMillis
	return true
}

// How many ticket ids the replay set holds now, for a test.
func (self *socketAdmission) seenCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.seenTicketIds)
}

// Whether a ticket names this listener's name: its edge name in the clear, or one of its token paths.
func (self *socketAdmission) namesThis(ticket *protocol.SocketTicket) bool {
	if !self.namespace.blinded() {
		return ticket.GetName() == self.name && len(ticket.GetNameToken()) == 0
	}
	if ticket.GetName() != "" {
		return false
	}
	for _, nameToken := range self.nameTokens() {
		if bytes.Equal(ticket.GetNameToken(), nameToken) {
			return true
		}
	}
	return false
}

// The verdict on one open. ctx bounds step 6's wait for the state.
func (self *socketAdmission) admit(ctx context.Context, request *socketAdmissionRequest, inputs *socketAdmissionInputs) *socketAdmissionVerdict {
	admission := inputs.admission
	if admission == nil || !admission.known {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
	}
	nowMillis := admission.serverNowMillis(self.clock.Now())

	// 1: the MAC under this listen's lease key, then the service's evidence
	ticket, err := AdmitSocketTicket(request.ticketBytes, inputs.listenTicketKeys, admission.ticketKeys, nowMillis)
	if err != nil {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
	}

	// 2: this client, this listen
	if !bytes.Equal(ticket.GetListenerClientId(), inputs.clientId.Bytes()) || !bytes.Equal(ticket.GetNetworkId(), self.networkId.Bytes()) ||
		!self.namesThis(ticket) {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
	}
	if !bytes.Equal(ticket.GetListenId(), self.listenId.Bytes()) {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_RETRY)
	}

	// 3: the dialer is the session's source; a sidecar passed Hello within the network, an edge names an edge name
	if !bytes.Equal(ticket.GetDialerClientId(), request.sourceId.Bytes()) {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
	}
	edgeTicket := admission.urnetworkEdge != nil && bytes.Equal(ticket.GetDialerNetworkId(), admission.urnetworkEdge.Bytes())
	edgeName := self.namespace == SocketNamespaceTls || self.namespace == SocketNamespaceSmtp
	switch {
	case self.namespace == SocketNamespacePlatform:
		if edgeTicket || request.peer != nil {
			return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
		}
	case edgeTicket:
		if !edgeName || !request.edge || request.peer != nil {
			return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
		}
	default:
		if edgeName || request.edge || request.peer == nil || !bytes.Equal(ticket.GetDialerNetworkId(), self.networkId.Bytes()) {
			return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
		}
	}
	// a restricted Hello (D-PROTO-25) reaches evs/store alone
	if request.peer != nil && request.peer.Restricted && self.namespace != SocketNamespaceStore {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_DENIED)
	}

	// 4: unexpired, and seen once
	if ticket.GetExpireTimeMillis() <= nowMillis {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
	}
	ticketId, err := IdFromBytes(ticket.GetTicketId())
	if err != nil || !self.recordTicket(ticketId, ticket.GetExpireTimeMillis(), nowMillis) {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_INVALID)
	}

	// 5: room, and §20's stop
	if !inputs.serving || self.maxStreams <= inputs.inflight {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_BUSY)
	}
	// a spent network still reaches its own store (§20.6; QD-1573): Find marks such a ticket direct-only, and the stop
	// holds back no evs/store stream here
	if admission.streamsStopped && self.namespace != SocketNamespacePlatform && self.namespace != SocketNamespaceStore {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_QUOTA)
	}
	if self.namespace == SocketNamespacePlatform {
		// 7 at once: a platform listener holds no config for step 6
		return &socketAdmissionVerdict{ticket: ticket}
	}

	if self.namespace == SocketNamespaceStore {
		// 6 on evs/store: the store's own word at its tip, no config and no grant
		switch err := self.storeCallerError(request); {
		case errors.Is(err, ErrStoragePeerUnknown):
			return socketAdmissionRefusal(protocol.StreamRejectCode_SR_RETRY)
		case err != nil:
			return socketAdmissionRefusal(protocol.StreamRejectCode_SR_DENIED)
		}
		return &socketAdmissionVerdict{ticket: ticket}
	}

	// 6: this device's own evaluation, at the ticket's position or later
	policy := inputs.policy
	if policy == nil {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_DENIED)
	}
	if policy.Position() < ticket.GetPolicyVersion() {
		waitCtx, cancel := context.WithCancel(ctx)
		stop := self.clock.AfterFunc(self.settings.ListenPositionWait, cancel)
		reached := policy.WaitPosition(waitCtx, ticket.GetPolicyVersion())
		stop()
		cancel()
		if !reached {
			return socketAdmissionRefusal(protocol.StreamRejectCode_SR_RETRY)
		}
	}
	if !self.allows(policy, request, inputs.sidecarId, [][]byte{ticket.GetNameToken()}) {
		return socketAdmissionRefusal(protocol.StreamRejectCode_SR_DENIED)
	}

	// 7: accept, the ticket kept as reach evidence
	return &socketAdmissionVerdict{ticket: ticket}
}

// Step 6's evaluation at now, which a stream's live check repeats as the state moves: the grant re-derived, never
// the ticket's. nameTokens are the token paths of this listener's one name that a grant may cover it by: the ticket's at
// an open, and a live stream's streamNameTokens; none is asked about for an edge name.
func (self *socketAdmission) allows(policy SocketPolicy, request *socketAdmissionRequest, sidecarId Id, nameTokens [][]byte) bool {
	allowed, _ := self.allowsUntil(policy, request, sidecarId, nameTokens)
	return allowed
}

// allows, and when the first grant that decided it ends by this device's own config, zero for one with no end: from
// then on only another grant allows the stream, so a live one is judged again there, whatever end its ticket names.
func (self *socketAdmission) allowsUntil(policy SocketPolicy, request *socketAdmissionRequest, sidecarId Id, nameTokens [][]byte) (bool, time.Time) {
	if self.namespace == SocketNamespaceStore {
		return self.storeCallerError(request) == nil, time.Time{}
	}
	if policy == nil {
		return false, time.Time{}
	}
	now := self.clock.Now()
	switch self.namespace {
	case SocketNamespaceTls:
		if self.programShareHeld != nil {
			// the member's active share naming the host stands in for the tls/ listen and publish grants
			return self.programShareHeld(now), time.Time{}
		}
		if self.name == SocketSystemPublishName {
			// the receiver's own smtp/25/mx listen stands in for the tls/ listen and publish grants
			return socketDecisionsUntil(socketSystemPublishDecision(policy, sidecarId, now))
		}
		listenerSubject := AclSidecarSubject(sidecarId)
		grants := socketGrantsAt(policy)
		listen := grants.MayListen(listenerSubject, AclSocketName{PublicName: self.name}, now)
		if !listen.Allowed {
			return false, time.Time{}
		}
		return socketDecisionsUntil(listen, grants.MayPublish(listenerSubject, socketTlsHost(self.name), now))
	case SocketNamespaceSmtp:
		return socketDecisionsUntil(policy.MayListen(AclSidecarSubject(sidecarId), AclSocketName{PublicName: self.name}, now))
	}
	if request.peer == nil {
		return false, time.Time{}
	}
	for _, nameToken := range nameTokens {
		decision := policy.AllowInbound(&AclInbound{
			Source:     AclSidecarSubject(request.peer.SidecarId),
			SocketName: self.name,
			NameToken:  nameToken,
		}, now)
		if decision.Allowed {
			return socketDecisionsUntil(decision)
		}
	}
	return false, time.Time{}
}

// Whether every decision allows, and the soonest end of the rules they stand on and of their subjects' own admissions, as an
// ephemeral agent's: zero where none ends.
func socketDecisionsUntil(decisions ...AclDecision) (bool, time.Time) {
	endMillis := int64(0)
	for _, decision := range decisions {
		if !decision.Allowed {
			return false, time.Time{}
		}
		for _, expireMillis := range [...]int64{decision.Rule.GetExpires(), decision.SubjectExpires} {
			if 0 < expireMillis && (endMillis == 0 || expireMillis < endMillis) {
				endMillis = expireMillis
			}
		}
	}
	if endMillis == 0 {
		return true, time.Time{}
	}
	return true, time.UnixMilli(endMillis)
}

// The store's decision on the caller verified by this stream's Hello.
func (self *socketAdmission) storeCallerError(request *socketAdmissionRequest) error {
	if self.classifier == nil || request == nil || request.peer == nil || len(request.peer.IdentityPublicKey) == 0 {
		return ErrStoragePeerRefused
	}
	return self.classifier(self.networkId, request.sourceId, request.peer.SidecarId, request.peer.IdentityPublicKey)
}

// Whether this device's own config, policy, holds sidecarId's smtp/25/mx listen grant at now: what stands in for the
// system publish's tls/ listen and publish grants on the listener (§9.10, §13.9), so the grant's expiry or revocation
// ends the publish.
func socketSystemPublishHeld(policy SocketPolicy, sidecarId Id, now time.Time) bool {
	return policy != nil && socketSystemPublishDecision(policy, sidecarId, now).Allowed
}

// socketSystemPublishHeld's decision on a policy that stands.
func socketSystemPublishDecision(policy SocketPolicy, sidecarId Id, now time.Time) AclDecision {
	return policy.MayListen(AclSidecarSubject(sidecarId), AclSocketName{PublicName: SocketSystemPublishListenName}, now)
}

// The listener's registration of the system publish (SOCK-M8-01): what Listen asks in place of §5.4's gate, since the
// publish takes no tls/ grant or approval of its own, its receiver's approved smtp/25/mx listen grant standing in, whose
// I-8 approval it rides (§9.10, §15.5). The name serves app mode http alone (§13.9); this device's own config must hold
// the grant for its sidecar; and before generation or policy is there the listen is unavailable. nil passes.
func socketSystemPublishListenable(generation *socketGeneration, policy SocketPolicy, args *socketRegistrationArgs, now time.Time) error {
	if args.AppMode != socketListenDefaultTlsAppMode {
		return fmt.Errorf("%w: the system publish serves app mode http", errSocketRegistrationInvalid)
	}
	if generation == nil || generation.identity == nil || policy == nil {
		return &SocketCodeError{Err: ErrSocketUnavailable}
	}
	if !socketSystemPublishHeld(policy, generation.identity.SidecarId, now) {
		// no approval is filed: the publish is a receiver's, and this device holds no receiver's grant
		return &SocketCodeError{Err: ErrSocketDenied}
	}
	return nil
}

// Whether host, a tls/ name's host segment, is reserved to the share hosts' system publish: a first label beginning
// programs-, well formed or not, so no ordinary listen takes one.
func socketProgramShareHostReserved(host string) bool {
	return ProgramShareLabelReserved(host)
}

// Whether name is a share host's system publish: tls/443/programs-<h>, or tls/443/programs-<h>.<scope> for a member
// holding a member scope (QD-1517), <h> lowercase unpadded base32 (QD-1514) and the scope one label.
func socketProgramShareName(name string) bool {
	canonical, namespace, err := ParseSocketName(name)
	if err != nil || namespace != SocketNamespaceTls || canonical != name {
		return false
	}
	segments, err := socketSegments(name)
	if err != nil || len(segments) != 3 || segments[1] != "443" {
		return false
	}
	_, _, ok := ParseProgramShareHost(segments[2])
	return ok
}

// What a share host's registration and its admission ask in place of a tls/ grant: the share server's word.
type socketProgramShareListen struct {
	// Whether this device serves an active share naming the host at now, under a programs.share that is not off.
	held func(now time.Time) bool
	// What the host was made from, which the registration's claim says while it stands (program_share_claim.go). Nil for an
	// assistants' address.
	origin *ProgramShareHostOrigin
}

// The host a tls/<port>/<host> name publishes: its last segment, as §13.9's dns:<host> names it.
func socketTlsHost(name string) string {
	segments, err := socketSegments(name)
	if err != nil || len(segments) != 3 {
		return ""
	}
	return segments[2]
}

// A new admission for one listen.
func newSocketAdmission(settings *SidecarSocketSettings, clock Clock, networkId Id, listenId Id, namespace SocketNamespace, name string, nameTokens func() [][]byte, maxStreams int) *socketAdmission {
	return &socketAdmission{
		settings:      settings,
		clock:         clock,
		networkId:     networkId,
		listenId:      listenId,
		namespace:     namespace,
		name:          name,
		nameTokens:    nameTokens,
		maxStreams:    maxStreams,
		seenTicketIds: map[Id]uint64{},
	}
}

// The service's milliseconds a ticket's grant ends at as this device's time: the expiry less the service's offset.
func socketGrantEndTime(admission *socketAdmissionState, grantExpireMillis uint64) time.Time {
	return time.UnixMilli(int64(grantExpireMillis) - admission.serverTimeOffsetMillis)
}
