//go:build !sidecar_http && !ios_extension

// §9.6's dialer (R-SOCK-2, R-SOCK-4, R-SOCK-5, D-SOCK-1, D-SOCK-6, D-SOCK-8, D-SOCK-14): Sidecar.Dial resolves an
// address, Finds, checks each ticket's listener itself, and opens a §6 stream to it, retrying as §9.6 orders.
//
// Resolution (D-SOCK-1, D-DNS-2). An address with no <net> is this sidecar's network. A <net> resolves through §12's
// label table and never as a legacy name, since a Dial is no interactive input, and must be this sidecar's own
// network: other networks are reached by IP (§6.4). The namespace decides the rest. An application name goes to the
// service only as its token path under the newest K_sock (D-SOCK-13). tls/ and smtp/ are an edge's to dial (§9.4's
// table, SOCK-M5-13), share/ is `ur share get`'s alone (SOCK-M5-15), and a reserved name has no owner, so each is
// refused here. A ur/ name resolves to urnetwork-edge, as the registrar's newest answer named it, and is dialed with no
// Hello, claim or listen grant (SOCK.md reading 7, SOCK-M9-01): a platform listener holds no identity key and §8 does
// not govern it, so the dialer holds instead to the ticket's own signature under the service's keys, its group in
// urnetwork-edge and this client as its dialer, and opens an edge stream (C9) to the name itself, ur/<service>.
//
// Service for a ur/ stream (§6.10.1 item 2 and §13.6 as QD-849 reads them). A ur/ stream reverses a tls/ or smtp/
// one: the sidecar dials, so the edge's replies (StreamAccept, §14's SmtpPreambleResult, the MX's TLS bytes,
// SmtpOutcome) need contracts under this sidecar's Service key, which a sidecar that only sends mail holds for no
// registration. So each ur/ ticket's open holds Service on its dispatcher (Subprotocol.HoldProvideMode), from just
// before the open until the open fails or its stream ends at §6: both directions closed, or a reset from either end.
// This end's Close alone ends nothing, since the edge's own StreamClose is still to come and needs its contract too.
// The dispatcher counts the holds, a tls/ or smtp/ listener's among them (SocketListener.holdService), so overlapping
// streams share one provide frame at the first hold and one at the last release, and Service goes only when the last
// stream and the last lease have. A ticket that fails its checks holds nothing, and a hold the dispatcher refuses
// refuses the ticket. The hold admits nothing: what a Service source may send a sidecar is the inline handler's rule
// (stream_edge.go), and an edge's open reaches only a listener this sidecar has.
//
// Before OPEN (owner decision 3, I-5). A ticket names its listener's client; the dialer runs §6.4's Hello with it and
// checks the ticket's claim, a §6 Signed of purpose socket-registration, under the identity key that Hello verified,
// so a claim the listener's sidecar did not sign is never opened, and that the claim names the dialed network and
// name, the ticket's listen and, when the Dial asks one, the protocol. The listener's sidecar must then hold a listen
// grant on the name in this device's own evaluation of its config. `ur share get` dials a share/ name holding the
// link's sidecar_id (dialShare), and a listener whose verified Hello names another sidecar is refused here (§9.9). The ticket's own signature is the listener's to
// check (admission step 1); the dialer reads its fields only to know whom to open to, and a forged one fails the claim
// check against the client it names. Any failure here is the ticket's, reported as refused.
//
// evs/store (§9.9, §11.13.1's socket row; D-SOCK-17, D-EVS-74). Sidecar.DialStoreHolder (storage_dial.go) dials the
// store socket in this sidecar's own network for one holder: its Find names the holder's sidecar_id, and before OPEN
// the dialer holds the verified Hello to that sidecar, the claim to evs/store under its key with the protocol
// evs-store, and the claim's mark and store_genesis to the ones the dial expects. No listen grant is asked: evs/store
// takes none on any tier. The open carries the stream's StoreOpen header as its early data (§9.9's header row), and is
// marked restricted, a pre-admission target, so a holder whose admission this device's state does not yet hold, or
// that holds this device unadmitted, still reaches it (D-PROTO-25). Dial and every other entry refuse the name. A
// spent network's Find marks its ticket direct-only (§20.6; storage-plan-spent-direct-path, QD-1573): its holder is
// reached on a direct path alone, and its dialer refuses a relayed one. A sidecar pair is relay-only until P2P is
// tested (FS-126; rpc_subprotocol.go's peerLaneOpts), so no stream here can be held to a direct path: the ticket is
// refused before its Hello, whose bytes a relay would carry too, and the Dial ends at once with quota, since every
// Find marks the network's tickets alike until a grant reopens it.
//
// Sidecar.DialPinned is pairing's reach (storage-pair-route; §7.9's pair row): a blinded name dialed to one pinned
// sidecar, whose verified Hello must name it, with no listen grant asked, since an island's pairing gives its paired
// device no config to read it from. The two islands' K_socks differ, so the name's token path is the one the paired
// device's reach answer gives, asked at each dial (pairedTokenPath; §9.9's Pairing), never one of this island's own
// key. dialShare goes the same way where the link's sharer is a device this island is paired with. It lives here so the
// dialer has one owner.
//
// Each attempt waits AcceptTimeout (5 s). retry, busy and timeouts try the next ticket; denied stops at once; quota
// waits retry_after_ms, at most DialQuotaMaxWait, then tries the next; invalid refetches once; a code of 0 or past
// §6.7's five reads as invalid. When every ticket has failed, the next Find carries them, at most DialFindCount Finds in
// all, with a jittered backoff after a busy one. A Find's own refusal other than busy ends the Dial with it. The error
// that ends a Dial is §9.9's, in §9.6's step order: a Find's refusal as it came, else quota, then busy, then no listener.
//
// socketDialer is the logic, on two seams a test scripts: socketStreamOpener, §6's dispatcher, and socketFindClient's
// send. Nothing here logs a name (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §9.9's dial settings. A zero AcceptTimeout takes SidecarSocketSettings.DialAcceptTimeout, 5 s.
type SocketDialSettings struct {
	// §9.7's filter: "" and 0 ask nothing, and no ALPN ids match every listener. The service applies them, and a claim
	// of another protocol fails the dialer's own check too.
	Protocol   string
	MinVersion int
	Alpn       []string
	// §9.7's affinity key: tlsedge's keyed hash of a visitor's /24 or /48. A sidecar has none to send.
	AffinityKey []byte
	// How long each ticket's open waits for its listener's accept, Hello included.
	AcceptTimeout time.Duration
	// The Go app that dials an application name, which the listener's side is told (socket_go_app.go); nil for none.
	GoApp *SocketGoApp
}

// What a dialer opens streams through: §6's dispatcher (subprotocolSocketOpener), or a test's pipe.
type socketStreamOpener interface {
	// Runs §6.4's Hello with clientId if none stands, and answers the identity it verified.
	verify(ctx context.Context, clientId Id) (*SubprotocolPeerIdentity, error)
	// StreamOpen to clientId: its stream once accepted, a *StreamRejectError once rejected, or the open's failure.
	open(ctx context.Context, clientId Id, request *StreamOpenRequest) (socketStream, error)
	// Holds Service on the dispatcher until release is called, counted with every other hold there, so an edge's
	// replies on a ur/ stream get their contracts (QD-849). An error is a dispatcher that holds nothing more.
	holdService() (release func(), err error)
}

// socketStreamOpener over one generation's dispatcher.
type subprotocolSocketOpener struct {
	subprotocol *Subprotocol
}

// See socketStreamOpener.
func (self *subprotocolSocketOpener) verify(ctx context.Context, clientId Id) (*SubprotocolPeerIdentity, error) {
	if err := self.subprotocol.ensurePeerVerified(ctx, connect.Id(clientId)); err != nil {
		return nil, err
	}
	identity, _, ok := self.subprotocol.peerVerifiedIdentity(connect.Id(clientId))
	if !ok {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAUTHENTICATED}
	}
	return identity, nil
}

// See socketStreamOpener.
func (self *subprotocolSocketOpener) open(ctx context.Context, clientId Id, request *StreamOpenRequest) (socketStream, error) {
	stream, err := self.subprotocol.OpenStream(ctx, clientId, request)
	if err != nil {
		return nil, err
	}
	return newSubprotocolSocketStream(stream), nil
}

// See socketStreamOpener.
func (self *subprotocolSocketOpener) holdService() (release func(), err error) {
	return self.subprotocol.HoldProvideMode(connectprotocol.ProvideMode_Service)
}

// A stream that reports its own end at §6, as a dispatcher's does (stream_socket.go): what a ur/ stream's Service
// hold waits on (QD-849), since the edge's last frames, its StreamClose among them, come after this end's Close.
type socketEndingStream interface {
	socketStream
	// Returns once the stream has ended: both directions closed and the peer's read through or dropped, or a reset
	// from either end, as its dispatcher's own end is.
	waitEnded()
}

// What one Dial dials: the network, the name in its forms, and the stream target both ends name.
type socketDialTarget struct {
	networkId Id
	namespace SocketNamespace
	name      string
	// the token path of a blinded name; nil for an edge name
	nameToken []byte
	// <label>:<name>, StreamOpen.target (plan reading 12)
	streamTarget string
}

// Everything one Dial reads, fixed when it starts.
type socketDialer struct {
	settings *SidecarSocketSettings
	clock    Clock
	random   func() float64
	// this sidecar's network and the Required session's source every ticket must name (D-SOCK-12)
	networkId Id
	clientId  Id
	labels    *SocketNetworkLabels
	ring      *SocketKeyRing
	// the urnetwork-edge network, as the registrar's newest answer named it; nil before any
	urnetworkEdge *Id
	// the registrar's newest answer for admission: the service's ticket keys and clock, which a ur/ ticket is held to
	admission *socketAdmissionState
	// One authenticated metadata refresh per Dial if Find has already rotated to a newer key.
	refreshAdmission func(context.Context, *socketAdmissionState) (*socketAdmissionState, error)
	find             *socketFindClient
	opener           socketStreamOpener
	policy           SocketPolicy
	// this device judges its own dial on an application name before any Find (socket_own_policy.go), as sidecarId
	ownPolicy bool
	sidecarId Id
	// ur share get's: the sidecar whose listener alone this Dial opens to, nil for any (§9.9)
	listenerSidecarId *Id
	// DialPinned's, and a paired sharer's: no listen grant is asked of the pinned listener
	skipListenGrant bool
	// the name's token path as a paired device's reach answer gave it, nil to blind the name under ring
	pairedToken []byte
	// DialStoreHolder's: the holder whose evs/store alone this Dial opens to, nil for any other dial
	storeHolder *StorageHolder
	// DialStoreHolder's: the StoreOpen header its OPEN carries as early data (storeOpenEarlyData)
	storeOpen []byte
	// whether this device has no connection to the platform now, nil for a dialer that does not know
	offline func() bool
}

// How one ticket ended.
type socketAttemptKind int

const (
	socketAttemptAccepted socketAttemptKind = iota + 1
	// the ticket failed before any answer, or the listener answered retry: the next ticket
	socketAttemptRefused
	// no answer within AcceptTimeout: the next ticket
	socketAttemptTimeout
	socketAttemptBusy
	socketAttemptDenied
	socketAttemptQuota
	socketAttemptInvalid
	// a spent network's direct-only evs/store ticket, which no relayed path may carry (QD-1573): the Dial ends
	socketAttemptSpent
)

// One ticket's attempt.
type socketAttempt struct {
	kind       socketAttemptKind
	conn       *SocketConn
	retryAfter time.Duration
	// why a ticket came to nothing, for the log (SocketCodeError.Cause)
	cause error
}

// The Dial's target for address: see the file header's resolution. allowShare lets share/ through, for `ur share get`.
func (self *socketDialer) resolve(address *SocketAddress, allowShare bool) (*socketDialTarget, error) {
	name, namespace, err := ParseSocketName(address.Name)
	if err != nil {
		return nil, err
	}
	switch namespace {
	case SocketNamespaceApplication:
	case SocketNamespaceShare:
		if !allowShare {
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
	case SocketNamespacePlatform:
		// ur/ names are urnetwork-edge's, and carry no <net> of their own
		if address.NetworkLabel != "" {
			return nil, errInvalidSocketAddress
		}
		if self.urnetworkEdge == nil {
			return nil, &SocketCodeError{Err: ErrSocketUnavailable}
		}
		return &socketDialTarget{
			networkId:    *self.urnetworkEdge,
			namespace:    namespace,
			name:         name,
			streamTarget: name,
		}, nil
	default:
		// tls/ and smtp/ are an edge's, and a reserved name has no owner
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	if self.labels == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	if address.NetworkLabel != "" && address.NetworkLabel != self.labels.Label {
		if self.labels.Resolver == nil {
			return nil, &SocketCodeError{Err: ErrSocketUnavailable}
		}
		networkId, _, err := self.labels.Resolver.ResolveNetworkLabel(self.labels.Root, address.NetworkLabel, false)
		if err != nil {
			return nil, &SocketCodeError{Err: ErrSocketNoListener}
		}
		// another network is reached by IP, never by a socket dial (§6.4)
		if networkId != self.networkId {
			return nil, &SocketCodeError{Err: ErrSocketDenied}
		}
	}
	nameToken := self.pairedToken
	if nameToken == nil {
		if self.ring == nil {
			return nil, &SocketCodeError{Err: ErrSocketUnavailable}
		}
		if nameToken, err = self.ring.Current().TokenPath(name); err != nil {
			return nil, err
		}
	}
	return &socketDialTarget{
		networkId:    self.networkId,
		namespace:    namespace,
		name:         name,
		nameToken:    nameToken,
		streamTarget: self.labels.Label + ":" + name,
	}, nil
}

// The ticket in a Find's answer, its fields as the service wrote them, unverified (see the file header).
func parseSocketFindTicket(ticketBytes []byte) (*protocol.SocketTicket, error) {
	if signedSocketTicketMaxByteCount < len(ticketBytes) {
		return nil, ErrSocketTicketMalformed
	}
	signedTicket := &protocol.SignedSocketTicket{}
	if err := proto.Unmarshal(ticketBytes, signedTicket); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSocketTicketMalformed, err)
	}
	ticket := &protocol.SocketTicket{}
	if err := proto.Unmarshal(signedTicket.GetTicket(), ticket); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSocketTicketMalformed, err)
	}
	if err := checkSocketTicket(ticket); err != nil {
		return nil, err
	}
	return ticket, nil
}

// Whether claimBytes is the listener's own claim, under identity's key, over what this dial dialed and the ticket's
// listen (§9.6's dialer check): protocol is the one the Dial asks, "" for any.
func checkSocketClaim(claimBytes []byte, identity *SubprotocolPeerIdentity, target *socketDialTarget, ticket *protocol.SocketTicket, protocolName string) error {
	errClaim := errors.New("socket claim refused")
	if identity == nil || len(identity.IdentityPublicKey) == 0 {
		return errClaim
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(claimBytes, signed); err != nil {
		return errClaim
	}
	err := bridge.VerifySigned(signed, SocketRegistrationPurpose, bridge.SignedType_SIGNED_SOCKET_REGISTRATION, bridge.SignedKeyAlgSigning, identity.IdentityPublicKey)
	if err != nil {
		return errClaim
	}
	claim := &protocol.SocketRegistrationClaim{}
	if err := proto.Unmarshal(signed.GetBody(), claim); err != nil {
		return errClaim
	}
	switch {
	case !bytes.Equal(claim.GetNetworkId(), target.networkId.Bytes()),
		!bytes.Equal(claim.GetListenId(), ticket.GetListenId()),
		protocolName != "" && claim.GetProtocol() != protocolName:
		return errClaim
	case target.nameToken != nil:
		if claim.GetName() != "" || !bytes.Equal(claim.GetNameToken(), target.nameToken) {
			return errClaim
		}
	default:
		if len(claim.GetNameToken()) != 0 || claim.GetName() != target.name {
			return errClaim
		}
	}
	return nil
}

// A context that ends when ctx does or timeout passes on this dialer's clock, and the call that ends it.
func (self *socketDialer) attemptContext(ctx context.Context, timeout time.Duration) (context.Context, func()) {
	attemptCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(timeout, cancel)
	return attemptCtx, func() {
		stop()
		cancel()
	}
}

// Waits wait on this dialer's clock, or until ctx ends: false then.
func (self *socketDialer) wait(ctx context.Context, wait time.Duration) bool {
	if wait <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case <-self.clock.After(wait):
		return true
	}
}

// One ticket: the checks before OPEN, then the open, within acceptTimeout.
func (self *socketDialer) attempt(ctx context.Context, target *socketDialTarget, findTicket *SocketFindTicket, settings *SocketDialSettings, acceptTimeout time.Duration) *socketAttempt {
	if target.namespace == SocketNamespacePlatform {
		return self.attemptPlatform(ctx, target, findTicket, acceptTimeout)
	}
	if target.namespace == SocketNamespaceStore {
		return self.attemptStore(ctx, target, findTicket, acceptTimeout)
	}
	ticket, err := parseSocketFindTicket(findTicket.Ticket)
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	// the ticket must be for what was dialed, and name this client as its dialer (D-SOCK-12)
	if !bytes.Equal(ticket.GetNetworkId(), target.networkId.Bytes()) || !bytes.Equal(ticket.GetDialerClientId(), self.clientId.Bytes()) ||
		!bytes.Equal(ticket.GetNameToken(), target.nameToken) || ticket.GetName() != "" {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	listenerClientId, err := IdFromBytes(ticket.GetListenerClientId())
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}

	attemptCtx, done := self.attemptContext(ctx, acceptTimeout)
	defer done()
	timedOut := func() bool {
		return attemptCtx.Err() != nil && ctx.Err() == nil
	}

	identity, err := self.opener.verify(attemptCtx, listenerClientId)
	if err != nil {
		if timedOut() {
			return &socketAttempt{kind: socketAttemptTimeout}
		}
		return &socketAttempt{kind: socketAttemptRefused}
	}
	// a share's getter opens only to the sharer the link names, whose Hello verified (§9.9)
	if self.listenerSidecarId != nil && identity.SidecarId != *self.listenerSidecarId {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	if err := checkSocketClaim(findTicket.Claim, identity, target, ticket, settings.Protocol); err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	// the listener's listen grant, in this device's own config (owner decision 3); a pinned reach asks none
	if !self.skipListenGrant {
		if self.policy == nil {
			return &socketAttempt{kind: socketAttemptRefused}
		}
		listenDecision := self.policy.MayListen(AclSidecarSubject(identity.SidecarId), AclSocketName{NameToken: target.nameToken}, self.clock.Now())
		if !listenDecision.Allowed {
			return &socketAttempt{kind: socketAttemptRefused}
		}
	}

	metadata, err := settings.GoApp.metadata()
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	stream, err := self.opener.open(attemptCtx, listenerClientId, &StreamOpenRequest{
		Target:   target.streamTarget,
		Metadata: metadata,
		Ticket:   findTicket.Ticket,
	})
	return self.openAttempt(ctx, attemptCtx, stream, err, target, listenerClientId, ticket)
}

// One ticket of evs/store: see the file header's evs/store paragraph. Every check before OPEN is the ticket's, refused.
func (self *socketDialer) attemptStore(ctx context.Context, target *socketDialTarget, findTicket *SocketFindTicket, acceptTimeout time.Duration) *socketAttempt {
	holder := self.storeHolder
	if holder == nil || len(self.storeOpen) == 0 {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	ticket, err := parseSocketFindTicket(findTicket.Ticket)
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	if !bytes.Equal(ticket.GetNetworkId(), target.networkId.Bytes()) || !bytes.Equal(ticket.GetDialerClientId(), self.clientId.Bytes()) ||
		ticket.GetName() != SocketStoreName || len(ticket.GetNameToken()) != 0 {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	// a spent network's ticket goes on a direct path alone, and no stream here is held to one (see the file header):
	// refused before the Hello, so no byte leaves for it
	if ticket.GetDirectOnly() {
		return &socketAttempt{kind: socketAttemptSpent}
	}
	listenerClientId, err := IdFromBytes(ticket.GetListenerClientId())
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	attemptCtx, done := self.attemptContext(ctx, acceptTimeout)
	defer done()
	identity, err := self.opener.verify(attemptCtx, listenerClientId)
	if err != nil {
		if attemptCtx.Err() != nil && ctx.Err() == nil {
			return &socketAttempt{kind: socketAttemptTimeout, cause: err}
		}
		return &socketAttempt{kind: socketAttemptRefused, cause: err}
	}
	// the holder the dial names, and its claim to the store the dial expects
	if identity.SidecarId != holder.SidecarId {
		return &socketAttempt{kind: socketAttemptRefused, cause: errors.New("the ticket names another device than the holder")}
	}
	if err := checkSocketClaim(findTicket.Claim, identity, target, ticket, SocketStoreProtocol); err != nil {
		return &socketAttempt{kind: socketAttemptRefused, cause: err}
	}
	if err := checkSocketStoreClaim(findTicket.Claim, holder); err != nil {
		return &socketAttempt{kind: socketAttemptRefused, cause: err}
	}
	// no listen grant: evs/store takes none on any tier (D-SOCK-17); the StoreOpen header rides the OPEN (§9.9). A
	// holder that restarted lost the stream, whose requests and hints the link sends again on a new one
	stream, err := self.opener.open(attemptCtx, listenerClientId, &StreamOpenRequest{
		Target:          target.streamTarget,
		Ticket:          findTicket.Ticket,
		EarlyData:       bytes.Clone(self.storeOpen),
		Restricted:      true,
		EndsWithSession: true,
	})
	return self.openAttempt(ctx, attemptCtx, stream, err, target, listenerClientId, ticket)
}

// The store socket's target in this sidecar's own network.
func (self *socketDialer) storeTarget() (*socketDialTarget, error) {
	if self.labels == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	return &socketDialTarget{
		networkId:    self.networkId,
		namespace:    SocketNamespaceStore,
		name:         SocketStoreName,
		streamTarget: self.labels.Label + ":" + SocketStoreName,
	}, nil
}

// One ticket of a ur/ name (D-SOCK-11): see the file header. Any check that fails is the ticket's, refused before the
// open, so a ticket naming a listener outside urnetwork-edge is never opened and holds nothing. A ticket that passes
// holds Service from before its open until its stream has ended, or until the open fails (QD-849).
func (self *socketDialer) attemptPlatform(ctx context.Context, target *socketDialTarget, findTicket *SocketFindTicket, acceptTimeout time.Duration) *socketAttempt {
	admission := self.admission
	if admission == nil || !admission.known || admission.urnetworkEdge == nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	ticket, err := VerifySocketTicket(findTicket.Ticket, admission.ticketKeys, admission.serverNowMillis(self.clock.Now()))
	if self.refreshAdmission != nil && (errors.Is(err, ErrSocketTicketKeyUnknown) || errors.Is(err, ErrSocketTicketKeyExpired)) {
		refresh := self.refreshAdmission
		self.refreshAdmission = nil
		admission, err = refresh(ctx, admission)
		if err != nil {
			return &socketAttempt{kind: socketAttemptRefused}
		}
		self.admission = admission
		ticket, err = VerifySocketTicket(findTicket.Ticket, admission.ticketKeys, admission.serverNowMillis(self.clock.Now()))
	}
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	if !bytes.Equal(ticket.GetNetworkId(), admission.urnetworkEdge.Bytes()) || !bytes.Equal(ticket.GetNetworkId(), target.networkId.Bytes()) ||
		!bytes.Equal(ticket.GetDialerClientId(), self.clientId.Bytes()) || ticket.GetName() != target.name || len(ticket.GetNameToken()) != 0 {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	listenerClientId, err := IdFromBytes(ticket.GetListenerClientId())
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	// held before the open leaves, so the edge's first reply, its StreamAccept, already finds the key; without it
	// no reply could come, so a dispatcher that refuses the hold refuses the ticket
	release, err := self.opener.holdService()
	if err != nil {
		return &socketAttempt{kind: socketAttemptRefused}
	}
	attemptCtx, done := self.attemptContext(ctx, acceptTimeout)
	defer done()
	stream, err := self.opener.open(attemptCtx, listenerClientId, &StreamOpenRequest{
		Target: target.streamTarget,
		Ticket: findTicket.Ticket,
		Edge:   true,
	})
	if err != nil {
		release()
		return self.openAttempt(ctx, attemptCtx, nil, err, target, listenerClientId, ticket)
	}
	ending, ok := stream.(socketEndingStream)
	if !ok {
		// a stream whose end nothing reports would hold Service for good, so it is reset and its ticket refused
		stream.Reset(protocol.StreamResetCode_RST_CANCELLED)
		release()
		return &socketAttempt{kind: socketAttemptRefused}
	}
	// the hold is the stream's from here: it goes when the stream has ended, which its dispatcher's end brings too
	go func() {
		ending.waitEnded()
		release()
	}()
	return self.openAttempt(ctx, attemptCtx, stream, nil, target, listenerClientId, ticket)
}

// What one open came to: the accepted stream as a conn, the listener's refusal, or a timeout once attemptCtx ended
// while ctx had not.
func (self *socketDialer) openAttempt(ctx context.Context, attemptCtx context.Context, stream socketStream, err error, target *socketDialTarget, listenerClientId Id, ticket *protocol.SocketTicket) *socketAttempt {
	timedOut := func() bool {
		return attemptCtx.Err() != nil && ctx.Err() == nil
	}
	if err == nil {
		localAddr := &SocketAddr{NetworkId: connect.Id(self.networkId), ClientId: connect.Id(self.clientId)}
		remoteAddr := &SocketAddr{NetworkId: connect.Id(target.networkId), ClientId: connect.Id(listenerClientId)}
		return &socketAttempt{kind: socketAttemptAccepted, conn: newSocketConn(stream, localAddr, remoteAddr, ticket, nil)}
	}
	var rejectErr *StreamRejectError
	if errors.As(err, &rejectErr) {
		switch SocketRejectCode(uint32(rejectErr.Code)) {
		case protocol.StreamRejectCode_SR_RETRY:
			return &socketAttempt{kind: socketAttemptRefused, cause: err}
		case protocol.StreamRejectCode_SR_BUSY:
			return &socketAttempt{kind: socketAttemptBusy, retryAfter: rejectErr.RetryAfter}
		case protocol.StreamRejectCode_SR_DENIED:
			return &socketAttempt{kind: socketAttemptDenied}
		case protocol.StreamRejectCode_SR_QUOTA:
			return &socketAttempt{kind: socketAttemptQuota, retryAfter: rejectErr.RetryAfter}
		}
		return &socketAttempt{kind: socketAttemptInvalid, cause: err}
	}
	if timedOut() {
		return &socketAttempt{kind: socketAttemptTimeout, cause: err}
	}
	// the open failed below the listener: its dispatcher's error, which the next ticket may not share
	return &socketAttempt{kind: socketAttemptRefused, cause: err}
}

// The busy backoff before Find number findIndex, the first being 0, after busyCount busy Finds: DialBusyBackoff
// doubling, at most DialBusyBackoffMax, drawn within ±Jitter, and never below the service's own wait.
func (self *socketDialer) busyBackoff(busyCount int, retryAfter time.Duration) time.Duration {
	backoff := self.settings.DialBusyBackoff
	for range busyCount - 1 {
		backoff *= 2
		if self.settings.DialBusyBackoffMax <= backoff {
			backoff = self.settings.DialBusyBackoffMax
			break
		}
	}
	jittered := time.Duration(float64(backoff) * (1 + self.settings.Jitter*(2*self.random()-1)))
	return max(jittered, retryAfter)
}

// One Dial: Finds and tickets, as the file header orders them.
func (self *socketDialer) dial(ctx context.Context, address *SocketAddress, settings *SocketDialSettings, allowShare bool) (*SocketConn, error) {
	if err := self.settings.Names.checkDial(address); err != nil {
		return nil, err
	}
	if settings == nil {
		settings = &SocketDialSettings{}
	}
	acceptTimeout := settings.AcceptTimeout
	if acceptTimeout <= 0 {
		acceptTimeout = self.settings.DialAcceptTimeout
	}
	var target *socketDialTarget
	var err error
	if self.storeHolder != nil {
		target, err = self.storeTarget()
	} else {
		target, err = self.resolve(address, allowShare)
	}
	if err != nil {
		return nil, err
	}
	if self.ownPolicyDenies(target) {
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	args := &SocketFindArgs{
		NameToken:   target.nameToken,
		NetworkId:   (*connect.Id)(&target.networkId),
		Protocol:    settings.Protocol,
		MinVersion:  settings.MinVersion,
		Alpn:        settings.Alpn,
		AffinityKey: settings.AffinityKey,
	}
	if target.nameToken == nil {
		// a ur/ name goes in the clear (D-SOCK-13), and evs/store
		args.Name = target.name
	}
	if self.storeHolder != nil {
		// the service picks the holder's listener alone (§9.6, D-SOCK-17)
		holder := connect.Id(self.storeHolder.SidecarId)
		args.Holder = &holder
	}

	failedTickets := []*SocketFailedTicket{}
	refetched := false
	busyCount := 0
	busyRetryAfter := time.Duration(0)
	// the strongest listener answer so far, in §9.6's step order: quota, then busy, then nothing better
	var listenerErr *SocketCodeError
	rank := func(codeErr *SocketCodeError) int {
		switch {
		case errors.Is(codeErr.Err, ErrSocketQuota):
			return 3
		case errors.Is(codeErr.Err, ErrSocketBusy):
			return 2
		}
		return 1
	}
	note := func(codeErr *SocketCodeError) {
		if listenerErr == nil || rank(listenerErr) < rank(codeErr) {
			listenerErr = codeErr
		}
	}
	for findIndex := 0; findIndex < self.settings.DialFindCount; findIndex += 1 {
		if 0 < busyCount && 0 < findIndex {
			if !self.wait(ctx, self.busyBackoff(busyCount, busyRetryAfter)) {
				return nil, &SocketCodeError{Err: ErrSocketUnavailable}
			}
		}
		args.FailedTickets = failedTickets
		answer, err := self.find.find(ctx, args)
		if err != nil {
			var codeErr *SocketCodeError
			if errors.As(err, &codeErr) && errors.Is(codeErr.Err, ErrSocketBusy) {
				busyCount += 1
				busyRetryAfter = codeErr.RetryAfter
				note(codeErr)
				continue
			}
			return nil, err
		}
		busyRetryAfter = 0
		busyThisFind := false
		refetch := false
		failedTickets = []*SocketFailedTicket{}
		for _, findTicket := range answer.tickets {
			attempt := self.attempt(ctx, target, findTicket, settings, acceptTimeout)
			if ctx.Err() != nil {
				if attempt.conn != nil {
					// accepted as the Dial ended: no one takes the conn, so its stream, and what it holds, end here
					attempt.conn.Abort()
				}
				return nil, &SocketCodeError{Err: ErrSocketUnavailable}
			}
			reason := SocketFailedReasonRefused
			switch attempt.kind {
			case socketAttemptAccepted:
				return attempt.conn, nil
			case socketAttemptDenied:
				return nil, &SocketCodeError{Err: ErrSocketDenied}
			case socketAttemptSpent:
				// every Find marks the network's tickets alike until a grant reopens it (§20.6), so none is asked again
				return nil, &SocketCodeError{Err: ErrSocketQuota}
			case socketAttemptTimeout:
				if self.offline != nil && self.offline() {
					// no other ticket's listener is reached either, and the listeners are not at fault
					return nil, &SocketCodeError{Err: ErrSocketOffline}
				}
				reason = SocketFailedReasonTimeout
				note(&SocketCodeError{Err: ErrSocketNoListener, Cause: attempt.cause})
			case socketAttemptBusy:
				busyThisFind = true
				busyRetryAfter = max(busyRetryAfter, attempt.retryAfter)
				note(&SocketCodeError{Err: ErrSocketBusy, RetryAfter: attempt.retryAfter})
			case socketAttemptQuota:
				note(&SocketCodeError{Err: ErrSocketQuota, RetryAfter: attempt.retryAfter})
				if !self.wait(ctx, min(attempt.retryAfter, self.settings.DialQuotaMaxWait)) {
					return nil, &SocketCodeError{Err: ErrSocketUnavailable}
				}
			case socketAttemptInvalid:
				note(&SocketCodeError{Err: ErrSocketNoListener, Cause: attempt.cause})
				if !refetched {
					refetched = true
					refetch = true
				}
			default:
				note(&SocketCodeError{Err: ErrSocketNoListener, Cause: attempt.cause})
			}
			failedTickets = append(failedTickets, &SocketFailedTicket{Ticket: findTicket.Ticket, Reason: reason})
			if refetch {
				// invalid refetches once, at once, carrying what failed
				break
			}
		}
		if busyThisFind {
			busyCount += 1
		} else if !refetch {
			busyCount = 0
		}
	}
	if listenerErr == nil {
		listenerErr = &SocketCodeError{Err: ErrSocketNoListener}
	}
	return nil, listenerErr
}

// A uniform draw in [0, 1), for jitter.
func socketDialRandom() float64 {
	return rand.Float64()
}

// The dialer for one Dial on this component, from the generation attached now.
func (self *SocketComponent) dialer() (*socketDialer, error) {
	generation, policy, labels := self.current()
	if generation == nil || generation.subprotocol == nil || generation.sidecarApi == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	admission := self.registrar.admission()
	ring := func() *SocketKeyRing {
		self.registrar.stateLock.Lock()
		defer self.registrar.stateLock.Unlock()
		return self.registrar.state.ring
	}()
	return &socketDialer{
		settings:      self.settings,
		clock:         self.clock,
		random:        socketDialRandom,
		networkId:     self.networkId,
		clientId:      generation.identity.ClientId,
		labels:        labels,
		ring:          ring,
		urnetworkEdge: admission.urnetworkEdge,
		admission:     admission,
		find:          newSocketFindClient(generation.sidecarApi.SocketFind),
		opener:        &subprotocolSocketOpener{subprotocol: generation.subprotocol},
		policy:        policy,
		ownPolicy:     self.judgesOwnPolicy(),
		sidecarId:     generation.identity.SidecarId,
		offline:       self.offline,
	}, nil
}

// Whether the host has no connection to the platform now; false for a component with no host.
func (self *SocketComponent) offline() bool {
	return self.host != nil && self.host.lifecycleState() == SidecarStateOffline
}

// A Dial on this component; allowShare lets share/ through for `ur share get` (SOCK-M5-15).
func (self *SocketComponent) dial(ctx context.Context, address *SocketAddress, settings *SocketDialSettings, allowShare bool) (*SocketConn, error) {
	if err := self.settings.Names.checkDial(address); err != nil {
		return nil, err
	}
	_, namespace, parseErr := ParseSocketName(address.Name)
	if parseErr != nil {
		return nil, parseErr
	}
	if namespace == SocketNamespaceApplication || (allowShare && namespace == SocketNamespaceShare) {
		if err := self.prepareSocketNetwork(ctx, address.NetworkLabel); err != nil {
			return nil, err
		}
	}
	dialer, err := self.dialer()
	if err != nil {
		return nil, err
	}
	if namespace == SocketNamespacePlatform && address.NetworkLabel == "" {
		admission, err := self.registrar.platformAdmission(ctx, nil)
		if err != nil {
			return nil, err
		}
		dialer.admission = admission
		dialer.urnetworkEdge = admission.urnetworkEdge
		dialer.refreshAdmission = self.registrar.platformAdmission
	}
	return dialer.dial(ctx, address, settings, allowShare)
}

// `ur share get`'s Dial (SOCK-M5-15): share/ let through, and a listener whose verified sidecar_id is not
// listenerSidecarId, the link's, refused before OPEN as a failed ticket (§9.9). A sharer on an island this one is paired
// with is dialed by the token path its reach answer gives, with no listen grant asked, as DialPinned does.
func (self *SocketComponent) dialShare(ctx context.Context, address *SocketAddress, listenerSidecarId Id) (*SocketConn, error) {
	if err := self.settings.Names.checkDial(address); err != nil {
		return nil, err
	}
	if err := self.prepareSocketNetwork(ctx, address.NetworkLabel); err != nil {
		return nil, err
	}
	dialer, err := self.dialer()
	if err != nil {
		return nil, err
	}
	dialer.listenerSidecarId = &listenerSidecarId
	dialer.pairedToken, err = self.pairedTokenPath(ctx, listenerSidecarId, address.Name)
	switch {
	case err == nil:
		dialer.skipListenGrant = true
	case !errors.Is(err, ErrIslandPairingUnknown):
		return nil, err
	}
	return dialer.dial(ctx, address, nil, true)
}

// The token path a device this island is paired with gives for name, from its reach answer asked now (§9.9's Pairing).
// ErrIslandPairingUnknown where this device holds no island or is not paired with sidecarId, whose name is then blinded
// under this network's own key. A peer that does not answer, or that listens on no such name this device may dial, has
// no listener, whichever it was.
func (self *SocketComponent) pairedTokenPath(ctx context.Context, sidecarId Id, name string) ([]byte, error) {
	if self.host == nil || self.host.StorageMode() != StorageModeIsland {
		return nil, ErrIslandPairingUnknown
	}
	reach, err := self.host.IslandPairReach(ctx, sidecarId)
	if errors.Is(err, ErrIslandPairingUnknown) {
		return nil, err
	}
	if err != nil {
		// the dial's own error is the same for a peer that is off and one with no such name, so this device's log alone
		// says which, and never the name
		self.log.Infof("[sockets]the paired device %s gave no reach: %s\n", sidecarId, err)
		return nil, &SocketCodeError{Err: ErrSocketNoListener}
	}
	token, err := socketPairedToken(reach, name)
	if errors.Is(err, ErrSocketNoListener) {
		self.log.Infof("[sockets]the paired device %s lets this one dial %d names, and the one asked is none of them\n", sidecarId, len(reach.Sockets))
	}
	return token, err
}

// The newest token path reach gives for name, which its listener registers through a rotation's overlap too.
func socketPairedToken(reach *PairReach, name string) ([]byte, error) {
	canonical, _, err := ParseSocketName(name)
	if err != nil {
		return nil, err
	}
	for _, socket := range reach.Sockets {
		if socket != nil && socket.Name == canonical && 0 < len(socket.TokenPaths) &&
			len(socket.TokenPaths[0]) == socketTokenByteCount*(1+strings.Count(canonical, "/")) {
			return socket.TokenPaths[0], nil
		}
	}
	return nil, &SocketCodeError{Err: ErrSocketNoListener}
}

// The store socket's Dial for holder (storage_dial.go's DialStoreHolder), a stream of kind: see the file header's
// evs/store paragraph.
func (self *SocketComponent) dialStore(ctx context.Context, holder *StorageHolder, kind protocol.StoreOpenKind, settings *SocketDialSettings) (*SocketConn, error) {
	if err := holder.check(); err != nil {
		return nil, err
	}
	storeOpen, err := storeOpenEarlyData(kind)
	if err != nil {
		return nil, err
	}
	// a device's first dial is often its store's, before any other named the network's label
	if err := self.prepareSocketNetwork(ctx, ""); err != nil {
		return nil, err
	}
	dialer, err := self.dialer()
	if err != nil {
		return nil, err
	}
	dialer.storeHolder = holder.clone()
	dialer.storeOpen = storeOpen
	return dialer.dial(ctx, &SocketAddress{Name: SocketStoreName}, settings, false)
}

// Pairing's reach (storage-pair-route): a Dial of address to sidecarId's listener alone, asking no listen grant. See the
// file header.
func (self *SocketComponent) dialPinned(ctx context.Context, address *SocketAddress, sidecarId Id, settings *SocketDialSettings) (*SocketConn, error) {
	if err := self.settings.Names.checkDial(address); err != nil {
		return nil, err
	}
	_, namespace, err := ParseSocketName(address.Name)
	if err != nil {
		return nil, err
	}
	if namespace != SocketNamespaceApplication {
		// a pinned reach is a token path's alone
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	if err := self.prepareSocketNetwork(ctx, address.NetworkLabel); err != nil {
		return nil, err
	}
	dialer, err := self.dialer()
	if err != nil {
		return nil, err
	}
	if dialer.pairedToken, err = self.pairedTokenPath(ctx, sidecarId, address.Name); errors.Is(err, ErrIslandPairingUnknown) {
		return nil, &SocketCodeError{Err: ErrSocketDenied}
	}
	if err != nil {
		return nil, err
	}
	dialer.listenerSidecarId = &sidecarId
	dialer.skipListenGrant = true
	return dialer.dial(ctx, address, settings, false)
}

// Pairing's reach (storage-pair-route; §7.9's pair row): a stream to sidecarId's listener of address, an application
// name in this sidecar's network, by the token path that paired device's reach answer gives, whose verified Hello must
// name sidecarId, with no listen grant asked, since a paired device holds no config of the island to read one from.
// Errors are Dial's, denied for a device this island is not paired with.
func (self *Sidecar) DialPinned(ctx context.Context, address string, sidecarId Id, settings *SocketDialSettings) (*SocketConn, error) {
	opError := func(err error) error {
		return &net.OpError{Op: "dial", Net: "ur", Err: err}
	}
	component := self.socketComponent()
	if component == nil {
		return nil, opError(&SocketCodeError{Err: ErrSocketUnavailable})
	}
	parsed, err := ParseSocketAddress(address)
	if err != nil {
		return nil, opError(err)
	}
	conn, err := component.dialPinned(ctx, parsed, sidecarId, settings)
	if err != nil {
		return nil, opError(err)
	}
	return conn, nil
}

// §9.9's Dial: a stream to one listener of address in this sidecar's network (§9.6). Errors are *net.OpError with Net
// "ur" around §9.9's values, which never repeat the address (I-13).
func (self *Sidecar) Dial(ctx context.Context, address string, settings *SocketDialSettings) (*SocketConn, error) {
	opError := func(err error) error {
		return &net.OpError{Op: "dial", Net: "ur", Err: err}
	}
	component := self.socketComponent()
	if component == nil {
		return nil, opError(&SocketCodeError{Err: ErrSocketUnavailable})
	}
	parsed, err := ParseSocketAddress(address)
	if err != nil {
		return nil, opError(err)
	}
	conn, err := component.dial(ctx, parsed, settings, false)
	if err != nil {
		return nil, opError(err)
	}
	return conn, nil
}
