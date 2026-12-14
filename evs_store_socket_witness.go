//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol"
)

// This witness uses the existing, blinded application socket. The reserved plaintext Store protocol has not
// been implemented. Do not change the scope of this probe when that protocol is added.
const communityEvsLegacySocketName = "evs/store"

// The ordinary socket lookup did not prove a listener under the currently verified Store designation.
var ErrEvsStoreSocketUnwitnessed = errors.New("evs: the designated Store socket was not witnessed")

// A time-bounded observation of the prospective holder's existing application socket. Target's Genesis is the
// locally verified log's. Neither today's Hello nor its socket registration asserts the remote store's Genesis,
// storage role, disk or availability. The witness holds no connection, reusable ticket or authority credential.
type EvsStoreSocketWitness struct {
	Target                EvsStoreTarget
	ListenerClientId      Id
	ListenId              Id
	TicketExpiresAtMillis uint64
}

// Checks the primary and backup from one Find against the current Community Store target.
// The signed ticket and listener claim must agree with the peer's admitted Hello key.
// A missing match leaves the socket unwitnessed and the holder unchanged. This check sends no OPEN
// or service traffic, uses no hosted fallback and grants no future access.
func (self *Sidecar) WitnessCommunityEvsStoreSocket(ctx context.Context) (EvsStoreSocketWitness, error) {
	target, err := self.CommunityEvsStoreTarget()
	if err != nil {
		return EvsStoreSocketWitness{}, err
	}
	component := self.socketComponent()
	if component == nil {
		return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, ErrSocketUnavailable)
	}
	if err := component.prepareSocketNetwork(ctx, ""); err != nil {
		return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, err)
	}
	dialer, err := component.dialer()
	if err != nil {
		return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, err)
	}
	ctx, cancel := dialer.attemptContext(ctx, dialer.settings.DialAcceptTimeout)
	defer cancel()
	witness, err := dialer.witnessCommunityStoreSocket(ctx, target, component.registrar)
	if err != nil {
		return EvsStoreSocketWitness{}, err
	}
	// Lookup and Hello may have waited through a revocation or reconnect. The sampled identity and its pin must
	// still be the device's current answer. A witness is not carried across a generation or an authorization change.
	current, err := self.CommunityEvsStoreTarget()
	if err != nil {
		return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, err)
	}
	identity := self.currentIdentity()
	gotPin, wantPin := current.VerifiedAt, target.VerifiedAt
	current.VerifiedAt, target.VerifiedAt = nil, nil
	if ctx.Err() != nil || identity == nil || identity.NetworkId != target.NetworkId || identity.ClientId != dialer.clientId ||
		current != target || !proto.Equal(gotPin, wantPin) {
		return EvsStoreSocketWitness{}, ErrEvsStoreSocketUnwitnessed
	}
	return witness, nil
}

// Looks for a live ticket and listener claim that still identify the designated holder after Hello.
func (self *socketDialer) witnessCommunityStoreSocket(ctx context.Context, holder EvsStoreTarget, registrar *socketRegistrar) (EvsStoreSocketWitness, error) {
	target, err := self.resolve(&SocketAddress{Name: communityEvsLegacySocketName}, false)
	if err != nil {
		return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, err)
	}
	if target.namespace != SocketNamespaceApplication || len(target.nameToken) == 0 || target.networkId != holder.NetworkId || self.policy == nil {
		return EvsStoreSocketWitness{}, ErrEvsStoreSocketUnwitnessed
	}
	admission, err := registrar.ticketAdmission(ctx, nil, false)
	if err != nil {
		return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, err)
	}
	answer, err := self.find.find(ctx, &SocketFindArgs{NameToken: target.nameToken, NetworkId: (*connect.Id)(&target.networkId)})
	if err != nil {
		return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, err)
	}
	refreshed := false
	for _, offered := range answer.tickets {
		ticket, err := VerifySocketTicket(offered.Ticket, admission.ticketKeys, admission.serverNowMillis(self.clock.Now()))
		if !refreshed && (errors.Is(err, ErrSocketTicketKeyUnknown) || errors.Is(err, ErrSocketTicketKeyExpired)) {
			refreshed = true
			admission, err = registrar.ticketAdmission(ctx, admission, false)
			if err != nil {
				return EvsStoreSocketWitness{}, fmt.Errorf("%w: %w", ErrEvsStoreSocketUnwitnessed, err)
			}
			ticket, err = VerifySocketTicket(offered.Ticket, admission.ticketKeys, admission.serverNowMillis(self.clock.Now()))
		}
		if err != nil || !witnessStoreTicketNames(ticket, target, self.clientId, holder, admission.serverNowMillis(self.clock.Now())) {
			continue
		}
		clientId, err := IdFromBytes(ticket.GetListenerClientId())
		if err != nil || clientId == (Id{}) {
			continue
		}
		listenId, err := IdFromBytes(ticket.GetListenId())
		if err != nil || listenId == (Id{}) {
			continue
		}
		peer, err := self.opener.verify(ctx, clientId)
		if err != nil || peer == nil || peer.Admission == nil || peer.SidecarId != holder.SidecarId ||
			!bytes.Equal(peer.IdentityPublicKey, holder.IdentityPublicKey[:]) {
			continue
		}
		if checkSocketClaim(offered.Claim, peer, target, ticket, "") != nil || self.policy.Position() < holder.VerifiedAt.GetVersion() {
			continue
		}
		now := self.clock.Now()
		serverNow := admission.serverNowMillis(now)
		// Hello can outlive either the ticket window or the key's advertised verification window.
		if _, err := VerifySocketTicket(offered.Ticket, admission.ticketKeys, serverNow); err != nil {
			continue
		}
		if !self.policy.MayListen(AclSidecarSubject(peer.SidecarId), AclSocketName{NameToken: target.nameToken}, now).Allowed ||
			!witnessStoreTicketNames(ticket, target, self.clientId, holder, serverNow) {
			continue
		}
		return EvsStoreSocketWitness{
			Target: holder, ListenerClientId: clientId, ListenId: listenId, TicketExpiresAtMillis: ticket.GetExpireTimeMillis(),
		}, nil
	}
	return EvsStoreSocketWitness{}, ErrEvsStoreSocketUnwitnessed
}

// Checks the token, network, dialer, policy version and expiry bounds of a verified ticket.
func witnessStoreTicketNames(ticket *protocol.SocketTicket, target *socketDialTarget, clientId Id, holder EvsStoreTarget, now uint64) bool {
	return ticket.GetName() == "" && bytes.Equal(ticket.GetNameToken(), target.nameToken) &&
		bytes.Equal(ticket.GetNetworkId(), target.networkId.Bytes()) && bytes.Equal(ticket.GetDialerNetworkId(), target.networkId.Bytes()) &&
		bytes.Equal(ticket.GetDialerClientId(), clientId.Bytes()) && ticket.GetPolicyVersion() <= holder.VerifiedAt.GetVersion() &&
		ticket.GetExpireTimeMillis() > now && (ticket.GetGrantExpireTimeMillis() == 0 || ticket.GetGrantExpireTimeMillis() > now)
}
