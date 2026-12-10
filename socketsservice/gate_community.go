// The sockets service's Community view (§9.10, D-SOCK-14's Community clause, §8.9, D-ACL-26, owner decisions 816
// and 817): a network whose authorization log lives in a local store has no log at api, so the gate's cache reports
// it AclGateLocalStore, which it does only on api's definitive marker and the tier fact both (acl_gate_source.go). Such
// a network registers, Finds and is admitted on membership alone:
//
//   - MayListen and MayDial allow when the caller's network is the name's: any client of the network, its sidecars
//     and its app devices, which the service token's network already proves. An urnetwork-edge caller's dial on a
//     tls/ name passes too, as MayPublish does for it, since an edge Find passes for any live registration.
//   - MayPublish allows for the network's own callers and an edge's Find; PublishGrant answers nil, so tls/'s
//     ValidateListen judges a Community registration by its own rows, the stated expiry and the live names, and reads
//     no grant (namespace_tls.go; storage-community-tls).
//   - IdentityKey is not found: api holds no SidecarRow. claimHolds then checks only the claim's body against the
//     entry, and the dialers verify its signature under the identity key their own store's log admits.
//   - The position is 0: tickets carry policy_version 0 and no grant id, a tls/ ticket's grant end being the expiry its
//     listener's registration stated (namespace_tls.go), and leases are stamped 0.
//
// Every check that is no policy still stands where it always ran: the spent mark (Spent), the removed-client set,
// the kill set and the caller's bucket. The network's devices and its store's holder enforce its signed policy, so
// a sidecar revoked in the local log but still listed at api passes this gate; one removed at api is refused at
// authenticate.

package socketsservice

import (
	"bytes"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Community network's view: its id and urnetwork-edge's, nothing else. Immutable.
type socketCommunityView struct {
	networkId     connect.Id
	edgeNetworkId connect.Id
	edgeSet       bool
}

var _ SocketGateView = (*socketCommunityView)(nil)

// The view a gate answers for a network whose log is in a local store (AclGateLocalStore), edgeNetworkId nil where no
// urnetwork-edge is set. A test's gate answers it the same way.
func NewSocketCommunityView(networkId connect.Id, edgeNetworkId *connect.Id) SocketGateView {
	view := &socketCommunityView{networkId: networkId}
	if edgeNetworkId != nil {
		view.edgeNetworkId = *edgeNetworkId
		view.edgeSet = true
	}
	return view
}

// Whether view is a Community network's.
func socketCommunityViewOf(view SocketGateView) bool {
	_, community := view.(*socketCommunityView)
	return community
}

// See SocketGateView: 0, no log position.
func (self *socketCommunityView) Position() uint64 {
	return 0
}

// The network's own caller, asking about the network's name.
func (self *socketCommunityView) member(request *SocketGateRequest) bool {
	return request != nil && request.NetworkId == self.networkId && request.CallerNetworkId == self.networkId
}

// An urnetwork-edge caller's request on a tls/ name in the clear.
func (self *socketCommunityView) edgeFind(request *SocketGateRequest) bool {
	return request != nil && self.edgeSet && request.CallerNetworkId == self.edgeNetworkId &&
		request.NetworkId == self.networkId && len(request.NameToken) == 0 && socketGatePublicName(request.Name)
}

// An allow with no grant at position 0.
func socketCommunityVerdict(allowed bool) *SocketGateVerdict {
	return &SocketGateVerdict{Allowed: allowed}
}

// See SocketGateView: the network's own caller.
func (self *socketCommunityView) MayListen(request *SocketGateRequest, now time.Time) *SocketGateVerdict {
	return socketCommunityVerdict(self.member(request))
}

// See SocketGateView: the network's own caller, or an edge's Find on a tls/ name.
func (self *socketCommunityView) MayDial(request *SocketGateRequest, now time.Time) *SocketGateVerdict {
	return socketCommunityVerdict(self.member(request) || self.edgeFind(request))
}

// See SocketGateView: the network's own caller, or an edge's Find on a tls/ name.
func (self *socketCommunityView) MayPublish(request *SocketGateRequest, now time.Time) *SocketGateVerdict {
	return socketCommunityVerdict(self.member(request) || self.edgeFind(request))
}

// See SocketGateView: none.
func (self *socketCommunityView) PublishGrant(request *SocketGateRequest, appMode string, now time.Time) *sidecar.AclPublishGrant {
	return nil
}

// See SocketGateView: not found, api holds no row.
func (self *socketCommunityView) IdentityKey(sidecarId connect.Id) ([]byte, bool) {
	return nil, false
}

// Whether a Community entry's claim is over exactly what the entry registers, its body alone: the dialers verify
// the signature under the key their own store's log admits.
func socketClaimBodyHolds(claimBytes []byte, networkId connect.Id, registration *sidecar.SocketRegistration, name *socketParsedName) bool {
	if len(claimBytes) == 0 {
		return false
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(claimBytes, signed); err != nil {
		return false
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_SOCKET_REGISTRATION) {
		return false
	}
	claim := &protocol.SocketRegistrationClaim{}
	if err := proto.Unmarshal(signed.GetBody(), claim); err != nil {
		return false
	}
	return socketClaimMatches(claim, networkId, registration, name)
}

// Whether claim names exactly the entry: network, name or token path, listen id, protocol and app_mode.
func socketClaimMatches(claim *protocol.SocketRegistrationClaim, networkId connect.Id, registration *sidecar.SocketRegistration, name *socketParsedName) bool {
	if registration.ListenId == nil {
		return false
	}
	switch {
	case !bytes.Equal(claim.GetNetworkId(), networkId.Bytes()),
		!bytes.Equal(claim.GetListenId(), registration.ListenId.Bytes()),
		claim.GetProtocol() != registration.Protocol,
		claim.GetAppMode() != registration.AppMode:
		return false
	case name.name != "":
		return claim.GetName() == name.name && len(claim.GetNameToken()) == 0
	default:
		return claim.GetName() == "" && bytes.Equal(claim.GetNameToken(), name.nameToken)
	}
}
