//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Whom the source of a cloud computer asks for a word of its input while it had no internet (DESIGN-COMPUTE §11.8,
// §7.10; EnclaveDeviceEgress): the running incarnation, and only a peer that the verified config admits as it.

package sidecar

import (
	"context"
	"errors"
)

// See RoomPeer: only a peer that the verified state admits as target's incarnation now, by the key it holds for it, is
// asked for a word of its input.
func (self *enclaveBrokerSource) egressPeer(ctx context.Context, target EnclaveLifecycleTarget) (*Subprotocol, Id, error) {
	link, clientId, err := self.RoomPeer(ctx, target)
	if err != nil {
		return nil, Id{}, err
	}
	peer, ok := link.PeerIdentity(clientId)
	state, err := self.state()
	if err != nil || state == nil || !ok || peer == nil || !self.admits(target) || peer.SidecarId != target.SidecarId ||
		!state.IdentityKeyMatches(target.SidecarId, peer.IdentityPublicKey) {
		return nil, Id{}, errors.Join(ErrEnclaveAdmitSigner, err)
	}
	return link, clientId, nil
}
