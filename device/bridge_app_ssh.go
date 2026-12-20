//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Verify the VPN's restrictive witness before the app signs any private link.
package device

import (
	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The positive role marker and dedicated policy are both required.
// The desktop and app never obtain a generic dial to this address.
func (self BridgeSshRoute) PrivateLink(deviceId connect.Id) (*bridge.BridgeRuleLink, error) {
	peer := self.Target
	if !self.Agents || self.Member != (connect.Id{}) || self.Sender == (connect.Id{}) || self.Sender == peer.SidecarId ||
		peer.SidecarId != deviceId || peer.SidecarId == (connect.Id{}) || peer.ClientId == (connect.Id{}) ||
		peer.TargetNetworkId != (connect.Id{}) || peer.ShareId != (connect.Id{}) || peer.hostClientPinned() ||
		peer.IdentityKeySha256 == ([bridge.SigningKeyHashSize]byte{}) ||
		!self.Address.Addr().Is4() || !self.Address.Addr().IsGlobalUnicast() || self.Address.Port() != BridgeDeviceSshPort {
		return nil, ErrBridgeAppLink
	}
	link := &bridge.BridgeRuleLink{
		TargetSidecarId: peer.SidecarId[:], TargetClientId: peer.ClientId[:],
		TargetIdentityKeySha256: peer.IdentityKeySha256[:], Weight: 1,
	}
	return link, nil
}
