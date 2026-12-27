package sidecar

import "github.com/urnetwork/sidecar/protocol"

// Direct links (ServiceSettings.direct_links; D-PROTO-10, D-BRIDGE-5; owner decision 296, FS-126): whether two devices
// of this network reach each other peer to peer where they can, for what sidecars say to each other
// (Subprotocol.peerLaneOpts) and for the bridge's links (BridgeRuleLink.direct). On unless the network turned it off. A
// direct link shows each device's internet address to the other, so none is ever made with a device of another network,
// a guest's or a paired device's, whatever the setting says.

// Whether this network's devices may reach each other directly: unset or on.
func (self *ConfigState) DirectLinksOn() bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		return unrecorded.lets(func(base *ConfigState) bool { return base.DirectLinksOn() })
	}
	return self.Settings().GetDirectLinks() != uint32(protocol.DirectLinksMode_DIRECT_LINKS_MODE_OFF)
}

// See ConfigState.DirectLinksOn. No state yet asks for none: what it would allow is not known.
func (self *ConfigAuthority) DirectLinksOn() bool {
	state := self.client.State()
	return state != nil && state.DirectLinksOn()
}
