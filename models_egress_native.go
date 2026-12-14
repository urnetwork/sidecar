//go:build !ios_extension && !sidecar_http && !js

// The native model egress choices backed by the device's current verified policy.

package sidecar

import "github.com/urnetwork/sidecar/protocol/bridge"

// The native choices the effective signed config and exact installed ACL can substantiate.
func (self *Sidecar) ModelEgresses() ([]ModelEgressChoice, error) {
	state, installed, err := self.computePolicySnapshot()
	if err != nil {
		return nil, err
	}
	if _, standing := state.standingSidecar(installed.self.Id, self.clock.Now().UnixMilli()); !standing {
		return nil, ErrComputePolicyUnread
	}
	view := NewComputePolicyView(installed.local.Compute, state.AuthFeatureOn(AuthFeatureComputePolicy))
	// Named exits need the sink's accepted route links. The BridgeComponent exposes attempted compiles.
	return modelEgressChoices(view.ModelEgressPolicy(), installed.state.EgressMode(installed.self)), nil
}

// Lists offers and refusals from the verified Team setting and the device's network egress mode.
func modelEgressChoices(policy AclComputeModelEgress, mode bridge.BridgeEgressMode) []ModelEgressChoice {
	choices := []ModelEgressChoice{{Egress: ModelEgressDevice, AddressKind: "device"}, {Egress: ModelEgressAuto, AddressKind: "network_exit"}}
	for i, choice := range choices {
		switch {
		case !policy.allows(choice.Egress):
			choices[i].Refusal = "the network's compute policy does not allow this route"
		case choice.Egress == ModelEgressAuto && mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
			choices[i].Refusal = "the network's egress mode does not allow automatic exits"
		}
	}
	return choices
}
