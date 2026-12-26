// §17.9's egress spec on the sender's default route (D-BRIDGE-13): Route sends a packet no entry holds to an approved
// exit's link under exits and rejects it under none (bridge_route.go). An app device's VPN component runs the device's
// IP and port forwarding and nothing else (owner decision 197), and §17.9's egress spec on app devices follows M8
// (§18.17), so until an app switches it on (BRIDGE-M8-02) its bridge runs with BridgeSettings.EgressSpecOff: the rules
// its router reads carry no egress, today's route stays the device's, no link to an exit is built, and the status reads
// auto. The rules the provider hook reads keep the spec, which no hook decision reads, and the entries are routed as
// ever. A sidecar's own Public contracts stay §8.10's gate's to refuse under exits or none.

package device

import (
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A bridge that isn't a measured enclave's takes its egress from the state in force alone.
var ErrBridgeEnclaveEgress = errors.New("bridge: only a measured enclave's bridge takes an egress mode")

// The egress mode that a measured enclave's daemon has in force (DESIGN-COMPUTE §11.8), for a bridge with
// EnclaveEgressNone alone: another refuses. The bridge starts at none, and answers once its rules hold mode: auto, the
// device's own route to the connect client's destination; exits, the exits that the state in force names for this
// sidecar; and none for any other, and while the state in force names another mode than the daemon's, so that a state
// that narrows holds at once.
func (self *Bridge) SetEnclaveEgress(mode bridge.BridgeEgressMode) error {
	if !self.settings.EnclaveEgressNone {
		return ErrBridgeEnclaveEgress
	}
	if bridge.BridgeEgressMode(self.enclaveEgress.Swap(int32(mode))) != mode {
		self.refresh()
	}
	return nil
}

// The sender's rules, projected with the bridge's local egress restriction at each publication.
func bridgeRouteRulesFor(rules *bridge.BridgeRules, settings *BridgeSettings, enclaveEgress bridge.BridgeEgressMode) *bridge.BridgeRules {
	if rules == nil {
		return nil
	}
	var mode bridge.BridgeEgressMode
	switch {
	case settings.EnclaveEgressNone && enclaveEgress == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS &&
		rules.GetEgress().GetMode() == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		return rules
	case settings.EnclaveEgressNone && enclaveEgress == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO &&
		rules.GetEgress().GetMode() == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
		return rules
	case settings.EnclaveEgressNone:
		mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	case settings.EgressSpecOff && rules.GetEgress() != nil:
		mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	default:
		return rules
	}
	routeRules := proto.Clone(rules).(*bridge.BridgeRules)
	routeRules.Egress = &bridge.BridgeRuleEgress{Mode: mode}
	return routeRules
}
