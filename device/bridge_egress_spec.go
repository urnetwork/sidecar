// §17.9's egress spec on the sender's default route (D-BRIDGE-13): Route sends a packet no entry holds to an approved
// exit's link under exits and rejects it under none (bridge_route.go). An app device's VPN component runs the device's
// IP and port forwarding and nothing else (owner decision 197), and §17.9's egress spec on app devices follows M8
// (§18.17), so until an app switches it on (BRIDGE-M8-02) its bridge runs with BridgeSettings.EgressSpecOff: the rules
// its router reads carry no egress, today's route stays the device's, no link to an exit is built, and the status reads
// auto. The rules the provider hook reads keep the spec, which no hook decision reads, and the entries are routed as
// ever. A sidecar's own Public contracts stay §8.10's gate's to refuse under exits or none.
//
// A measured enclave's bridge (BridgeSettings.EnclaveEgressNone; DESIGN-COMPUTE §11.8) starts with its default egress
// projected as none and is opened by its daemon alone, one mode at a time (Bridge.SetEnclaveEgress): the mode the
// daemon opened passes only while the rules in force carry that same mode, so a config that moves the enclave to
// another mode closes it at the publication that says so, before the daemon has read it.

package device

import (
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sender's rules, projected with the bridge's local egress restriction at each publication: opened is the mode an
// enclave's daemon opened, unspecified for none, which nothing but a measured enclave's bridge reads.
func bridgeRouteRulesFor(rules *bridge.BridgeRules, settings *BridgeSettings, opened bridge.BridgeEgressMode) *bridge.BridgeRules {
	if rules == nil {
		return nil
	}
	var mode bridge.BridgeEgressMode
	switch {
	case settings.EnclaveEgressNone:
		mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
		if opened != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED && opened == bridgeRulesEgressMode(rules) {
			if rules.GetEgress().GetMode() == opened {
				return rules
			}
			// rules that name no egress are auto's, spelled out so the status names the mode that was opened
			mode = opened
		}
	case settings.EgressSpecOff && rules.GetEgress() != nil:
		mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	default:
		return rules
	}
	routeRules := proto.Clone(rules).(*bridge.BridgeRules)
	routeRules.Egress = &bridge.BridgeRuleEgress{Mode: mode}
	return routeRules
}

// The egress mode rules carry: auto, every subject's default, where they carry no spec.
func bridgeRulesEgressMode(rules *bridge.BridgeRules) bridge.BridgeEgressMode {
	if mode := rules.GetEgress().GetMode(); mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED {
		return mode
	}
	return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
}

// Opens a measured enclave's default egress at mode, auto or exits, or closes it with any other, and publishes before
// it returns, so Status and Route follow at once. The mode passes only while the rules in force carry it too (the file
// header). Answers false, changing nothing, on a bridge that is no measured enclave's (BridgeSettings.EnclaveEgressNone),
// whose egress is its rules' alone.
func (self *Bridge) SetEnclaveEgress(mode bridge.BridgeEgressMode) bool {
	if !self.settings.EnclaveEgressNone {
		return false
	}
	switch mode {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
	default:
		mode = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED
	}
	self.apply(func() (PostureDecision, bool, error) {
		changed := self.enclaveEgress != mode
		self.enclaveEgress = mode
		return self.posture.Decision(), changed, nil
	})
	return true
}

// The links of the default egress's exits that stand now on a measured enclave's bridge, by target, less the ones the
// denials held past the state deny, reset or drain, as ComputeExitLinks leaves a compute exit's: what the enclave's own
// fetches open their links to, since they leave as its agents' traffic does (DESIGN-COMPUTE §22.8). None while its
// daemon has not opened exits, or the rules in force carry another mode. The caller must not change them.
func (self *Bridge) EnclaveExitLinks() []*bridge.BridgeRuleLink {
	const exits = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
	links := []*bridge.BridgeRuleLink{}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.settings.EnclaveEgressNone || self.enclaveEgress != exits || !self.decision.State.Enforcing() ||
		self.rules == nil || bridgeRulesEgressMode(self.rules) != exits {
		return links
	}
	overlay := newBridgePolicyOverlay(slices.Concat(self.decision.Overlay, self.revocations))
	for _, link := range self.rules.GetEgress().GetExits() {
		ruleId := string(link.GetRuleId())
		if !overlay.narrows(link.GetTargetSidecarId(), link.GetTargetMemberId()) && !overlay.resetRuleIds[ruleId] && !overlay.drainedRuleIds[ruleId] {
			links = append(links, link)
		}
	}
	return links
}
