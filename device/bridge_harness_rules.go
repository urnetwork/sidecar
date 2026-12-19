// These typed witnesses are never ordinary entries or subjects. Reject
// mixed-role payloads even before the operator's principal and the
// private endpoint independently authenticate a caller (QD-2105).
package device

import (
	"bytes"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Accept a single direct current /32 per measured target. A service,
// default or ordinary route must never be mistaken for such a witness.
func checkBridgeHarnessRules(rules *bridge.BridgeRules, blocks *bridgeRulesBlocks) error {
	if len(rules.GetHarnessTargets())+len(rules.GetHarnessCallers()) == 0 {
		return nil
	}
	if len(blocks.blocks) == 0 {
		return bridgeRulesFault("harness", "no current block")
	}
	seen := map[string]bool{}
	clients := map[string]bool{}
	addresses := map[uint32]bool{}
	for _, address := range rules.GetAddresses() {
		addresses[address] = true
	}
	for _, entry := range rules.GetEntries() {
		if entry.GetPrefix().GetLength() == 32 {
			addresses[entry.GetPrefix().GetAddress()] = true
		}
	}
	for _, entry := range rules.GetHarnessTargets() {
		address := entry.GetPrefix().GetAddress()
		addr := bridgeRuleAddr(address)
		if entry.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK || entry.GetPrefix().GetLength() != 32 || len(entry.GetLinks()) != 1 ||
			!blocks.blocks[0].Contains(addr) || bridgeServicePrefix(blocks.blocks[0]).Contains(addr) || address&bridgeUpperHostBits != 0 ||
			addresses[address] || byte(address) == 0 || byte(address) == 255 {
			return bridgeRulesFault("harness_targets", "ambiguous or unassigned address")
		}
		addresses[address] = true
		link := entry.GetLinks()[0]
		want := &bridge.BridgeRuleLink{TargetClientId: link.GetTargetClientId(), TargetSidecarId: link.GetTargetSidecarId(), TargetIdentityKeySha256: link.GetTargetIdentityKeySha256(), Weight: 1}
		if checkBridgeRuleLink("harness_targets", link) != nil || !proto.Equal(link, want) || !bridgeRuleNonZero(link.GetTargetClientId()) ||
			!bridgeRuleNonZero(link.GetTargetSidecarId()) || !bridgeRuleNonZero(link.GetTargetIdentityKeySha256()) || seen[string(link.GetTargetSidecarId())] || clients[string(link.GetTargetClientId())] {
			return bridgeRulesFault("harness_targets", "invalid direct binding")
		}
		seen[string(link.GetTargetSidecarId())] = true
		clients[string(link.GetTargetClientId())] = true
	}
	callers := rules.GetHarnessCallers()
	if len(callers) == 0 {
		return nil
	}
	if len(rules.GetHarnessTargets()) != 0 || len(rules.GetSubjects()) != 0 || len(rules.GetAddresses()) == 0 || !blocks.blocks[0].Contains(bridgeRuleAddr(rules.GetAddresses()[0])) {
		return bridgeRulesFault("harness_callers", "mixed or missing receiver")
	}
	if err := checkBridgeRulesSubjects(&bridge.BridgeRules{Subjects: callers}); err != nil {
		return err
	}
	for i, caller := range callers {
		if caller.GetTagged() || len(caller.GetClientIds()) != 1 || len(caller.GetDial()) != 1 || !bridgeRuleNonZero(caller.GetMemberId()) ||
			!bridgeRuleNonZero(caller.GetSidecarId()) || !bridgeRuleNonZero(caller.GetClientIds()[0]) ||
			len(caller.GetRoute())+len(caller.GetExit())+len(caller.GetListener())+len(caller.GetAddresses()) != 0 ||
			i > 0 && bytes.Compare(callers[i-1].GetSidecarId(), caller.GetSidecarId()) >= 0 {
			return bridgeRulesFault("harness_callers", "unexpected caller authority")
		}
		reach := caller.GetDial()[0]
		if reach.GetPrefix() != nil || reach.GetProtocol() != bridgeProtocolTcp || reach.GetExpires() <= 0 || len(reach.GetPorts()) != 1 ||
			reach.GetPorts()[0].GetFirst() != uint32(BridgeDeviceSshPort) || reach.GetPorts()[0].GetLast() != uint32(BridgeDeviceSshPort) ||
			len(reach.GetGrantId()) != 0 && !bridgeRuleNonZero(reach.GetGrantId()) {
			return bridgeRulesFault("harness_callers", "unexpected port or grant")
		}
	}
	return nil
}

// The matched concrete bridge and profile must be present in this
// binary. An SDK provider and an older peer authorize no new fields.
func (self *Bridge) SupportsDedicatedHarness() bool {
	return self != nil && self.settings != nil && self.ctx != nil && self.ctx.Err() == nil &&
		(self.settings.PolicyProfile == BridgePolicyProfileHost && self.settings.DeviceSsh != nil ||
			self.settings.PolicyProfile == BridgePolicyProfileSdkHost && self.settings.DeviceSsh == nil)
}
