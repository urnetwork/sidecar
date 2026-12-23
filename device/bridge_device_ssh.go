// Device attach is an in-process service on the host's own overlay
// address. It accepts the original verified principal, never a port
// forward or a share. A missing binding refuses access (QD-2018).

package device

import (
	"bytes"
	"net/netip"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The protocol port for the daemon's attach-only SSH server.
const BridgeDeviceSshPort uint16 = 22

// A host with device attach reserves its overlay port even if it cannot
// obtain the current endpoint. Other hosts retain their normal rules.
type BridgeDeviceSsh struct {
	Endpoint *connect.EgressTcpEndpoint
	// Only the measured agents’ daemon may consume the typed caller table.
	Agents bool
	// Told why a flow to this device's own SSH port was refused, and by which admitted device, the zero id where none
	// is known; nil for none. It decides nothing, and the other device learns only that the port is closed.
	Refused func(sidecarId connect.Id, reason string)
}

// Tells the host why a flow to its own SSH port was not taken, the refusal already decided: by the bridge's local limit
// where limited, else by resolve's attach rows.
func (self *BridgeEgressPolicy) noteSshRefusal(state *bridgePolicyState, flow *connect.EgressFlow, limited bool) {
	ssh := self.settings.DeviceSsh
	if ssh == nil || ssh.Agents || ssh.Refused == nil || self.profile != BridgePolicyProfileHost || flow == nil ||
		flow.Protocol != connect.IpProtocolTcp || flow.To.Port() != BridgeDeviceSshPort || !state.block.Contains(flow.To.Addr().Unmap()) {
		return
	}
	now := self.clock.Now()
	byClient := state.subjectByClientId[flow.SourceSubject]
	known := connect.Id{}
	if byClient != nil {
		known = byClient.sidecarId
	}
	var subject *bridgePolicySubject
	if flow.Principal != nil {
		subject = state.subjectBySidecarId[flow.Principal.Subject]
	}
	_, forwarded := self.forwardPrincipals.delegationId(flow.Principal)
	reason := "refused"
	switch {
	case limited:
		reason = "the pairing is refused here, or its island's reach is not proven yet"
	case !state.answersSsh(flow.To.Addr().Unmap(), now):
		reason = "the address is not this device's own"
	case ssh.Endpoint == nil:
		reason = "this device serves no sessions"
	case flow.ProvideMode != protocol.ProvideMode_Network || flow.SourceNetwork != state.networkId:
		reason = "the contract is not this network's"
	case flow.SourceSubject == (connect.Id{}) || !flow.SourceSubjectSidecarHeld:
		reason = "the contract names no enrolled device"
	case !flow.Sealed:
		reason = "the link is not sealed"
	case byClient == nil:
		reason = "the contract's client is no device's current one"
	case flow.Principal == nil:
		reason = "the link carries no delegation that checks"
		if why := self.principalRefusal.Load(); why != nil {
			reason += ": " + *why
		}
	case forwarded:
		reason = "a forwarding key opens no session"
	case !now.Before(flow.Principal.NotAfter):
		reason = "the link's delegation has ended"
	case subject == nil || !subject.admitted || !subject.hasIdentity:
		reason = "the device is not admitted"
	case subject != byClient:
		reason = "the contract names another device than the delegation"
	case !state.posture.Enforcing() || state.rulesRefused:
		reason = "no policy is in force here"
	case subject.tagged:
		reason = "the device is tagged"
	case state.posture != PostureEnforcingNoDocument && subject.allowDial(bridgeProtocolTcp, BridgeDeviceSshPort, now) == nil:
		reason = "no rule opens this device's SSH port to it"
	}
	ssh.Refused(known, reason)
}

// Select a verified, untagged subject's own address only when the
// current exclusive route points back to it. A shared route, an exit, a
// neighboring device or a missing overlay route never identifies a peer.
func (self *Bridge) DeviceSshAddress(networkId, sidecarId connect.Id) (netip.AddrPort, bool) {
	if self == nil || self.settings == nil || self.settings.DeviceSsh == nil || self.settings.PolicyProfile != BridgePolicyProfileHost {
		return netip.AddrPort{}, false
	}
	route, ok := self.outboundSshRoute(networkId, sidecarId, false)
	return route.Address, ok
}

// This desktop-only result is a restriction on a private userspace
// window. Its address has no ordinary bridge route.
func (self *Bridge) EnclaveSshRoute(networkId, sidecarId connect.Id) (BridgeSshRoute, bool) {
	if self == nil || self.settings == nil || self.settings.DeviceSsh == nil || self.settings.DeviceSsh.Agents || self.settings.PolicyProfile != BridgePolicyProfileHost {
		return BridgeSshRoute{}, false
	}
	return self.outboundSshRoute(networkId, sidecarId, true)
}

// A sender's exact overlay route. This is a restriction on an existing
// authorized outbound connection. No inbound permission is created.
type BridgeSshRoute struct {
	Agents  bool
	Sender  connect.Id
	Member  connect.Id
	Address netip.AddrPort
	Target  BridgeLinkTarget
}

// The mobile app can ask its current VPN for an outbound route witness
// only. A provider, an unbound role or an inbound service cannot supply it.
func (self *Bridge) AppSshRoute(networkId, sidecarId connect.Id, tagged bool) (BridgeSshRoute, bool) {
	if self == nil || self.settings == nil || self.settings.PolicyProfile != BridgePolicyProfileSdkHost || self.settings.DeviceSsh != nil {
		return BridgeSshRoute{}, false
	}
	return self.outboundSshRoute(networkId, sidecarId, tagged)
}

// Outbound-only peers may have no inbound subject, and the subject's
// address list only accompanies listener rules. Use the actual signed
// /32 target and recheck the effective routing table, including local
// carves, revocations and paired refusals, under one adoption.
func (self *Bridge) outboundSshRoute(networkId, sidecarId connect.Id, tagged bool) (BridgeSshRoute, bool) {
	// Missing a member on an ordinary route is not proof of an admitted
	// agents' enclave. Those must have a dedicated policy (QD-2105).
	if networkId == (connect.Id{}) || sidecarId == (connect.Id{}) || self.ctx.Err() != nil {
		return BridgeSshRoute{}, false
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	state := self.policy.state.Load()
	if state == nil || state.networkId != networkId || !state.posture.Enforcing() || state.rulesRefused || state.hostSidecarId == (connect.Id{}) || state.hostSidecarId == sidecarId {
		return BridgeSshRoute{}, false
	}
	self.stateLock.Lock()
	rules, decision := self.rules, self.decision
	self.stateLock.Unlock()
	if rules == nil || len(decision.Waiting) != 0 || decision.Overdue != nil || decision.Fork {
		return BridgeSshRoute{}, false
	}
	if tagged {
		return self.agentsRoute(state, rules, decision, sidecarId)
	}
	peer := state.subjectBySidecarId[sidecarId]
	if peer != nil && (peer.tagged != tagged || !peer.hasIdentity || !peer.admitted) {
		return BridgeSshRoute{}, false
	}
	now := self.clock.Now()
	var result BridgeSshRoute
	for _, entry := range rules.GetEntries() {
		prefix, ok := bridgeRulePrefix(entry.GetPrefix())
		if !ok || prefix.Bits() != 32 || entry.GetKind() != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK || len(entry.GetLinks()) != 1 {
			continue
		}
		link := entry.GetLinks()[0]
		if !bytes.Equal(link.GetTargetSidecarId(), sidecarId[:]) || len(link.GetRuleId()) != 0 || len(link.GetShareId()) != 0 || len(link.GetTargetNetworkId()) != 0 {
			continue
		}
		address := prefix.Addr()
		if !address.Is4() || !address.IsGlobalUnicast() || !state.block.Contains(address) || state.hosted(address, now) {
			continue
		}
		member := link.GetTargetMemberId()
		if len(member) != len(connect.Id{}) || connect.Id(member) == (connect.Id{}) || link.GetDrainingSince() != 0 || link.GetDrainUntil() != 0 || result.Address.IsValid() {
			return BridgeSshRoute{}, false
		}
		target, ok := BridgeComputeExitTarget(link)
		if !ok || target.ClientId == (connect.Id{}) || target.IdentityKeySha256 == ([bridge.SigningKeyHashSize]byte{}) || peer != nil && (!bytes.Equal(peer.identityKeySha256, target.IdentityKeySha256[:]) || !bytes.Equal(peer.memberId, member)) {
			return BridgeSshRoute{}, false
		}
		targets := self.RouteTargets(address)
		if len(targets) != 1 || targets[0] != sidecarId {
			return BridgeSshRoute{}, false
		}
		result = BridgeSshRoute{Sender: state.hostSidecarId, Member: connect.Id(member), Address: netip.AddrPortFrom(address, BridgeDeviceSshPort), Target: target}
	}
	return result, result.Address.IsValid() && self.ctx.Err() == nil && self.policy.state.Load() == state
}

// This special witness is valid only when ordinary delivery rejects
// the address. A carve, held link or previous block cannot supply it.
func (self *Bridge) agentsRoute(state *bridgePolicyState, rules *bridge.BridgeRules, decision PostureDecision, peer connect.Id) (BridgeSshRoute, bool) {
	if state.subjectBySidecarId[peer] != nil || len(decision.Overlay) != 0 {
		return BridgeSshRoute{}, false
	}
	local := self.localReach.Load()
	if local != nil && (local.pending || local.refused[peer]) {
		return BridgeSshRoute{}, false
	}
	table := self.routeState.Load()
	if table == nil || table.table == nil {
		return BridgeSshRoute{}, false
	}
	for _, entry := range rules.GetHarnessTargets() {
		if len(entry.GetLinks()) != 1 {
			return BridgeSshRoute{}, false
		}
		link := entry.GetLinks()[0]
		if !bytes.Equal(link.GetTargetSidecarId(), peer[:]) {
			continue
		}
		address := entry.GetPrefix().GetAddress()
		matched := table.table.Lookup(address)
		if matched == nil || matched.RuleIndex < 0 || matched.RuleIndex >= len(table.entries) || table.entries[matched.RuleIndex].kind != bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED {
			return BridgeSshRoute{}, false
		}
		target, ok := BridgeComputeExitTarget(link)
		if !ok || local != self.localReach.Load() || self.policy.state.Load() != state || self.ctx.Err() != nil {
			return BridgeSshRoute{}, false
		}
		return BridgeSshRoute{Agents: true, Sender: state.hostSidecarId, Address: netip.AddrPortFrom(bridgeRuleAddr(address), BridgeDeviceSshPort), Target: target}, true
	}
	return BridgeSshRoute{}, false
}
