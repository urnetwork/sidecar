// Device attach is an in-process service on the host's own overlay
// address. It accepts the original verified principal, never a port
// forward or a share. A missing binding refuses access (QD-2018).

package device

import (
	"bytes"
	"net/netip"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The protocol port for the daemon's attach-only SSH server.
const BridgeDeviceSshPort uint16 = 22

// A host with device attach reserves its overlay port even if it cannot
// obtain the current endpoint. Other hosts retain their normal rules.
type BridgeDeviceSsh struct {
	Endpoint *connect.EgressTcpEndpoint
}

// Select a verified, untagged subject's own address only when the
// current exclusive route points back to it. A shared route, an exit, a
// neighboring device or a missing overlay route never identifies a peer.
func (self *Bridge) DeviceSshAddress(networkId, sidecarId connect.Id) (netip.AddrPort, bool) {
	return self.sshAddress(networkId, sidecarId, false)
}

// Look up the tagged peer selected by the caller after validating its
// current signed admission and registered attested host key.
func (self *Bridge) EnclaveSshAddress(networkId, sidecarId connect.Id) (netip.AddrPort, bool) {
	return self.sshAddress(networkId, sidecarId, true)
}

// Reject any change of peer role as well as any change of route.
func (self *Bridge) sshAddress(networkId, sidecarId connect.Id, tagged bool) (netip.AddrPort, bool) {
	if self == nil || self.settings.DeviceSsh == nil || self.settings.PolicyProfile != BridgePolicyProfileHost ||
		networkId == (connect.Id{}) || sidecarId == (connect.Id{}) || self.ctx.Err() != nil {
		return netip.AddrPort{}, false
	}
	route, ok := self.outboundSshRoute(networkId, sidecarId, tagged)
	return route.Address, ok
}

// A sender's exact overlay route. This is a restriction on an existing
// authorized outbound connection. No inbound permission is created.
type BridgeSshRoute struct {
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
	if tagged || networkId == (connect.Id{}) || sidecarId == (connect.Id{}) || self.ctx.Err() != nil {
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
