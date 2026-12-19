// Device attach is an in-process service on the host's own overlay
// address. It accepts the original verified principal, never a port
// forward or a share. A missing binding refuses access (QD-2018).

package device

import (
	"net/netip"

	"github.com/urnetwork/connect"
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
	state := self.policy.state.Load()
	if state.networkId != networkId || !state.posture.Enforcing() || state.rulesRefused {
		return netip.AddrPort{}, false
	}
	peer := state.subjectBySidecarId[sidecarId]
	if peer == nil || peer.tagged != tagged || !peer.hasIdentity || !peer.admitted {
		return netip.AddrPort{}, false
	}
	now := self.clock.Now()
	for _, address := range peer.addresses {
		if !address.Is4() || !state.inBlock(address) || state.hosted(address, now) || state.lapsedInPreviousBlock(address, now) {
			continue
		}
		if targets := self.RouteTargets(address); len(targets) == 1 && targets[0] == sidecarId && state == self.policy.state.Load() {
			return netip.AddrPortFrom(address, BridgeDeviceSshPort), true
		}
	}
	return netip.AddrPort{}, false
}
