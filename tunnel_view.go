//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"net/netip"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether ur's tunnel carries a network on this device.
const (
	TunnelUp   = "up"
	TunnelDown = "down"
	// The device's one tunnel carries another of its networks.
	TunnelElsewhere = "elsewhere"
	// The system has no tunnel for ur.
	TunnelNone = "none"
)

// ur's tunnel and this device's place in the network, as ifconfig in ur bash shows them (DESIGN-COMPUTE §61.4; CO-254).
// Nothing of the computer's own network is in it: no other interface, address or route. What is empty isn't known, or
// isn't for the one who asks:
//
//	a person        all of it, by tun.status
//	an agent's      the same method, with what bridge.status, tun.ip and bridge.devices answer it: no Carried
//	shell
//	an agent of     what bridge_list answers: the state, the blocks, its device's addresses and the egress mode
//	ours
type TunnelView struct {
	// The interface's, ur-<instance>.
	Name string `json:"name,omitempty"`
	Mtu  int    `json:"mtu,omitempty"`
	// TunnelUp and the rest, "" where the one who asks isn't told.
	Tunnel string `json:"tunnel,omitempty"`
	// What the person calls the network.
	Network string `json:"network,omitempty"`
	// The bridge's, by the words of bridge.status, and what it waits for, by kind.
	State         string   `json:"state,omitempty"`
	Waits         []string `json:"waits,omitempty"`
	Block         string   `json:"block,omitempty"`
	PreviousBlock string   `json:"previous_block,omitempty"`
	// This device's in the network.
	Addresses  []string `json:"addresses,omitempty"`
	EgressMode string   `json:"egress_mode,omitempty"`
	// Nil unless the tunnel is up and a person asks.
	Carried *TunnelCarried `json:"carried,omitempty"`
}

// What a tunnel that is up carries.
type TunnelCarried struct {
	Routes []string `json:"routes,omitempty"`
	// The tunnel's own, from which it reaches what discovery finds.
	Ipv6Address string `json:"ipv6_address,omitempty"`
	// Where the names of the zones resolve, and that this computer doesn't ask there.
	Resolver      string   `json:"resolver,omitempty"`
	Zones         []string `json:"zones,omitempty"`
	ResolverUnset bool     `json:"resolver_unset,omitempty"`
	// What becomes of default traffic: egress, local, refused or off, as ur tun plans it, and whether that is held off.
	DefaultTraffic string `json:"default_traffic,omitempty"`
	DefaultHeld    bool   `json:"default_held,omitempty"`
	// The devices that it may leave by, by name.
	Exits []string `json:"exits,omitempty"`
	// Since it came up, as the computer sees them: received is what the tunnel gave it.
	Received TunnelTraffic `json:"received"`
	Sent     TunnelTraffic `json:"sent"`
}

type TunnelTraffic struct {
	PacketCount  uint64 `json:"packet_count"`
	ByteCount    uint64 `json:"byte_count"`
	ErrorCount   uint64 `json:"error_count,omitempty"`
	DroppedCount uint64 `json:"dropped_count,omitempty"`
}

// The view for an agent of ours, on any device: the bridge's where this process runs one, and on a phone or a page, whose
// bridge is the app's, what the network's log says.
func (self *Sidecar) agentTunnelView(ctx context.Context) (*TunnelView, error) {
	if component := self.bridgeComponent(); component != nil {
		return component.agentTunnelView()
	}
	view, err := self.addressMovesView(ctx)
	if err != nil {
		return nil, err
	}
	return view.agentTunnelView(), nil
}

func (self *BridgeComponent) agentTunnelView() (*TunnelView, error) {
	view, compiled := &TunnelView{}, self.Compiled()
	switch self.Status().Decision.State {
	case BridgeSinkLegacy:
		view.State = "legacy"
	case BridgeSinkPending:
		view.State = "pending"
	case BridgeSinkEnforcing:
		view.State = "enforcing_nodoc"
		if compiled != nil && compiled.State.GetHasDocument() {
			view.State = "enforcing_doc"
		}
	}
	view.setBlocks(self.compiledBlocks())
	if compiled == nil || compiled.State == nil {
		return view, nil
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
		return nil, err
	}
	for _, address := range rules.GetAddresses() {
		view.Addresses = append(view.Addresses, bridgeAddressOf(address).String())
	}
	switch rules.GetEgress().GetMode() {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
		view.EgressMode = "auto"
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		view.EgressMode = "exits"
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
		view.EgressMode = "none"
	}
	return view, nil
}

func (self *bridgeFileView) agentTunnelView() *TunnelView {
	view := &TunnelView{}
	view.setBlocks(bridgeBlockPrefixes(self.block, self.state.TimeMs()))
	if address := self.address(); address.IsValid() {
		view.Addresses = []string{address.String()}
	}
	return view
}

// The network's block, and after it one that is being replaced.
func (self *TunnelView) setBlocks(blocks []netip.Prefix) {
	if 0 < len(blocks) {
		self.Block = blocks[0].String()
	}
	if 1 < len(blocks) {
		self.PreviousBlock = blocks[1].String()
	}
}
