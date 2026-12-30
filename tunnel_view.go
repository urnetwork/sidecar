//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"net/netip"
	"runtime"

	"github.com/urnetwork/connect"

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

// How the link to a device stands (device.BridgeLinkState).
const (
	TunnelLinkUp     = "up"
	TunnelLinkMaking = "making"
	TunnelLinkFailed = "failed"
	TunnelLinkNone   = "none"
)

// What a device exposes to its network.
const (
	TunnelExposedPort   = "port"
	TunnelExposedSubnet = "subnet"
	TunnelExposedExit   = "exit"
)

// ur's tunnel and this device's place in the network, as ifconfig in ur bash shows them (DESIGN-COMPUTE §61.4; CO-254,
// CO-256): all that this device knows of the tunnel, and nothing of the computer's own network beside it. What is empty
// isn't known, or isn't for the one who asks: a person sees all of it, and an agent, ours or a harness's, what ForAgent
// leaves.
type TunnelView struct {
	// The interface's, ur-<instance>.
	Name string `json:"name,omitempty"`
	// The one it would have, where it is down.
	Mtu int `json:"mtu,omitempty"`
	// TunnelUp and the rest, "" where nobody can say.
	Tunnel    string `json:"tunnel,omitempty"`
	UpSinceMs int64  `json:"up_since_ms,omitempty"`
	// The tunnel is the app's VPN, and ur tun has no part in it.
	IsApp bool `json:"is_app,omitempty"`

	// The bridge's, by the words of bridge.status, and how many it waits for, by kind.
	State string         `json:"state,omitempty"`
	Waits map[string]int `json:"waits,omitempty"`
	// The kinds of what the bridge holds back or refused.
	Alarms []string `json:"alarms,omitempty"`

	// What the person calls the network.
	Network   string `json:"network,omitempty"`
	NetworkId string `json:"network_id,omitempty"`

	Block                string               `json:"block,omitempty"`
	PreviousBlock        string               `json:"previous_block,omitempty"`
	PreviousBlockUntilMs int64                `json:"previous_block_until_ms,omitempty"`
	SharedBlocks         []*TunnelSharedBlock `json:"shared_blocks,omitempty"`
	// This device's in the network.
	Addresses []string `json:"addresses,omitempty"`

	// How many devices have a private name, this one among them.
	NameCount int `json:"name_count,omitempty"`

	EgressMode string               `json:"egress_mode,omitempty"`
	Default    *TunnelDefaultChoice `json:"default,omitempty"`

	// The devices that this one reaches or leaves by, and what it opens itself.
	Devices  []*TunnelDevice  `json:"devices,omitempty"`
	Paired   []*TunnelPaired  `json:"paired,omitempty"`
	Forwards []*TunnelForward `json:"forwards,omitempty"`
	Exposed  []*TunnelExposed `json:"exposed,omitempty"`
	// How many services of other devices discovery found.
	ServiceCount int `json:"service_count,omitempty"`

	// Nil unless the tunnel is up here.
	Carried *TunnelCarried `json:"carried,omitempty"`
}

// A block that two networks of this device have. The one that joined first is reached there, and the other isn't.
type TunnelSharedBlock struct {
	Block string `json:"block"`
	// The other network, and whether this one joined first.
	NetworkId string `json:"network_id,omitempty"`
	IsFirst   bool   `json:"is_first,omitempty"`
}

// What the person chose for default traffic, and what the network requires.
type TunnelDefaultChoice struct {
	IsEgress         bool `json:"is_egress"`
	IsEgressRequired bool `json:"is_egress_required,omitempty"`
	// Whether default traffic keeps the computer's own way where there is no exit.
	IsLocal bool `json:"is_local"`
}

// Another device that the tunnel has a link to.
type TunnelDevice struct {
	SidecarId string `json:"sidecar_id"`
	// Its private name, which its member chose, and which bridge_list answers with.
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
	// Default traffic may leave by it, and whether one of bridge_list's rules says that it is an exit.
	IsExit       bool `json:"is_exit,omitempty"`
	IsListedExit bool `json:"is_listed_exit,omitempty"`
	// It is another network's, which shares it.
	IsShared bool `json:"is_shared,omitempty"`
	// The link may go straight to it, and not over URnetwork's relay alone.
	IsDirect bool `json:"is_direct,omitempty"`
	// TunnelLinkUp and the rest, "" where the app has the links.
	Link string `json:"link,omitempty"`
	// From when a packet has a link that failed tried again, 0 for at once.
	RetryMs int64 `json:"retry_ms,omitempty"`
	// When it was last sent something.
	SentMs int64 `json:"sent_ms,omitempty"`
	// A round trip over the link, 0 while unmeasured.
	RoundTripMs int64 `json:"round_trip_ms,omitempty"`
}

// What isn't reached of a device that this one is paired with, where the person keeps the network's storage.
type TunnelPaired struct {
	SidecarId string `json:"sidecar_id"`
	// It named an address that isn't its own, so nothing of it is reached.
	IsRefused bool `json:"is_refused,omitempty"`
	// Its routes that are left out, each with why.
	LeftRoutes []string `json:"left_routes,omitempty"`
	// The device that has the same address, and which of the two takes another.
	MeetsSidecarId string `json:"meets_sidecar_id,omitempty"`
	MoverSidecarId string `json:"mover_sidecar_id,omitempty"`
}

// A port of this computer that leads to a device's.
type TunnelForward struct {
	Id       string `json:"id"`
	Protocol string `json:"protocol"`
	// The device it leads to.
	SidecarId string `json:"sidecar_id"`
	Port      int    `json:"port"`
	LocalPort int    `json:"local_port"`
	// Each address and port of this computer that it listens at.
	LocalAddresses []string `json:"local_addresses,omitempty"`
	// Others than this computer's own programs get in by it.
	IsLanExposed    bool  `json:"is_lan_exposed,omitempty"`
	ConnectionCount int   `json:"connection_count"`
	UntilMs         int64 `json:"until_ms,omitempty"`
}

// What the network reaches of this device by the rules in force.
type TunnelExposed struct {
	// The rule's.
	Id   string `json:"id,omitempty"`
	Kind string `json:"kind"`
	// A port's: tcp:8080, tcp:8000-8010, or the protocol alone for each port of it.
	Ports []string `json:"ports,omitempty"`
	// Where a port leads on this computer or beside it.
	Target string `json:"target,omitempty"`
	// A subnet's, and the prefix by which the network reaches it instead, where there is one.
	Prefix  string `json:"prefix,omitempty"`
	Exposed string `json:"exposed,omitempty"`
	UntilMs int64  `json:"until_ms,omitempty"`
}

// What a tunnel that is up carries.
type TunnelCarried struct {
	Routes []*TunnelRoute `json:"routes,omitempty"`
	// The routes that aren't here, as the computer has its own at the same prefix; and how many more aren't, as a network
	// beside the computer has the same addresses.
	HeldRoutes     []string `json:"held_routes,omitempty"`
	LeftRouteCount int      `json:"left_route_count,omitempty"`
	// All of these, for an agent, which isn't told why.
	UntoldRouteCount int `json:"untold_route_count,omitempty"`
	// Routes that are here and lead nowhere, since no device serves them any more.
	LostRouteCount int `json:"lost_route_count,omitempty"`

	// The tunnel's own IPv6 address, and the network by which it reaches what discovery finds; or that there is none, and
	// why.
	Ipv6Address string `json:"ipv6_address,omitempty"`
	Ipv6Prefix  string `json:"ipv6_prefix,omitempty"`
	Ipv6Unset   bool   `json:"ipv6_unset,omitempty"`
	Ipv6Error   string `json:"ipv6_error,omitempty"`

	// Where the names of the zones resolve; whether this computer doesn't ask there, and what a person does about it.
	Resolver      string   `json:"resolver,omitempty"`
	Zones         []string `json:"zones,omitempty"`
	ResolverUnset bool     `json:"resolver_unset,omitempty"`
	ResolverStep  string   `json:"resolver_step,omitempty"`
	// The names asked for there.
	AnsweredCount uint64 `json:"answered_count,omitempty"`
	PassedCount   uint64 `json:"passed_count,omitempty"`
	UnreadCount   uint64 `json:"unread_count,omitempty"`

	// What becomes of default traffic: egress, local, refused or off, as ur tun plans it; whether the tunnel has the
	// computer's default route, IPv6's with it; and whether and why that is held off.
	DefaultTraffic    string `json:"default_traffic,omitempty"`
	IsDefaultRoute    bool   `json:"is_default_route,omitempty"`
	DefaultHeld       bool   `json:"default_held,omitempty"`
	DefaultHeldReason string `json:"default_held_reason,omitempty"`

	// Since it came up, as the computer sees them: received is what the tunnel gave it.
	Received TunnelTraffic `json:"received"`
	Sent     TunnelTraffic `json:"sent"`
	Dropped  TunnelDropped `json:"dropped"`

	// The last change wasn't applied whole, and is tried again; and why.
	IsBehind    bool   `json:"is_behind,omitempty"`
	BehindError string `json:"behind_error,omitempty"`
}

// A route that goes into the tunnel.
type TunnelRoute struct {
	Prefix string `json:"prefix"`
	// The network's own prefix that it is, or is a part of: an address that the computer needs is cut out of one. Empty
	// where the network's rules name none.
	Of string `json:"of,omitempty"`
	// By id, the device whose own address it is, or those that serve it as a subnet; and whether the subnet is in one of
	// bridge_list's rules.
	Device   string   `json:"device,omitempty"`
	Via      []string `json:"via,omitempty"`
	IsListed bool     `json:"is_listed,omitempty"`
}

// Counts of what went one way through the tunnel.
type TunnelTraffic struct {
	PacketCount  uint64 `json:"packet_count"`
	ByteCount    uint64 `json:"byte_count"`
	ErrorCount   uint64 `json:"error_count,omitempty"`
	DroppedCount uint64 `json:"dropped_count,omitempty"`
}

// Packets that went nowhere, by why.
type TunnelDropped struct {
	// The link to the device was being made, or its window was full.
	LinkCount uint64 `json:"link_count,omitempty"`
	// There was no way out for default traffic.
	DefaultCount uint64 `json:"default_count,omitempty"`
	// They went to a block that another network has here.
	SharedCount uint64 `json:"shared_count,omitempty"`
	// Nothing answers at the address, or it isn't open to this device.
	RefusedCount uint64 `json:"refused_count,omitempty"`
	// IPv6, which no exit carries.
	Ipv6Count uint64 `json:"ipv6_count,omitempty"`
	// IPv6 to or from what discovery finds, which didn't translate.
	TranslateCount uint64 `json:"translate_count,omitempty"`
}

// Has this device's tunnel seen by view from now on: a host's that has one of its own, as a daemon has. It answers with all
// that a person sees, and an agent of ours is told what ForAgent leaves of it.
func (self *Sidecar) SetTunnelView(view func(ctx context.Context) (*TunnelView, error)) {
	self.tunnelView.Store(view)
}

// The view for an agent of ours, on any device: the host's where it has the tunnel; else the bridge's where this process
// runs one, and on a phone or a page, whose bridge is the app's, what the network's log says.
func (self *Sidecar) AgentTunnelView(ctx context.Context) (*TunnelView, error) {
	if hosted, ok := self.tunnelView.Load().(func(ctx context.Context) (*TunnelView, error)); ok {
		view, err := hosted(ctx)
		if err != nil {
			return nil, err
		}
		return view.ForAgent(), nil
	}
	view := &TunnelView{}
	if component := self.bridgeComponent(); component != nil {
		view = component.tunnelView()
	} else if log, err := self.addressMovesView(ctx); err == nil {
		view = log.tunnelView()
	}
	// a log that isn't here yet leaves the tunnel to show, and nobody says whether the VPN is on without these
	listeners, _ := self.Listeners()
	view.setApp(listeners)
	if networkId := self.NetworkId(); networkId != nil {
		view.NetworkId = networkId.String()
	}
	return view.ForAgent(), nil
}

// The tunnel is the VPN of an app, which tells its listeners, nil for none, whether it is on. Its MTU is connect's, up or
// not.
func (self *TunnelView) setApp(listeners *ListenersComponent) {
	self.IsApp, self.Mtu = true, connect.DefaultTunnelMtu
	if runtime.GOOS == "js" {
		self.Tunnel = TunnelNone
		return
	}
	if listeners == nil {
		return
	}
	if binding := listeners.currentBinding(); binding != nil && binding.host.Overlay != nil {
		self.Tunnel = TunnelDown
		if binding.host.Overlay() {
			self.Tunnel = TunnelUp
		}
	}
}

// The view from what the bridge of this process has compiled: its state, and its blocks and rules where it has them.
func (self *BridgeComponent) tunnelView() *TunnelView {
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
		return view
	}
	rules := tunnelRules(compiled.State)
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
	view.SetState(compiled.State, nil)
	return view
}

// What the network's log says of this device: its blocks and its own address, and nothing of a running tunnel.
func (self *bridgeFileView) tunnelView() *TunnelView {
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
