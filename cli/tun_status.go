// tun.status, which ifconfig in ur bash shows (DESIGN-COMPUTE §61.4; CO-254, CO-256): ur's tunnel for the call's network,
// up or not, with all that the daemon knows of it and of this device's place in that network. It changes nothing. An
// agent's shell is told what TunnelView.ForAgent leaves, and our own agents the same (ur_bash, by SetTunnelView).

package cli

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
)

const urMethodTunStatus = "tun.status"

// What a daemon shows of its tunnel.
type urTunShown struct {
	bridges *urBridgeDaemon
	// What the person calls a network.
	networkName func(networkId sidecar.Id) string
	// What bridge.status answers for a network, its rules and the daemon's forwards among it, nil for none.
	listed func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*sidecar.DaemonBridgeStatusReply, error)
}

func (self *urDaemonNetwork) shownTunnel() *urTunShown {
	return &urTunShown{bridges: self.bridges, networkName: self.daemon.NetworkName, listed: func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*sidecar.DaemonBridgeStatusReply, error) {
		daemonBridges := self.sharedDaemonBridges()
		if daemonBridges == nil {
			return nil, sidecar.ErrDaemonBridgeUnwired
		}
		return daemonBridges.Status(ctx, networkId, running)
	}}
}

func (self *urTunShown) method() *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{
		Name:    urMethodTunStatus,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urTunParams{}
			if err := decodeUrParams(call, params); err != nil || *params != (urTunParams{Network: params.Network}) {
				return nil, errors.New("tun.status takes a network")
			}
			view, err := self.view(ctx, call.NetworkId, call.Sidecar)
			if err != nil {
				return nil, err
			}
			if urTunUnderHarness(ctx, call) {
				view = view.ForAgent()
			}
			return view, nil
		},
	}
}

// Has the agents of running see the tunnel of its network.
func (self *urTunShown) serve(running *sidecar.Sidecar) {
	running.SetTunnelView(func(ctx context.Context) (*sidecar.TunnelView, error) {
		networkId := running.NetworkId()
		if networkId == nil {
			return nil, errUrBridgeUnwired
		}
		return self.view(ctx, *networkId, running)
	})
}

// All that is known of the tunnel for networkId, as a person sees it. Before the network has a bridge here that is little,
// and whether the tunnel is up among it.
func (self *urTunShown) view(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*sidecar.TunnelView, error) {
	bridges := self.bridges
	view := &sidecar.TunnelView{
		Name: urTunDeviceName(bridges.instance, bridges.settings.DeviceNameByteCount), Mtu: bridges.settings.Mtu, Tunnel: sidecar.TunnelDown,
		Network: self.networkName(networkId), NetworkId: networkId.String(),
	}
	status := bridges.tunStatus()
	switch {
	case status != nil && status.NetworkId == networkId:
		view.Tunnel, view.UpSinceMs = sidecar.TunnelUp, status.UpSinceMs
	case status != nil:
		view.Tunnel = sidecar.TunnelElsewhere
	case bridges.system == nil:
		view.Tunnel = sidecar.TunnelNone
	}
	network, err := bridges.bridgeNetwork(networkId, running)
	if errors.Is(err, errUrBridgeUnwired) {
		return view, nil
	}
	if err != nil {
		return nil, err
	}
	bridgeStatus := network.bridge.Status()
	list := urBridgeListOf(networkId, sidecar.Id{}, bridgeStatus, nil)
	if self.listed != nil {
		// one that doesn't answer leaves the rules and forwards out, and the rest stands
		if reply, err := self.listed(ctx, networkId, running); err == nil && reply.List != nil {
			list = reply.List
			view.Forwards, view.Paired = urTunForwards(reply.Forwards), urTunPaired(list.Paired)
		}
	}
	view.State, view.Waits, view.Block, view.PreviousBlock = list.State, list.Waits, list.Block, list.PreviousBlock
	view.Addresses, view.EgressMode = list.Addresses, list.EgressMode
	if !bridgeStatus.PreviousBlockDrainUntil.IsZero() {
		view.PreviousBlockUntilMs = bridgeStatus.PreviousBlockDrainUntil.UnixMilli()
	}
	view.Alarms = urTunAlarms(bridgeStatus)
	view.SharedBlocks = bridges.shownSharedBlocks(networkId)
	view.Default = bridges.shownDefault(network, bridgeStatus)
	routes := []string{}
	if view.Tunnel == sidecar.TunnelUp {
		// the name that the platform gave it, and the addresses that are on it
		view.Name, view.Addresses = status.Device, status.Addresses
		view.Carried = urTunCarried(status, bridgeStatus)
		routes = slices.DeleteFunc(slices.Clone(status.Routes), func(route string) bool { return slices.Contains(status.ConflictRoutes, route) })
	}
	view.SetState(network.bridge.Decision().BridgeState, routes)
	urTunMarkListed(view, list.Rules)
	urTunLinksOf(view, network.bridge)
	if discovering, ok := network.bridge.(interface {
		DiscoveryView() *device.BridgeDiscoveryView
	}); ok {
		view.ServiceCount = discovering.DiscoveryView().InstanceCount()
	}
	return view, nil
}

func urTunCarried(status *urTunStatus, bridgeStatus device.BridgeStatus) *sidecar.TunnelCarried {
	return &sidecar.TunnelCarried{
		HeldRoutes: status.ConflictRoutes, LeftRouteCount: bridgeStatus.RouteConflictCount, LostRouteCount: bridgeStatus.HeldRejectCount,
		Ipv6Address: status.TranslatorAddress, Ipv6Prefix: status.Translator, Ipv6Unset: status.TranslatorError != "", Ipv6Error: status.TranslatorError,
		Resolver: status.Resolver, Zones: status.Zones, ResolverUnset: status.ResolverStep != "", ResolverStep: status.ResolverStep,
		AnsweredCount: status.ResolverAnsweredCount, PassedCount: status.ResolverPassedCount, UnreadCount: status.ResolverDroppedCount,
		DefaultTraffic: status.DefaultTraffic, IsDefaultRoute: status.DefaultRoute, DefaultHeld: status.ExitsHeld, DefaultHeldReason: status.ExitsHeldReason,
		Received: sidecar.TunnelTraffic{PacketCount: status.WrittenCount, ByteCount: status.WrittenByteCount, ErrorCount: status.WriteErrorCount},
		Sent: sidecar.TunnelTraffic{PacketCount: status.ReadCount, ByteCount: status.ReadByteCount,
			DroppedCount: status.RefusedCount + status.DefaultCount + status.WithheldCount},
		Dropped: sidecar.TunnelDropped{LinkCount: status.RefusedCount, DefaultCount: status.DefaultCount, SharedCount: status.WithheldCount,
			RefusedCount: status.RejectedCount - min(status.RejectedCount, status.Ipv6RejectedCount), Ipv6Count: status.Ipv6RejectedCount, TranslateCount: status.TranslateDroppedCount},
		IsBehind: status.SyncError != "", BehindError: status.SyncError,
	}
}

func urTunForwards(forwards []*sidecar.DaemonBridgeForwardStatus) []*sidecar.TunnelForward {
	shown := []*sidecar.TunnelForward{}
	for _, one := range forwards {
		shown = append(shown, &sidecar.TunnelForward{
			Id: one.ForwardId, Protocol: one.Protocol, SidecarId: one.Target.String(), Port: int(one.Port), LocalPort: one.LocalPort,
			LocalAddresses: one.LocalAddresses, IsLanExposed: one.LanExposed, ConnectionCount: one.ConnCount, UntilMs: one.ExpiresMs,
		})
	}
	return shown
}

// The paired devices of which something isn't reached.
func urTunPaired(paired []*sidecar.DaemonBridgePaired) []*sidecar.TunnelPaired {
	shown := []*sidecar.TunnelPaired{}
	for _, one := range paired {
		made := &sidecar.TunnelPaired{SidecarId: one.SidecarId.String(), IsRefused: one.Refused}
		for _, drop := range one.Dropped {
			made.LeftRoutes = append(made.LeftRoutes, drop.Prefix+" ("+drop.Reason+")")
		}
		if one.MeetsSidecarId != nil && one.MoverSidecarId != nil {
			made.MeetsSidecarId, made.MoverSidecarId = one.MeetsSidecarId.String(), one.MoverSidecarId.String()
		}
		if made.IsRefused || 0 < len(made.LeftRoutes) || made.MeetsSidecarId != "" {
			shown = append(shown, made)
		}
	}
	return shown
}

// The kinds of what the bridge holds back, and of what it refused of the network's state, each once.
func urTunAlarms(status device.BridgeStatus) []string {
	kinds := []string{}
	for _, alarm := range status.Alarms {
		kinds = append(kinds, string(alarm.Kind))
	}
	for _, alarm := range status.PostureAlarms {
		kinds = append(kinds, string(alarm.Kind))
	}
	if status.Overdue != nil {
		kinds = append(kinds, string(device.PostureAlarmCompileOverdue))
	}
	slices.Sort(kinds)
	return slices.Compact(kinds)
}

// Each block that networkId has with another network of this device.
func (self *urBridgeDaemon) shownSharedBlocks(networkId sidecar.Id) []*sidecar.TunnelSharedBlock {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shown := []*sidecar.TunnelSharedBlock{}
	for _, shared := range self.sharedBlocks {
		switch networkId {
		case shared.NetworkId:
			shown = append(shown, &sidecar.TunnelSharedBlock{Block: shared.Block.String(), NetworkId: shared.OwnerNetworkId.String()})
		case shared.OwnerNetworkId:
			shown = append(shown, &sidecar.TunnelSharedBlock{Block: shared.Block.String(), NetworkId: shared.NetworkId.String(), IsFirst: true})
		}
	}
	return shown
}

// The person's choices for network, as they hold while the tunnel is down too; nil where they don't read.
func (self *urBridgeDaemon) shownDefault(network *urBridgeNetwork, status device.BridgeStatus) *sidecar.TunnelDefaultChoice {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	choices, err := self.choicesWithLock(network, nil)
	if err != nil {
		return nil
	}
	return &sidecar.TunnelDefaultChoice{IsEgress: choices.DefaultEgress, IsEgressRequired: urTunDefaultEgressRequired(status), IsLocal: choices.RouteLocal}
}

// Marks the subnets and exits that one of rules, which bridge_list answers with, has in force.
func urTunMarkListed(view *sidecar.TunnelView, rules []*sidecar.DaemonBridgeRule) {
	isListed := func(prefix string, owners ...string) bool {
		return slices.ContainsFunc(rules, func(rule *sidecar.DaemonBridgeRule) bool {
			return rule.Kind == "route" && (rule.Exposed == prefix || slices.Contains(rule.Prefixes, prefix)) && slices.Contains(owners, rule.Owner.String())
		})
	}
	for _, one := range view.Devices {
		one.IsListedExit = one.IsExit && isListed("0.0.0.0/0", one.SidecarId)
	}
	if view.Carried != nil {
		for _, route := range view.Carried.Routes {
			route.IsListed = isListed(route.Of, route.Via...)
		}
	}
}

// A bridge that says how its links stand.
type urTunLinkedBridge interface {
	LinkStatuses() []device.BridgeLinkStatus
}

var _ urTunLinkedBridge = (*device.Bridge)(nil)

// Adds how the link to each device stands.
func urTunLinksOf(view *sidecar.TunnelView, tunBridge urTunBridge) {
	linked, ok := tunBridge.(urTunLinkedBridge)
	if !ok {
		return
	}
	devices := map[string]*sidecar.TunnelDevice{}
	for _, one := range view.Devices {
		one.Link = sidecar.TunnelLinkNone
		devices[one.SidecarId] = one
	}
	for _, link := range linked.LinkStatuses() {
		one := devices[sidecar.Id(link.SidecarId).String()]
		// one that is open tells more than another that isn't
		if one == nil || one.Link != sidecar.TunnelLinkNone && link.State == device.BridgeLinkNone {
			continue
		}
		one.Link, one.RoundTripMs = string(link.State), link.RoundTrip.Milliseconds()
		if !link.RetryAt.IsZero() {
			one.RetryMs = link.RetryAt.UnixMilli()
		}
		if !link.LastSentAt.IsZero() {
			one.SentMs = link.LastSentAt.UnixMilli()
		}
	}
}
