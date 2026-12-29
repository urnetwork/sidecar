// tun.status, which ifconfig in ur bash shows (DESIGN-COMPUTE §61.4; CO-254): ur's tunnel for the call's network, up or
// not, and this device's place in that network. It changes nothing, and says nothing of the computer's own interfaces:
// a reason that may name one, as why the exits are held, stays with ur tun.
//
// An agent's shell is told what bridge.status, tun.ip and bridge.devices tell it: the bridge's state and what it waits
// for, the blocks, the device's addresses, the egress mode, and whether the tunnel carries the network. The routes, the
// names, where default traffic goes and what went through are the person's to see.

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"maps"
	"net/netip"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const urMethodTunStatus = "tun.status"

// tun.status over bridges, with what the person calls a network.
func urTunStatusMethod(bridges *urBridgeDaemon, networkName func(networkId sidecar.Id) string) *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{
		Name:    urMethodTunStatus,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urTunParams{}
			if err := decodeUrParams(call, params); err != nil || *params != (urTunParams{Network: params.Network}) {
				return nil, errors.New("tun.status takes a network")
			}
			view, err := bridges.tunnelView(call.NetworkId, call.Sidecar, urTunUnderHarness(ctx, call))
			if err != nil {
				return nil, err
			}
			view.Network = networkName(call.NetworkId)
			return view, nil
		},
	}
}

// The tunnel's view for networkId, as the one who asks may see it.
func (self *urBridgeDaemon) tunnelView(networkId sidecar.Id, running *sidecar.Sidecar, underHarness bool) (*sidecar.TunnelView, error) {
	network, err := self.bridgeNetwork(networkId, running)
	if err != nil {
		return nil, err
	}
	list := urBridgeListOf(networkId, sidecar.Id{}, network.bridge.Status(), nil)
	view := &sidecar.TunnelView{
		Name: urTunDeviceName(self.instance, self.settings.DeviceNameByteCount), Mtu: self.settings.Mtu, Tunnel: sidecar.TunnelDown,
		State: list.State, Waits: slices.Sorted(maps.Keys(list.Waits)), Block: list.Block, PreviousBlock: list.PreviousBlock,
		Addresses: list.Addresses, EgressMode: list.EgressMode,
	}
	status := self.tunStatus()
	switch {
	case status != nil && status.NetworkId == networkId:
		view.Tunnel = sidecar.TunnelUp
	case underHarness:
	case status != nil:
		view.Tunnel = sidecar.TunnelElsewhere
	case self.system == nil:
		view.Tunnel = sidecar.TunnelNone
	}
	if underHarness || view.Tunnel != sidecar.TunnelUp {
		return view, nil
	}
	// the name that the platform gave it, and the addresses that are on it
	view.Name, view.Addresses = status.Device, status.Addresses
	view.Carried = &sidecar.TunnelCarried{
		Routes: status.Routes, Ipv6Address: status.TranslatorAddress, Resolver: status.Resolver, Zones: status.Zones, ResolverUnset: status.ResolverStep != "",
		DefaultTraffic: status.DefaultTraffic, DefaultHeld: status.ExitsHeld,
		Received: sidecar.TunnelTraffic{PacketCount: status.WrittenCount, ByteCount: status.WrittenByteCount, ErrorCount: status.WriteErrorCount},
		Sent: sidecar.TunnelTraffic{PacketCount: status.ReadCount, ByteCount: status.ReadByteCount,
			DroppedCount: status.RefusedCount + status.DefaultCount + status.WithheldCount},
	}
	if status.DefaultTraffic == urTunDefaultTrafficEgress {
		if view.Carried.Exits, err = urTunExitNames(network.bridge.Decision().BridgeState); err != nil {
			return nil, err
		}
	}
	return view, nil
}

// The devices that state sends default traffic out by, each by its private name, else its address, else its id. None
// where it names no exits.
func urTunExitNames(state *bridge.BridgeState) ([]string, error) {
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
		return nil, err
	}
	addressNames, sidecarAddresses := map[uint32]string{}, map[string]uint32{}
	for name, address := range state.GetNames() {
		if known := addressNames[address]; known == "" || name < known {
			addressNames[address] = name
		}
	}
	for _, entry := range rules.GetEntries() {
		for _, link := range entry.GetLinks() {
			// an overlay address's own link, and no route's
			if entry.GetPrefix().GetLength() == 32 && len(link.GetRuleId()) == 0 && len(link.GetShareId()) == 0 {
				sidecarAddresses[string(link.GetTargetSidecarId())] = entry.GetPrefix().GetAddress()
			}
		}
	}
	names := []string{}
	for _, exit := range rules.GetEgress().GetExits() {
		address, ok := sidecarAddresses[string(exit.GetTargetSidecarId())]
		name := addressNames[address]
		if ok && name == "" {
			name = netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, address))).String()
		}
		if !ok {
			sidecarId, err := sidecar.IdFromBytes(exit.GetTargetSidecarId())
			if err != nil {
				return nil, err
			}
			name = sidecarId.String()
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}
