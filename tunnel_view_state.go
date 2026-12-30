//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Adds what a state of the network gives this device: the devices that it reaches, its exits and what it exposes; and
// routes, those that the tunnel has, where it is up. A device's name is the one that bridge_list answers with, so one
// without it is one that an agent isn't told of. Rules that don't read give nothing: the bridge holds none of them then,
// and has an alarm that says so.
func (self *TunnelView) SetState(state *bridge.BridgeState, routes []string) {
	rules := tunnelRules(state)
	self.NameCount = len(state.GetNames())
	self.setDevices(rules, state.GetNames())
	self.Exposed = tunnelExposed(rules)
	if self.Carried == nil {
		return
	}
	self.Carried.Routes = nil
	for _, text := range routes {
		if prefix, err := netip.ParsePrefix(text); err == nil {
			self.Carried.Routes = append(self.Carried.Routes, tunnelRouteOf(rules, prefix))
		}
	}
}

// The state's rules, none where they don't read.
func tunnelRules(state *bridge.BridgeState) *bridge.BridgeRules {
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
		return &bridge.BridgeRules{}
	}
	return rules
}

// Sets Devices from the rules: those with a link for an address of their own, and the exits. Named ones come first, by
// name.
func (self *TunnelView) setDevices(rules *bridge.BridgeRules, names map[string]uint32) {
	addressNames := map[uint32]string{}
	for name, address := range names {
		if known := addressNames[address]; known == "" || name < known {
			addressNames[address] = name
		}
	}
	// a device of this network and one that is shared can't be the same
	devices := map[string]*TunnelDevice{}
	device := func(link *bridge.BridgeRuleLink) *TunnelDevice {
		key := string(link.GetTargetSidecarId())
		if devices[key] == nil {
			devices[key] = &TunnelDevice{SidecarId: tunnelTarget(link), IsShared: 0 < len(link.GetShareId())}
		}
		return devices[key]
	}
	block, hasBlock := tunnelPrefix(rules.GetBlock())
	for _, entry := range rules.GetEntries() {
		prefix, ok := tunnelPrefix(entry.GetPrefix())
		if !ok || !prefix.IsSingleIP() {
			continue
		}
		for _, link := range entry.GetLinks() {
			// a route of one address isn't its device's own, and a link that drains is on its way out
			if link.GetDrainingSince() != 0 || 0 < len(link.GetRuleId()) && len(link.GetShareId()) == 0 {
				continue
			}
			one := device(link)
			// while a block replaces another a device has an address in each
			if known, err := netip.ParseAddr(one.Address); err != nil || hasBlock && block.Contains(prefix.Addr()) && !block.Contains(known) {
				one.Address = prefix.Addr().String()
				if !one.IsShared {
					one.Name = addressNames[entry.GetPrefix().GetAddress()]
				}
			}
			one.IsDirect = one.IsDirect || link.GetDirect()
		}
	}
	for _, link := range rules.GetEgress().GetExits() {
		one := device(link)
		one.IsExit, one.IsDirect = true, one.IsDirect || link.GetDirect()
	}
	self.Devices = nil
	for _, one := range devices {
		self.Devices = append(self.Devices, one)
	}
	slices.SortFunc(self.Devices, func(a *TunnelDevice, b *TunnelDevice) int {
		// those with a name first
		return cmp.Or(cmp.Compare(min(len(b.Name), 1), min(len(a.Name), 1)), cmp.Compare(a.Name, b.Name), compareTunnelDevices(a, b))
	})
}

// The id of the device that a link leads to, "" for one that is none.
func tunnelTarget(link *bridge.BridgeRuleLink) string {
	sidecarId, err := IdFromBytes(link.GetTargetSidecarId())
	if err != nil {
		return ""
	}
	return sidecarId.String()
}

// By address, those without one last, and by id.
func compareTunnelDevices(a *TunnelDevice, b *TunnelDevice) int {
	aAddress, _ := netip.ParseAddr(a.Address)
	bAddress, _ := netip.ParseAddr(b.Address)
	if aAddress.IsValid() != bAddress.IsValid() {
		if aAddress.IsValid() {
			return -1
		}
		return 1
	}
	return cmp.Or(aAddress.Compare(bAddress), cmp.Compare(a.SidecarId, b.SidecarId))
}

// What the rules in force open of this device.
func tunnelExposed(rules *bridge.BridgeRules) []*TunnelExposed {
	exposed := []*TunnelExposed{}
	for _, one := range rules.GetMaps() {
		if one.GetDrainingSince() != 0 {
			continue
		}
		made := &TunnelExposed{Id: hex.EncodeToString(one.GetMapId()), Kind: TunnelExposedPort, UntilMs: one.GetExpires()}
		protocolName := map[uint32]string{1: "icmp", 6: "tcp", 17: "udp"}[one.GetProtocol()]
		for _, ports := range one.GetPorts() {
			text := protocolName + ":" + strconv.FormatUint(uint64(ports.GetFirst()), 10)
			if ports.GetFirst() < ports.GetLast() {
				text += "-" + strconv.FormatUint(uint64(ports.GetLast()), 10)
			}
			made.Ports = append(made.Ports, text)
		}
		if len(made.Ports) == 0 {
			made.Ports = []string{protocolName}
		}
		if target, ok := netip.AddrFromSlice(one.GetTarget()); ok {
			made.Target = target.Unmap().String()
			if port := one.GetTargetPort(); port != 0 {
				made.Target = netip.AddrPortFrom(target.Unmap(), uint16(port)).String()
			}
		}
		exposed = append(exposed, made)
	}
	for _, one := range rules.GetServed() {
		if one.GetDrainingSince() != 0 {
			continue
		}
		made := &TunnelExposed{Id: hex.EncodeToString(one.GetRouteId()), Kind: TunnelExposedSubnet}
		if one.GetKind() == bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT {
			made.Kind = TunnelExposedExit
		} else {
			if prefix, ok := tunnelPrefix(one.GetPrefix()); ok {
				made.Prefix = prefix.String()
			}
			if prefix, ok := tunnelPrefix(one.GetExposedPrefix()); ok {
				made.Exposed = prefix.String()
			}
		}
		exposed = append(exposed, made)
	}
	return exposed
}

// The route with the narrowest prefix of the network's that holds it: a device's address, a subnet, or a whole block, which
// a route for one address alone isn't a part of but for the resolver's.
func tunnelRouteOf(rules *bridge.BridgeRules, prefix netip.Prefix) *TunnelRoute {
	route := &TunnelRoute{Prefix: prefix.String()}
	covers := func(outer netip.Prefix) bool { return outer.Bits() <= prefix.Bits() && outer.Contains(prefix.Addr()) }
	var narrowest *bridge.BridgeRuleEntry
	for _, entry := range rules.GetEntries() {
		of, ok := tunnelPrefix(entry.GetPrefix())
		if ok && entry.GetKind() == bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK && covers(of) &&
			(narrowest == nil || narrowest.GetPrefix().GetLength() < entry.GetPrefix().GetLength()) {
			narrowest, route.Of = entry, of.String()
		}
	}
	for _, link := range narrowest.GetLinks() {
		switch {
		case len(link.GetRuleId()) == 0 || 0 < len(link.GetShareId()):
			route.Device = tunnelTarget(link)
		case link.GetDrainingSince() == 0:
			route.Via = append(route.Via, tunnelTarget(link))
		}
	}
	if narrowest != nil {
		return route
	}
	for _, wire := range []*bridge.BridgeIpv4Prefix{rules.GetBlock(), rules.GetPreviousBlock()} {
		block, ok := tunnelPrefix(wire)
		if !ok || !covers(block) {
			continue
		}
		octets := block.Addr().As4()
		switch resolver := []byte{octets[0], octets[1], 0, tunnelResolverHost}; {
		case !prefix.IsSingleIP():
			route.Of = block.String()
		case bytes.Equal(prefix.Addr().AsSlice(), resolver):
			route.Of = route.Prefix
		}
	}
	return route
}

// The last part of the resolver's address in a block: 100.80.0.53.
const tunnelResolverHost = 53

// The prefix as netip has it, false for none or one that isn't valid.
func tunnelPrefix(wire *bridge.BridgeIpv4Prefix) (netip.Prefix, bool) {
	if wire == nil {
		return netip.Prefix{}, false
	}
	prefix := netip.PrefixFrom(bridgeAddressOf(wire.GetAddress()), int(wire.GetLength()))
	return prefix, prefix.IsValid()
}
