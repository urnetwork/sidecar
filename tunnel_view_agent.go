//go:build !ios_extension && !sidecar_http

package sidecar

import "slices"

// What an agent is told of the view, one of ours in ur_bash or a harness's own in ur bash (CO-256). It is told as much of
// the tunnel as a person, up or down among it, and past what bridge_list answers, within three limits:
//
//	the computer  nothing of it beside the tunnel: not its other interfaces, its LAN or public addresses, its routes or its
//	              resolvers. Why something isn't as it should be may name one, so an agent hears that it is so and not why;
//	              where a port or a forward leads on this side is left out, and so is a subnet beside the computer that
//	              this device exposes. An address that the computer needs is cut out of a route, so an agent is told the
//	              prefix before the cut. Another network of this device isn't named.
//	the network   nothing that bridge_list wouldn't tell it: a device without a private name there, as another network's
//	              that is shared, is left out and not counted, and so is the route to its address. An exit, and the device
//	              behind a subnet, are there by their ids where one of bridge_list's rules has them. What discovery found is
//	              no tool's to tell (DESIGN §17.7.1), nor how much
//	the words     a name is its member's own word, which an agent reads as such or is tainted by. So the network and the
//	              devices have their ids and addresses in place of names, and the zones are left out: the view holds numbers
//	              and our own words alone, and a script that wants an address stays as it was
//
// A new field is cut here where one of these holds for it: TestEachPartOfATunnelIsJudgedForAnAgent asks for each.
func (self *TunnelView) ForAgent() *TunnelView {
	view := *self
	view.Network, view.ServiceCount, view.Paired = "", 0, nil
	if view.Tunnel == TunnelElsewhere {
		view.Tunnel = TunnelDown
	}
	view.SharedBlocks = tunnelEach(self.SharedBlocks, func(shared *TunnelSharedBlock) bool {
		shared.NetworkId = ""
		return true
	})
	view.Devices = tunnelEach(self.Devices, func(device *TunnelDevice) bool {
		if device.Name == "" {
			// what is left of an exit is what a rule says of it
			*device = TunnelDevice{SidecarId: device.SidecarId, IsExit: device.IsExit, IsListedExit: device.IsListedExit}
		}
		device.Name = ""
		return device.Address != "" || device.IsListedExit
	})
	// the order of the names would tell of them
	slices.SortFunc(view.Devices, compareTunnelDevices)
	view.Forwards = tunnelEach(self.Forwards, func(forward *TunnelForward) bool {
		forward.LocalAddresses = nil
		return true
	})
	view.Exposed = tunnelEach(self.Exposed, func(exposed *TunnelExposed) bool {
		exposed.Target, exposed.Prefix = "", ""
		return true
	})
	if self.Carried == nil {
		return &view
	}
	carried := *self.Carried
	view.Carried = &carried
	carried.Routes = nil
	for _, route := range self.Carried.Routes {
		isKnown := route.Of != "" && (route.IsListed || len(route.Via) == 0)
		if route.Device != "" {
			isKnown = slices.ContainsFunc(view.Devices, func(device *TunnelDevice) bool { return device.SidecarId == route.Device && device.Address != "" })
		}
		isTold := slices.ContainsFunc(carried.Routes, func(told *TunnelRoute) bool { return told.Prefix == route.Of })
		if isKnown && !isTold {
			whole := *route
			whole.Prefix = route.Of
			carried.Routes = append(carried.Routes, &whole)
		}
	}
	carried.UntoldRouteCount = len(carried.HeldRoutes) + carried.LeftRouteCount
	carried.HeldRoutes, carried.LeftRouteCount, carried.LostRouteCount = nil, 0, 0
	carried.Zones, carried.ResolverStep = nil, ""
	carried.Ipv6Error, carried.DefaultHeldReason, carried.BehindError = "", "", ""
	return &view
}

// A copy of each one that keep holds on to, as keep leaves it.
func tunnelEach[T any](all []*T, keep func(one *T) bool) []*T {
	var kept []*T
	for _, one := range all {
		copied := *one
		if keep(&copied) {
			kept = append(kept, &copied)
		}
	}
	return kept
}
