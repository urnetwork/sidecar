package scriptevs

import (
	"net/netip"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
)

// The interface's name on a device that has no tunnel of its own to name.
const tunnelName = "ur"

// What ifconfig shows of ur's tunnel: the one interface, up or not, and after what the real one prints a line for each
// thing of ur's that is known. Each line begins with its name and has two spaces between its parts, as the real ones do.
func Interfaces(view *sidecar.TunnelView) []*bash.Interface {
	made := &bash.Interface{Name: view.Name, IsUp: view.Tunnel == sidecar.TunnelUp, Mtu: view.Mtu}
	if made.Name == "" {
		made.Name = tunnelName
	}
	for _, text := range view.Addresses {
		if address, err := netip.ParseAddr(text); err == nil {
			made.Addresses = append(made.Addresses, netip.PrefixFrom(address, networkBits(address, view.Block, view.PreviousBlock)))
		}
	}
	note := func(words ...string) {
		// a name in it is somebody's words, and stays on its line
		made.Notes = append(made.Notes, sidecar.HarnessSanitizeLine(strings.Join(words, " ")))
	}
	if view.Network != "" {
		note("network", view.Network)
	}
	switch {
	case view.PreviousBlock != "":
		note("block", view.Block+" ", "replaces", view.PreviousBlock)
	case view.Block != "":
		note("block", view.Block)
	}
	if view.Block != "" && len(view.Addresses) == 0 {
		note("address none: a person claims one with ur tun ip auto")
	}
	if carried := view.Carried; carried != nil {
		if address, err := netip.ParseAddr(carried.Ipv6Address); err == nil {
			made.Addresses = append(made.Addresses, netip.PrefixFrom(address, address.BitLen()))
		}
		made.Received, made.Sent = traffic(&carried.Received), traffic(&carried.Sent)
		if carried.Resolver != "" {
			unset := ""
			if carried.ResolverUnset {
				unset = "  not asked by this computer: ur tun says why"
			}
			note("resolver", carried.Resolver+" ", "zones", strings.Join(carried.Zones, " ")+unset)
		}
		for _, route := range carried.Routes {
			note("route", route)
		}
		if words := defaultWords(view.EgressMode, carried); words != "" {
			note("default", words)
		}
	} else if view.EgressMode != "" {
		note("egress", view.EgressMode)
	}
	switch {
	case view.State != "" && 0 < len(view.Waits):
		note("bridge", view.State+" ", "waits for", strings.Join(view.Waits, " "))
	case view.State != "":
		note("bridge", view.State)
	}
	switch view.Tunnel {
	case sidecar.TunnelUp:
		if view.Carried == nil {
			note("tunnel up: a person sees its routes, names and default traffic")
		}
	case sidecar.TunnelDown:
		note("tunnel down: a person brings it up with ur tun")
	case sidecar.TunnelElsewhere:
		note("tunnel carries another network: a person ends that with ur tun down")
	case sidecar.TunnelNone:
		note("tunnel none: ur has none on this system")
	default:
		note("tunnel for a person to see and to bring up: ur tun, or the VPN of the URnetwork app")
	}
	return []*bash.Interface{made}
}

// The length of the block that an address is in, and its own for one that is in neither.
func networkBits(address netip.Addr, blocks ...string) int {
	for _, text := range blocks {
		if block, err := netip.ParsePrefix(text); err == nil && block.Contains(address) {
			return block.Bits()
		}
	}
	return address.BitLen()
}

func traffic(counted *sidecar.TunnelTraffic) *bash.Traffic {
	return &bash.Traffic{PacketCount: counted.PacketCount, ByteCount: counted.ByteCount, ErrorCount: counted.ErrorCount, DroppedCount: counted.DroppedCount}
}

// Where default traffic goes: by an exit, the way it went without a tunnel, or nowhere.
func defaultWords(egressMode string, carried *sidecar.TunnelCarried) string {
	const own = "by this computer's own way"
	switch {
	case carried.DefaultHeld:
		return own + ": the exits are held, and ur tun says why"
	case carried.DefaultTraffic == "egress" && 0 < len(carried.Exits):
		return "via " + strings.Join(carried.Exits, " ")
	case carried.DefaultTraffic == "egress":
		return "via a public exit"
	case carried.DefaultTraffic == "refused" && egressMode == "exits":
		return "refused: no exit is usable now"
	case carried.DefaultTraffic == "refused":
		return "refused: there is no exit"
	case carried.DefaultTraffic == "local" && egressMode == "exits":
		return own + ": no exit is usable now"
	case carried.DefaultTraffic == "local", carried.DefaultTraffic == "off":
		return own
	}
	return ""
}
