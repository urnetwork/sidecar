//go:build darwin

// This host's own addresses on macOS, for Bridge.SetLocalAddresses (§17.4's carve, §18.6's SetBridgeLocalAddresses;
// BRIDGE-M6-06): connect.LocalIpv4Networks sees only interface subnets, so the carve also needs the gateways and the
// resolvers the physical path uses.
//
//	interfaces  every address of every interface but the tun's own, both families: rule 0 reads them all as this
//	            device's own (D-BRIDGE-19), and the export carves the IPv4 ones
//	gateways    every next hop of every route not through the tun, from the routing table
//	resolvers   the nameservers of /etc/resolv.conf, which configd keeps for the primary service, and of each file in
//	            /etc/resolver but the tun's own. Those files are root's, and no network has a say in them
//
// bridge_local.go says which gateways and resolvers count in the network's own ranges. What a person loses by that here is
// the internet, where the router itself has an address that goes into the tunnel: xnu looks it up like any other (route.c's
// route_to_gwroute), and an interface without neighbors has none. That is by reading alone: nobody has seen it yet.
// mDNSResponder, which asks for all programs but the few that ask by themselves, asks by the interface whose DNS server it
// is, past the tunnel.
//
// The watch is a routing socket, each address, route or link message a change; a resolver file that changes with no
// route or address is the tun's LocalPollInterval's to see. A second one hears of routes that go away (WatchExits).

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// This host's addresses: every interface's but name's, every gateway not through name, and every resolver, but
// exclude, sorted with no repeats.
func (self *urTunDarwinSystem) LocalAddresses(name string, own []netip.Prefix, exclude []netip.Addr) ([]netip.Addr, urTunLocalLoss, error) {
	ownIndex, _ := self.interfaceIndex(name)
	local := newUrTunLocal(own, exclude)
	links, err := net.Interfaces()
	if err != nil {
		return nil, urTunLocalLoss{}, err
	}
	for _, link := range links {
		if link.Name == name {
			continue
		}
		linkAddresses, err := link.Addrs()
		if err != nil {
			continue
		}
		for _, linkAddress := range linkAddresses {
			if network, ok := linkAddress.(*net.IPNet); ok {
				if address, ok := netip.AddrFromSlice(network.IP); ok {
					bits, _ := network.Mask.Size()
					local.addOwn(uint64(link.Index), address, bits)
				}
			}
		}
	}
	routes, err := self.kernel.Routes()
	if err != nil {
		return nil, urTunLocalLoss{}, err
	}
	for _, held := range routes {
		if ownIndex != 0 && held.index == ownIndex {
			continue
		}
		if held.gateway.IsValid() {
			local.addRouter(uint64(held.index), held.dst, held.gateway)
		}
	}
	for _, resolver := range urReadResolvConf(self.resolvConfPath) {
		local.addResolver(resolver)
	}
	for _, resolver := range urTunDarwinScopedResolvers(self.resolverDirectory) {
		local.add(resolver)
	}
	loss := urTunLocalLoss{}
	for _, held := range routes {
		// a socket bound to an interface takes that one's own default route, and all others this
		if held.index != ownIndex && held.dst.Bits() == 0 && held.flags&unix.RTF_IFSCOPE == 0 && local.isTaken(held.gateway) {
			loss.router = held.gateway
		}
	}
	return local.sorted(), loss, nil
}

// Calls changed on each address, route or link message of the routing socket until ctx ends, and once as soon as it
// watches, for whatever changed before. A receive queue that overflowed lost changes, so it counts as one.
func (self *urTunDarwinSystem) WatchLocal(ctx context.Context, changed func()) error {
	return urTunDarwinNotices(ctx, urTunDarwinLocalChange, changed)
}

// Calls lost as soon as a route goes that anybody may have taken off the utun, until ctx ends (urTunExitsWatchSystem). The
// message needn't name the interface, so one of another's counts too.
func (self *urTunDarwinSystem) WatchExits(ctx context.Context, lost func()) error {
	return urTunDarwinNotices(ctx, urTunDarwinRouteGone, lost)
}

// Whether a routing message says that a route went, but a cached one or a neighbor's, which come and go all the time.
func urTunDarwinRouteGone(message []byte) bool {
	// rt_msghdr: its length, version and type, the interface, and at 8 the route's flags
	const typeOffset, flagsOffset = 3, 8
	if len(message) < flagsOffset+4 {
		return true
	}
	return message[typeOffset] == unix.RTM_DELETE &&
		binary.NativeEndian.Uint32(message[flagsOffset:])&urTunDarwinCachedRouteFlags == 0
}

// Calls changed on each message of the routing socket that matters until ctx ends, and once as soon as it listens and after
// a receive queue that overflowed, for what went unheard.
func urTunDarwinNotices(ctx context.Context, matters func(message []byte) bool, changed func()) error {
	fd, err := urTunDarwinSocket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	// non-blocking, so the runtime's poller reads it and a close ends a read
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return err
	}
	file := os.NewFile(uintptr(fd), "route")
	defer file.Close()
	stop := context.AfterFunc(ctx, func() {
		file.Close()
	})
	defer stop()
	changed()
	message := make([]byte, os.Getpagesize())
	for {
		n, err := file.Read(message)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case errors.Is(err, unix.ENOBUFS):
			changed()
		case err != nil:
			return err
		case matters(message[:n]):
			changed()
		}
	}
}

// Whether a routing message is a change of an address, a route or a link, and not a neighbor's resolution or a miss.
func urTunDarwinLocalChange(message []byte) bool {
	// rt_msghdr, ifa_msghdr and if_msghdr each begin with their length, version and type
	const typeOffset = 3
	if len(message) <= typeOffset {
		return true
	}
	switch message[typeOffset] {
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE, unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO:
		return true
	}
	return false
}
