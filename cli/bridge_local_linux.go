//go:build linux

// This host's own addresses on Linux, for Bridge.SetLocalAddresses (§17.4's carve, §18.6's SetBridgeLocalAddresses;
// BRIDGE-M4-18): connect.LocalIpv4Networks sees only interface subnets, so the carve also needs the gateways and the
// resolvers the physical path uses.
//
//	interfaces  every address of every interface but the tun's own, from rtnetlink, both families: rule 0 reads them
//	            all as this device's own (D-BRIDGE-19), and the export carves the IPv4 ones
//	gateways    every next hop of every route not through the tun, in every table
//	resolvers   the nameservers of /etc/resolv.conf and of systemd-resolved's uplink file, where it runs
//
// bridge_local.go says which gateways and resolvers count in the network's own ranges. What a person loses by that here are
// names, where /etc/resolv.conf itself has the network's DNS server: the C library asks it by the routes, while
// systemd-resolved asks by the interface whose server it is, past the tunnel. A next hop needs no route.
//
// The watch is a NETLINK_ROUTE socket on the link, address and route groups of both families, each message a change;
// a resolver file that changes with no route or address is the tun's LocalPollInterval's to see. A second one, on the rule
// and route groups, hears of what keeps the host's default traffic on the tun going away (WatchExits).

package cli

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// systemd-resolved's list of its uplinks, which its stub's own file hides; the system's is bridge_dns.go's.
const urResolvedUplinkConfPath = "/run/systemd/resolve/resolv.conf"

// This host's addresses: every interface's but name's, every gateway not through name, and every resolver, but
// exclude, sorted with no repeats.
func (self *urTunLinuxSystem) LocalAddresses(name string, own []netip.Prefix, exclude []netip.Addr) ([]netip.Addr, urTunLocalLoss, error) {
	addresses, err := urTunLinuxAddresses()
	if err != nil {
		return nil, urTunLocalLoss{}, err
	}
	routes, err := urTunLinuxRoutes(unix.AF_UNSPEC)
	if err != nil {
		return nil, urTunLocalLoss{}, err
	}
	local, loss := urTunLinuxLocal(newUrTunLocal(own, exclude), urTunLinuxIndex(name), addresses, routes,
		urReadResolvConf(urResolvConfPath), urReadResolvConf(urResolvedUplinkConfPath))
	return local, loss, nil
}

// What local gets of the kernel's tables, the servers that programs ask by themselves and those that systemd-resolved asks,
// without the interface ownIndex.
func urTunLinuxLocal(local *urTunLocal, ownIndex int, addresses []urTunLinuxAddress, routes []urTunLinuxRoute,
	resolvers []netip.Addr, uplinks []netip.Addr) ([]netip.Addr, urTunLocalLoss) {
	for _, held := range addresses {
		if held.index != ownIndex {
			local.addOwn(uint64(held.index), held.address, held.bits)
		}
	}
	for _, route := range routes {
		if ownIndex != 0 && slices.Contains(route.oifs, ownIndex) {
			continue
		}
		// a route with several next hops says for none which interface is whose
		for _, index := range route.oifs {
			for _, gateway := range route.gateways {
				local.addRouter(uint64(index), route.dst, gateway)
			}
		}
	}
	for _, resolver := range slices.Concat(resolvers, uplinks) {
		local.addResolver(resolver)
	}
	return local.sorted(), urTunLocalLoss{resolvers: local.takenResolvers(resolvers)}
}

// Calls changed on each link, address or route message of either family until ctx ends, and once as soon as it
// watches, for whatever changed before. A receive queue that overflowed lost changes, so it counts as one.
func (self *urTunLinuxSystem) WatchLocal(ctx context.Context, changed func()) error {
	groups := uint32(unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_IFADDR |
		unix.RTMGRP_IPV6_ROUTE)
	return urTunLinuxNotices(ctx, groups, func([]byte) { changed() })
}

// Calls lost as soon as anybody takes off a rule, or a route of the exits' table, until ctx ends
// (urTunExitsWatchSystem).
func (self *urTunLinuxSystem) WatchExits(ctx context.Context, lost func()) error {
	groups := uint32(unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE | 1<<(unix.RTNLGRP_IPV4_RULE-1) | 1<<(unix.RTNLGRP_IPV6_RULE-1))
	return urTunLinuxNotices(ctx, groups, func(notice []byte) {
		if urTunLinuxExitsLost(notice, self.settings.ExitsTable) {
			lost()
		}
	})
}

// Whether a notice says that a rule went, or a route of table. One that doesn't read counts, and so does an empty one,
// which stands for those nobody heard.
func urTunLinuxExitsLost(notice []byte, table uint32) bool {
	messages, err := syscall.ParseNetlinkMessage(notice)
	if err != nil || len(messages) == 0 {
		return true
	}
	return slices.ContainsFunc(messages, func(message syscall.NetlinkMessage) bool {
		switch message.Header.Type {
		case unix.RTM_DELRULE:
			return true
		case unix.RTM_DELROUTE:
			attributes, err := syscall.ParseNetlinkRouteAttr(&message)
			return err != nil || slices.ContainsFunc(attributes, func(attribute syscall.NetlinkRouteAttr) bool {
				return attribute.Attr.Type == unix.RTA_TABLE && bytes.Equal(attribute.Value, urNetlinkUint32(table))
			})
		}
		return false
	})
}

// Calls each with every notice of groups until ctx ends, and with nil as soon as it listens and after a receive queue that
// overflowed, for what went unheard.
func urTunLinuxNotices(ctx context.Context, groups uint32, each func(notice []byte)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return err
	}
	// non-blocking, so the runtime's poller reads it and a close ends a read
	file := os.NewFile(uintptr(fd), "netlink")
	defer file.Close()
	stop := context.AfterFunc(ctx, func() {
		file.Close()
	})
	defer stop()
	each(nil)
	message := make([]byte, os.Getpagesize())
	for {
		byteCount, err := file.Read(message)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && !errors.Is(err, unix.ENOBUFS) {
			return err
		}
		each(message[:max(0, byteCount)])
	}
}
