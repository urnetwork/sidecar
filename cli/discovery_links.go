// The links §17.7.1's gatherer reads on every platform (owner decision 778): each interface that is up,
// multicast-capable and not point-to-point, never loopback, ur tun's link or another tun, nor Apple's peer-to-peer
// links (AWDL and low-latency WLAN), which mDNSResponder leaves out of its own default browses as point-to-point; the
// IPv4 addresses the Linux and Windows querier finds on each; and this host's own, which name an instance its own.

package main

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The name prefixes of the links the gatherer never reads beside what their flags say: ur tun's, other tuns and
// VPNs', and Apple's peer-to-peer links. Identifiers of the platforms' naming, so constants.
var urDiscoveryExcludedLinkPrefixes = []string{"ur-", "tun", "utun", "wg", "tap", "ipsec", "ppp", "awdl", "llw"}

// Whether an interface is one the gatherer reads (the file's comment).
func urMdnsEligible(iface net.Interface) bool {
	flags := iface.Flags
	if flags&net.FlagUp == 0 || flags&net.FlagMulticast == 0 || flags&net.FlagLoopback != 0 || flags&net.FlagPointToPoint != 0 {
		return false
	}
	for _, prefix := range urDiscoveryExcludedLinkPrefixes {
		if strings.HasPrefix(iface.Name, prefix) {
			return false
		}
	}
	return true
}

// One link the Linux and Windows querier reads (discovery_mdns_gather.go): its interface and this host's IPv4 addresses
// on it, each with its on-link prefix.
type urMdnsLink struct {
	iface    net.Interface
	prefixes []netip.Prefix
}

// What makes a link the one it was at an earlier read: its interface and its addresses, so another network joined on
// one interface, whose devices are others, reads as another link.
func (self urMdnsLink) key() string {
	addresses := []string{}
	for _, prefix := range self.prefixes {
		addresses = append(addresses, prefix.String())
	}
	slices.Sort(addresses)
	return strconv.Itoa(self.iface.Index) + " " + self.iface.Name + " " + strings.Join(addresses, " ")
}

// The links the querier reads now: the eligible interfaces that hold an IPv4 address, without which a socket joins no
// IPv4 group there; one still waiting for its address is found at a later read.
func urMdnsLinks() ([]urMdnsLink, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	links := []urMdnsLink{}
	for _, iface := range interfaces {
		if !urMdnsEligible(iface) {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		link := urMdnsLink{iface: iface}
		for _, address := range addresses {
			if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr().Is4() {
				link.prefixes = append(link.prefixes, prefix)
			}
		}
		if 0 < len(link.prefixes) {
			links = append(links, link)
		}
	}
	return links, nil
}

// This host's own IPv4 addresses, which name an instance its own.
func urMdnsLocalAddresses() []netip.Addr {
	addresses := []netip.Addr{}
	interfaceAddresses, err := net.InterfaceAddrs()
	if err != nil {
		return addresses
	}
	for _, interfaceAddress := range interfaceAddresses {
		if prefix, err := netip.ParsePrefix(interfaceAddress.String()); err == nil && prefix.Addr().Is4() {
			addresses = append(addresses, prefix.Addr())
		}
	}
	return addresses
}
