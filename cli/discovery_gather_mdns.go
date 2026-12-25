//go:build linux || windows

// §17.7.1's gatherer on Linux and Windows (owner decision 778): the sidecar's own mDNS querier
// (discovery_mdns_gather.go) over UDP 5353, shared with the platform's responder, on each interface that is up,
// multicast-capable and not point-to-point, never loopback, ur tun's link or another tun (discovery_links.go).
//
//	sockets  one per link, joined to 224.0.0.251 on its interface, with TTL 255 (RFC 6762 §11)
//	loopback on, so this host's own responder, Avahi or Windows', hears the querier's questions and the querier its
//	         answers: a service this host announces by mDNS is gathered as own whether or not another device asks
//	way      Linux hands a socket each group's datagrams from every interface any socket of the host joined it on, ur
//	         tun's link among them, so each datagram's interface and destination are read with it and judged; Windows
//	         delivers a joined interface's alone and says neither, so its source's address is judged

package main

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"

	"github.com/urnetwork/sidecar"
)

func init() {
	urDiscoveryGathererOf = func(log sidecar.Logger, settings *sidecar.BridgeDiscoverySettings) sidecar.BridgeDiscoveryGatherer {
		return &urMdnsGatherer{
			log:            log,
			settings:       settings,
			queries:        defaultUrMdnsSettings(),
			clock:          sidecar.RealClock{},
			links:          urMdnsLinks,
			open:           openUrMdnsLink,
			localAddresses: urMdnsLocalAddresses,
		}
	}
}

// The file's socket on one link.
type urMdnsUdpConn struct {
	conn       *net.UDPConn
	packetConn *ipv4.PacketConn
}

// Opens the socket on link (the file's rows).
func openUrMdnsLink(link urMdnsLink) (urMdnsLinkConn, error) {
	iface := link.iface
	conn, err := net.ListenMulticastUDP("udp4", &iface, net.UDPAddrFromAddrPort(urMdnsGroup))
	if err != nil {
		return nil, err
	}
	packetConn := ipv4.NewPacketConn(conn)
	packetConn.SetMulticastInterface(&iface)
	packetConn.SetMulticastTTL(urMdnsProxyHopLimit)
	packetConn.SetMulticastLoopback(true)
	// refused on Windows (the way row)
	packetConn.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
	return &urMdnsUdpConn{conn: conn, packetConn: packetConn}, nil
}

// urMdnsLinkConn: one datagram and what the platform says of its way.
func (self *urMdnsUdpConn) Read(buffer []byte) (int, urMdnsWay, error) {
	n, control, source, err := self.packetConn.ReadFrom(buffer)
	if err != nil {
		return 0, urMdnsWay{}, err
	}
	way := urMdnsWay{}
	if address, ok := source.(*net.UDPAddr); ok {
		way.source = address.AddrPort()
	}
	if control != nil {
		way.index = control.IfIndex
		if destination, ok := netip.AddrFromSlice(control.Dst); ok {
			way.destination = destination.Unmap()
		}
	}
	return n, way, nil
}

// urMdnsLinkConn: one message to mDNS's group.
func (self *urMdnsUdpConn) Write(message []byte) error {
	_, err := self.conn.WriteToUDPAddrPort(message, urMdnsGroup)
	return err
}

// urMdnsLinkConn: ends the socket and its reads.
func (self *urMdnsUdpConn) Close() error {
	return self.conn.Close()
}
