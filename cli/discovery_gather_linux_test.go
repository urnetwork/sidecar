//go:build linux

// The querier's socket on a real Linux kernel (discovery_gather_mdns.go; §17.7.1), in tun_linux_test.go's isolated
// container, for which it needs no /dev/net/tun:
//
//	docker run --rm --name sidecar-test-tun-isolated --network none --cap-add NET_ADMIN -e UR_TUN_TEST_DEVICE=isolated \
//	    -v <dir>:/t:ro alpine:3.22 /t/cli.test -test.run TestUrMdnsLinuxSocket -test.v
//
// This host's own responder on the link hears the querier's question and the querier its answer, so a service the host
// announces is gathered whether or not another device asks; and what another interface's responder sends, which the
// kernel may hand every socket in the group, is not the link's.

package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestUrMdnsLinuxSocketHearsThisHostAndNoOtherLink(t *testing.T) {
	requireTunContainer(t, "isolated")
	system := newUrTunLinuxSystem(testUrTunSettings(), nil).(*urTunLinuxSystem)
	request := func(what string, messageType uint16, flags uint16, body []byte) {
		t.Helper()
		if err := system.request(messageType, flags, body); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	const create = unix.NLM_F_CREATE | unix.NLM_F_EXCL
	link := func(name string, address string) net.Interface {
		t.Helper()
		body := make([]byte, unix.SizeofIfInfomsg)
		body = append(body, urNetlinkAttribute(unix.IFLA_IFNAME, append([]byte(name), 0))...)
		body = append(body, urNetlinkAttribute(unix.IFLA_LINKINFO, urNetlinkAttribute(unix.IFLA_INFO_KIND, []byte("dummy")))...)
		request("the interface "+name, unix.RTM_NEWLINK, create, body)
		held, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			body := make([]byte, unix.SizeofIfInfomsg)
			binary.NativeEndian.PutUint32(body[4:8], uint32(held.Index))
			system.request(unix.RTM_DELLINK, 0, body)
		})
		request("the address "+address, unix.RTM_NEWADDR, create, urTunLinuxAddressBody(held.Index, netip.MustParseAddr(address)))
		body = make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(body[4:8], uint32(held.Index))
		binary.NativeEndian.PutUint32(body[8:12], unix.IFF_UP|unix.IFF_MULTICAST)
		binary.NativeEndian.PutUint32(body[12:16], unix.IFF_UP|unix.IFF_MULTICAST)
		request("the interface's state", unix.RTM_NEWLINK, 0, body)
		held, err = net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return *held
	}
	// this host's own responder on an interface, as Avahi's socket is there
	responder := func(iface net.Interface) (*net.UDPConn, *ipv4.PacketConn) {
		t.Helper()
		conn, err := net.ListenMulticastUDP("udp4", &iface, net.UDPAddrFromAddrPort(urMdnsGroup))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		packetConn := ipv4.NewPacketConn(conn)
		if err := packetConn.SetMulticastLoopback(true); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(urTestTimeout)); err != nil {
			t.Fatal(err)
		}
		return conn, packetConn
	}
	lan := link("lan0", "192.168.50.2")
	other := link("other0", "192.168.77.2")
	held := urMdnsLink{iface: lan, prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.50.2/24")}}
	conn, err := openUrMdnsLink(held)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.(*urMdnsUdpConn).conn.SetDeadline(time.Now().Add(urTestTimeout)); err != nil {
		t.Fatal(err)
	}
	lanResponder, _ := responder(lan)
	otherResponder, _ := responder(other)

	question := urMdnsBrowseQuery("_ipp._tcp", nil, defaultUrMdnsSettings().QueryByteCount)[0]
	if err := conn.Write(question); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, defaultUrMdnsSettings().MessageByteCount)
	for {
		n, _, err := lanResponder.ReadFromUDPAddrPort(buffer)
		if err != nil {
			t.Fatalf("this host's responder did not hear the question: %v", err)
		}
		if string(buffer[:n]) == string(question) {
			break
		}
	}
	remote := urMdnsTestResponseOf(t, "Remote Printer", "printer-host-a", "192.168.77.20", 4500)
	own := urMdnsTestResponseOf(t, "Own Printer", "this-host", "192.168.50.2", 4500)
	if _, err := otherResponder.WriteToUDPAddrPort(remote, urMdnsGroup); err != nil {
		t.Fatal(err)
	}
	if _, err := lanResponder.WriteToUDPAddrPort(own, urMdnsGroup); err != nil {
		t.Fatal(err)
	}
	for {
		n, way, err := conn.Read(buffer)
		if err != nil {
			t.Fatalf("the querier did not hear this host's responder: %v", err)
		}
		heard := held.heard(way)
		switch string(buffer[:n]) {
		case string(remote):
			if heard {
				t.Fatalf("another interface's answer reads as the link's: %+v", way)
			}
		case string(own):
			if !heard {
				t.Fatalf("this host's own answer on the link is not its: %+v", way)
			}
			return
		}
	}
}
