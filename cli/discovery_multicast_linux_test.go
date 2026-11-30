//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Keep the ordinary multicast requester on the TUN and on port 5353. Multicast receives are qualified by their
// kernel interface and destination metadata because the private resolver and the existing controls also use 5353.
func checkLinuxMdnsMulticastBrowse(t *testing.T, ctx context.Context, iface net.Interface, captures []*linuxMdnsCapture,
	family string, browse *linuxMdnsBrowse,
) {
	t.Helper()
	network := "udp4"
	group := net.UDPAddrFromAddrPort(browse.group)
	if browse.client.Addr().Is6() {
		network = "udp6"
		group.Zone = iface.Name
	}
	conn, err := net.ListenMulticastUDP(network, &iface, group)
	if err != nil {
		t.Fatalf("%s mDNS group on %s: %v", family, iface.Name, err)
	}
	defer conn.Close()
	bound := conn.LocalAddr().(*net.UDPAddr)
	if bound.Port != linuxMdnsPort {
		t.Fatalf("%s multicast socket has port %d", family, bound.Port)
	}
	source := net.IP(browse.client.Addr().AsSlice())
	var send func([]byte) (int, error)
	var receive func([]byte) (int, net.Addr, net.IP, int, error)
	if network == "udp4" {
		packetConn := ipv4.NewPacketConn(conn)
		if err := errors.Join(
			packetConn.SetMulticastTTL(255),
			packetConn.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true),
		); err != nil {
			t.Fatal(err)
		}
		send = func(wire []byte) (int, error) {
			return packetConn.WriteTo(wire, &ipv4.ControlMessage{Src: source, IfIndex: iface.Index}, group)
		}
		receive = func(buffer []byte) (int, net.Addr, net.IP, int, error) {
			n, control, from, err := packetConn.ReadFrom(buffer)
			if control == nil {
				return n, from, nil, 0, err
			}
			return n, from, control.Dst, control.IfIndex, err
		}
	} else {
		packetConn := ipv6.NewPacketConn(conn)
		if err := errors.Join(
			packetConn.SetMulticastHopLimit(255),
			packetConn.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true),
		); err != nil {
			t.Fatal(err)
		}
		send = func(wire []byte) (int, error) {
			return packetConn.WriteTo(wire, &ipv6.ControlMessage{Src: source, IfIndex: iface.Index}, group)
		}
		receive = func(buffer []byte) (int, net.Addr, net.IP, int, error) {
			n, control, from, err := packetConn.ReadFrom(buffer)
			if control == nil {
				return n, from, nil, 0, err
			}
			return n, from, control.Dst, control.IfIndex, err
		}
	}

	for _, query := range []struct {
		name        string
		rrType      dnsmessage.Type
		answer      int
		additionals int
	}{
		{linuxMdnsServiceName, dnsmessage.TypePTR, linuxMdnsPtrRecord, linuxMdnsSrvRecord | linuxMdnsTxtRecord | linuxMdnsARecord | linuxMdnsAaaaRecord},
		{linuxMdnsInstance + "." + linuxMdnsServiceName, dnsmessage.TypeSRV, linuxMdnsSrvRecord, linuxMdnsARecord | linuxMdnsAaaaRecord},
	} {
		name, err := dnsmessage.NewName(query.name)
		if err != nil {
			t.Fatal(err)
		}
		probe := &linuxMdnsMulticastProbe{
			client:             netip.AddrPortFrom(browse.client.Addr(), linuxMdnsPort),
			group:              browse.group,
			resolver:           browse.resolver,
			translatedInstance: browse.translatedInstance,
			question:           dnsmessage.Question{Name: name, Type: query.rrType, Class: dnsmessage.ClassINET},
			answer:             query.answer,
			additionals:        query.additionals,
		}
		for _, capture := range captures {
			capture.multicastProbes = append(capture.multicastProbes, probe)
		}
		// The original announcement window has drained. Arm the response shape before sending so an already
		// queued matching packet also fails the causal check.
		awaitLinuxMdnsPackets(t, ctx, captures, family+" capture before standard multicast query", func() bool { return true })
		if probe.replyBeforeQuestion || probe.sawQuestion {
			t.Fatalf("%s %v traffic preceded the fixture query", family, query.rrType)
		}
		message := dnsmessage.Message{Questions: []dnsmessage.Question{probe.question}}
		wire, err := message.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if n, err := send(wire); err != nil || n != len(wire) {
			t.Fatalf("%s standard multicast %v send: %d bytes, %v", family, query.rrType, n, err)
		}
		awaitLinuxMdnsPackets(t, ctx, captures, family+" triggered standard multicast "+query.rrType.String(), func() bool {
			if probe.replyBeforeQuestion {
				t.Fatalf("%s %v reply appeared before its local question", family, query.rrType)
			}
			return probe.reply != nil
		})

		var buffer [2048]byte
		awaitLinuxMdnsPackets(t, ctx, captures, family+" multicast socket delivery for "+query.rrType.String(), func() bool {
			if err := conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			n, from, dst, index, err := receive(buffer[:])
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return false
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buffer[:n], probe.reply) {
				return false
			}
			source, ok := from.(*net.UDPAddr)
			destination, _ := netip.AddrFromSlice(dst)
			if !ok || source.Port != linuxMdnsPort || source.AddrPort().Addr().Unmap().WithZone("") != probe.resolver.Addr() ||
				index != iface.Index || destination.Unmap() != probe.group.Addr() {
				t.Fatalf("%s multicast reply reached its socket with source %v, destination %v, interface %d", family, from, dst, index)
			}
			return true
		})
	}
	t.Logf("native %s TUN multicast PTR and SRV replies received at UDP 5353", family)
}

type linuxMdnsMulticastProbe struct {
	client, group, resolver netip.AddrPort
	translatedInstance      netip.Addr
	question                dnsmessage.Question
	answer, additionals     int
	sawQuestion             bool
	replyBeforeQuestion     bool
	reply                   []byte
}

func (probe *linuxMdnsMulticastProbe) matchesQuery(packet linuxMdnsPacket, message *dnsmessage.Message) bool {
	if packet.source != probe.client || message.ID != 0 || message.Response || len(message.Questions) != 1 {
		return false
	}
	question := message.Questions[0]
	return strings.EqualFold(question.Name.String(), probe.question.Name.String()) &&
		question.Type == probe.question.Type && question.Class == dnsmessage.ClassINET
}

func (probe *linuxMdnsMulticastProbe) observe(packet linuxMdnsPacket, message *dnsmessage.Message, direction uint8) {
	if packet.destination != probe.group || packet.hopLimit != 255 || message.ID != 0 || message.OpCode != 0 ||
		message.RCode != dnsmessage.RCodeSuccess || message.Truncated || len(message.Authorities) != 0 {
		return
	}
	if direction == unix.PACKET_OUTGOING && probe.matchesQuery(packet, message) &&
		len(message.Answers) == 0 && len(message.Additionals) == 0 {
		probe.sawQuestion = true
		return
	}
	if direction == unix.PACKET_OUTGOING || packet.source != probe.resolver || !message.Response || !message.Authoritative ||
		len(message.Questions) != 0 || len(message.Answers) != 1 ||
		probe.recordKind(message.Answers[0]) != probe.answer {
		return
	}
	// A browse or resolve uses the Additional section for supporting records. The proxy's announcement and
	// goodbye paths put their records in the Answer section alone, even if timing interleaves them with a query.
	additionals := 0
	for _, record := range message.Additionals {
		kind := probe.recordKind(record)
		if kind == 0 || additionals&kind != 0 {
			return
		}
		additionals |= kind
	}
	if additionals != probe.additionals {
		return
	}
	if !probe.sawQuestion {
		probe.replyBeforeQuestion = true
	} else if probe.reply == nil {
		probe.reply = bytes.Clone(packet.payload)
	}
}

func (probe *linuxMdnsMulticastProbe) recordKind(record dnsmessage.Resource) int {
	kind := linuxMdnsRecordKind(record, probe.translatedInstance)
	ttl := uint32(120)
	if kind == linuxMdnsPtrRecord || kind == linuxMdnsTxtRecord {
		ttl = 4500
	}
	class := dnsmessage.ClassINET
	if kind != linuxMdnsPtrRecord {
		class |= 0x8000
	}
	if record.Header.TTL != ttl || record.Header.Class != class {
		return 0
	}
	return kind
}
