//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

var (
	linuxMdnsBrowserIpv4 = netip.MustParseAddr("100.80.1.14")
	linuxMdnsIpv6Group   = netip.MustParseAddr("ff02::fb")
)

// The admission fixture already supplies the config head. Supply its sealed address body key through the daemon
// follower's generation reader, keeping the actual daemon client for its remaining behavior.
func useLinuxMdnsBrowseConfigKey(t *testing.T, world *testUrFollowWorld) *sidecar.EvsRepoKey {
	t.Helper()
	network := world.networks[0]
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("mDNS packet config key"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	native := urDaemonGkmClient
	if native == nil {
		t.Fatal("no native daemon GKM client")
	}
	urDaemonGkmClient = func(running *sidecar.Sidecar) (sidecar.GkmClient, error) {
		client, err := native(running)
		if err != nil {
			return nil, err
		}
		daemonClient, ok := client.(*urNetworkGkm)
		if !ok {
			return nil, fmt.Errorf("the daemon GKM client has type %T", client)
		}
		return &linuxMdnsBrowseConfigGkm{urNetworkGkm: daemonClient, key: key}, nil
	}
	return key
}

type linuxMdnsBrowseConfigGkm struct {
	*urNetworkGkm
	key *sidecar.EvsRepoKey
}

var (
	_ sidecar.GkmClient                   = (*linuxMdnsBrowseConfigGkm)(nil)
	_ sidecar.GkmConfigJoiner             = (*linuxMdnsBrowseConfigGkm)(nil)
	_ sidecar.GkmGroupDrafter             = (*linuxMdnsBrowseConfigGkm)(nil)
	_ interface{ KeyDeliveryOnly() bool } = (*linuxMdnsBrowseConfigGkm)(nil)
)

func (client *linuxMdnsBrowseConfigGkm) RepoKey(ctx context.Context, repo sidecar.Id, generation uint64) (*sidecar.EvsRepoKey, error) {
	if repo == client.key.RepoId() && generation == client.key.Generation() {
		return client.key, nil
	}
	return client.urNetworkGkm.RepoKey(ctx, repo, generation)
}

// Only the fixture's enrolled device gets an address, through a signed assignment the normal follower verifies.
func assignLinuxMdnsBrowserAddress(t *testing.T, world *testUrFollowWorld, running *sidecar.Sidecar, key *sidecar.EvsRepoKey) {
	t.Helper()
	network := world.networks[0]
	if held := running.ConfigFollower().RepoKeyAt(key.Generation()); held != key {
		t.Fatal("the real config follower did not read its fixture generation key")
	}
	kind := bridge.SignedType_SIGNED_BRIDGE_ADDRESS
	header := network.Header()
	sealed, err := sidecar.SealConfigBody(key, sidecar.NewConfigSealContext(kind, header), &bridge.BridgeAddressBody{
		Ipv4: binary.BigEndian.Uint32(linuxMdnsBrowserIpv4.AsSlice()),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	network.MustLand(network.Sign(network.Owner(), kind, &bridge.BridgeAddress{
		Header: header, SidecarId: running.Identity().SidecarId.Bytes(), SealedBody: sealed,
	}))
	world.standing(running, network)
}

type linuxMdnsBrowseFamily struct {
	name               string
	client             netip.Addr
	group              netip.Addr
	resolver           netip.Addr
	translatedInstance netip.Addr
}

func linuxMdnsBrowseFamilies(t *testing.T, iface net.Interface, native urTunBridge) []linuxMdnsBrowseFamily {
	t.Helper()
	translator, ok := native.(urTunTranslatorBridge)
	if !ok {
		t.Fatal("the native bridge has no translator")
	}
	prefix, translatorAddress := translator.TranslatorAddresses()
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Bits() != 96 || !translatorAddress.Is6() {
		t.Fatalf("the native TUN translator is unavailable: %v and %v", prefix, translatorAddress)
	}
	addresses, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var hasIpv4, hasTranslatorAddress bool
	var linkLocal netip.Addr
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			t.Fatal(err)
		}
		ip := prefix.Addr()
		hasIpv4 = hasIpv4 || ip == linuxMdnsBrowserIpv4
		hasTranslatorAddress = hasTranslatorAddress || ip == translatorAddress
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			linkLocal = ip
		}
	}
	if !hasIpv4 || !hasTranslatorAddress || !linkLocal.IsValid() {
		t.Fatalf("native TUN addresses %v, expected the signed IPv4, translator IPv6 and link-local IPv6", addresses)
	}
	// The address is the wired /96 followed by the IPv4 octets. Compute both endpoints without sharing the proxy's
	// address conversion, so an incorrect resolver source or translated A record cannot certify itself.
	translated := func(ipv4 netip.Addr) netip.Addr {
		ipv6 := prefix.Addr().As16()
		copy(ipv6[12:], ipv4.AsSlice())
		return netip.AddrFrom16(ipv6)
	}
	instanceAddress := translated(linuxMdnsAddress)
	return []linuxMdnsBrowseFamily{
		{name: "IPv4", client: linuxMdnsBrowserIpv4, group: linuxMdnsGroup, resolver: linuxMdnsResolver, translatedInstance: instanceAddress},
		{name: "IPv6", client: linkLocal, group: linuxMdnsIpv6Group, resolver: translated(linuxMdnsResolver), translatedInstance: instanceAddress},
	}
}

func (family linuxMdnsBrowseFamily) probe(id uint16, client netip.AddrPort) *linuxMdnsBrowse {
	return &linuxMdnsBrowse{
		id:                 id,
		client:             client,
		group:              netip.AddrPortFrom(family.group, linuxMdnsPort),
		resolver:           netip.AddrPortFrom(family.resolver, linuxMdnsPort),
		translatedInstance: family.translatedInstance,
	}
}

func checkLinuxMdnsTunBrowses(t *testing.T, ctx context.Context, iface net.Interface, native urTunBridge,
	captures []*linuxMdnsCapture, firstID uint16,
) {
	t.Helper()
	for i, family := range linuxMdnsBrowseFamilies(t, iface, native) {
		fd, destination, client := openLinuxMdnsBrowseSocket(t, iface, family.client, family.group)
		browse := family.probe(firstID+uint16(i), client)
		for _, capture := range captures {
			capture.browses = append(capture.browses, browse)
		}
		if err := unix.Sendto(fd, packLinuxMdnsControl(t, browse.id, linuxMdnsServiceName), 0, destination); err != nil {
			t.Fatalf("%s TUN browse send: %v", family.name, err)
		}
		awaitLinuxMdnsPackets(t, ctx, captures, family.name+" captured TUN browse question and reply", func() bool {
			return browse.reply != nil
		})
		var buffer [2048]byte
		awaitLinuxMdnsPackets(t, ctx, captures, family.name+" TUN browse UDP socket reply", func() bool {
			n, source, err := unix.Recvfrom(fd, buffer[:], unix.MSG_TRUNC)
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				return false
			}
			if err != nil || n < 0 || n > len(buffer) || n != len(browse.reply) ||
				linuxMdnsSocketAddress(source) != browse.resolver ||
				!bytes.Equal(buffer[:n], browse.reply) {
				t.Fatalf("%s UDP reply did not match its capture: %d bytes from %v, %v", family.name, n, source, err)
			}
			return true
		})
		t.Logf("native %s TUN browse delivered its correlated PTR/SRV/TXT/A/AAAA reply to the UDP socket", family.name)
		checkLinuxMdnsMulticastBrowse(t, ctx, iface, captures, family.name, browse)
	}
}

func openLinuxMdnsBrowseSocket(t *testing.T, iface net.Interface, source, group netip.Addr) (int, unix.Sockaddr, netip.AddrPort) {
	t.Helper()
	family := unix.AF_INET
	if source.Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.BindToDevice(fd, iface.Name); err != nil {
		t.Fatal(err)
	}
	var destination unix.Sockaddr
	if source.Is4() {
		err = errors.Join(
			unix.Bind(fd, &unix.SockaddrInet4{Addr: source.As4()}),
			unix.SetsockoptInet4Addr(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF, source.As4()),
			unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 255),
		)
		destination = &unix.SockaddrInet4{Addr: group.As4(), Port: linuxMdnsPort}
	} else {
		zone := uint32(iface.Index)
		err = errors.Join(
			unix.Bind(fd, &unix.SockaddrInet6{Addr: source.As16(), ZoneId: zone}),
			unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, iface.Index),
			unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255),
		)
		destination = &unix.SockaddrInet6{Addr: group.As16(), Port: linuxMdnsPort, ZoneId: zone}
	}
	if err != nil {
		t.Fatal(err)
	}
	address, err := unix.Getsockname(fd)
	client := linuxMdnsSocketAddress(address)
	if err != nil || client.Addr() != source || client.Port() == 0 || client.Port() == linuxMdnsPort {
		t.Fatalf("unexpected private browse socket: %v, %v", client, err)
	}
	return fd, destination, client
}

func linuxMdnsSocketAddress(address unix.Sockaddr) netip.AddrPort {
	switch address := address.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(address.Addr), uint16(address.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(address.Addr), uint16(address.Port))
	default:
		return netip.AddrPort{}
	}
}

type linuxMdnsBrowse struct {
	id                 uint16
	client             netip.AddrPort
	group              netip.AddrPort
	resolver           netip.AddrPort
	translatedInstance netip.Addr
	sawQuestion        bool
	reply              []byte
}

func (browse *linuxMdnsBrowse) questionMatches(message *dnsmessage.Message) bool {
	if message.ID != browse.id || len(message.Questions) != 1 {
		return false
	}
	question := message.Questions[0]
	return strings.EqualFold(question.Name.String(), linuxMdnsServiceName) &&
		question.Type == dnsmessage.TypePTR && question.Class == dnsmessage.ClassINET
}

func (browse *linuxMdnsBrowse) observe(packet linuxMdnsPacket, message *dnsmessage.Message, direction uint8) {
	if packet.hopLimit != 255 || !browse.questionMatches(message) || message.OpCode != 0 ||
		message.RCode != dnsmessage.RCodeSuccess || message.Truncated || len(message.Authorities) != 0 {
		return
	}
	if direction == unix.PACKET_OUTGOING && !message.Response && packet.source == browse.client &&
		packet.destination == browse.group && len(message.Answers) == 0 && len(message.Additionals) == 0 {
		browse.sawQuestion = true
		return
	}
	if direction == unix.PACKET_OUTGOING || !browse.sawQuestion || browse.reply != nil || !message.Response ||
		!message.Authoritative || packet.source != browse.resolver || packet.destination != browse.client ||
		len(message.Answers) != 1 || len(message.Additionals) != 4 {
		return
	}
	var additionals int
	for _, record := range slices.Concat(message.Answers, message.Additionals) {
		if record.Header.Class != dnsmessage.ClassINET || record.Header.TTL == 0 || record.Header.TTL > 10 {
			return
		}
	}
	if linuxMdnsRecordKind(message.Answers[0], browse.translatedInstance) != linuxMdnsPtrRecord {
		return
	}
	for _, record := range message.Additionals {
		additionals |= linuxMdnsRecordKind(record, browse.translatedInstance)
	}
	if additionals == linuxMdnsSrvRecord|linuxMdnsTxtRecord|linuxMdnsARecord|linuxMdnsAaaaRecord {
		browse.reply = bytes.Clone(packet.payload)
	}
}
