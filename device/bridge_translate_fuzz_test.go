package device

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// bridgeTranslatorUdpSeed makes a complete UDP packet for either family.
func bridgeTranslatorUdpSeed(source netip.Addr, destination netip.Addr) []byte {
	const udp = bridgeProtocolUdp
	segment := make([]byte, 8+len("printer"))
	binary.BigEndian.PutUint16(segment[0:2], 50000)
	binary.BigEndian.PutUint16(segment[2:4], 631)
	binary.BigEndian.PutUint16(segment[4:6], uint16(len(segment)))
	copy(segment[8:], "printer")
	if source.Is4() {
		packet := make([]byte, bridgeIpv4HeaderByteCount)
		packet[0], packet[8], packet[9] = 0x45, 64, udp
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)+len(segment)))
		copy(packet[12:16], source.AsSlice())
		copy(packet[16:20], destination.AsSlice())
		binary.BigEndian.PutUint16(packet[10:12], bridgeChecksumFinish(bridgeChecksumAdd(0, packet)))
		binary.BigEndian.PutUint16(segment[6:8], bridgeTransportChecksum(packet[12:20], udp, segment))
		return append(packet, segment...)
	}
	packet := make([]byte, bridgeIpv6HeaderByteCount)
	packet[0], packet[6], packet[7] = 0x60, udp, 64
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(segment)))
	copy(packet[8:24], source.AsSlice())
	copy(packet[24:40], destination.AsSlice())
	sum := bridgeIpv6PseudoSum(packet[8:24], packet[24:40], udp, len(segment))
	binary.BigEndian.PutUint16(segment[6:8], bridgeChecksumFinish(bridgeChecksumAdd(sum, segment)))
	return append(packet, segment...)
}

// FuzzBridgeTranslator checks accepted IPv4 and IPv6 output from the two
// translator directions over in-memory packets, without any network routes.
func FuzzBridgeTranslator(f *testing.F) {
	settings := DefaultBridgeSettings()
	ula := netip.MustParsePrefix("fd12:3456:789a::/48")
	own := netip.MustParseAddr("fd12:3456:789a::1")
	instance := netip.MustParseAddr("fd12:3456:789a:1::c000:20a")
	target := netip.MustParseAddr("192.0.2.10")
	local := netip.MustParseAddr("100.80.0.46")
	resolver := netip.MustParseAddr("100.80.0.53")
	const mtu = 1500
	check := func(t testing.TB, packet []byte) bool {
		t.Helper()
		if 4096 < len(packet) {
			return false
		}
		bridge := &Bridge{settings: settings}
		bridge.routeState.Store(&bridgeRouteState{resolverAddrs: []uint32{binary.BigEndian.Uint32(resolver.AsSlice())}})
		if err := bridge.SetTranslator(ula, mtu); err != nil {
			t.Fatal(err)
		}
		translator := bridge.translator.Load()
		if translator.outbound(packet) {
			out := make([]byte, len(packet))
			n, ok := bridgeTranslateOut(out, packet, translator, local, settings.TranslatorFragmentableByteCount, &bridge.translateCounts)
			if !ok {
				return false
			}
			if n < bridgeIpv4HeaderByteCount || len(out) < n || out[0] != 0x45 ||
				int(binary.BigEndian.Uint16(out[2:4])) != n || out[8] != packet[7]-1 ||
				!bytes.Equal(out[12:16], local.AsSlice()) || !bytes.Equal(out[16:20], packet[36:40]) ||
				bridgeChecksumFinish(bridgeChecksumAdd(0, out[:20])) != 0 {
				t.Fatal("the outbound translation has inconsistent IPv4 headers")
			}
			if binary.BigEndian.Uint16(out[6:8])&0x3FFF == 0 {
				switch out[9] {
				case bridgeProtocolTcp, bridgeProtocolUdp:
					if bridgeTransportChecksum(out[12:20], out[9], out[20:n]) != 0 {
						t.Fatal("the outbound transport checksum does not match the translated addresses")
					}
				case bridgeProtocolIcmp:
					if bridgeChecksumFinish(bridgeChecksumAdd(0, out[20:n])) != 0 {
						t.Fatal("the outbound ICMP checksum does not hold")
					}
				}
			}
			return true
		}
		out := make([]byte, len(packet)+BridgeTranslateReplyGrowth)
		n, taken := bridge.TranslateReply(out, packet)
		wantTaken := len(packet) >= bridgeIpv4HeaderByteCount && packet[0]>>4 == 4 &&
			bytes.Equal(packet[16:20], local.AsSlice())
		if wantTaken != taken || (!taken && n != 0) {
			t.Fatal("reply translation did not respect its reserved IPv4 address")
		}
		if n == 0 {
			return false
		}
		if n < bridgeIpv6HeaderByteCount || len(out) < n || mtu < n || out[0]>>4 != 6 ||
			int(binary.BigEndian.Uint16(out[4:6]))+bridgeIpv6HeaderByteCount != n || out[7] != packet[8]-1 ||
			!bytes.Equal(out[8:20], instance.AsSlice()[:12]) || !bytes.Equal(out[20:24], packet[12:16]) ||
			!bytes.Equal(out[24:40], own.AsSlice()) {
			t.Fatal("the reply translation has inconsistent IPv6 headers")
		}
		if out[6] != bridgeIpv6NextFragment {
			sum := bridgeIpv6PseudoSum(out[8:24], out[24:40], out[6], n-bridgeIpv6HeaderByteCount)
			if bridgeChecksumFinish(bridgeChecksumAdd(sum, out[bridgeIpv6HeaderByteCount:n])) != 0 {
				t.Fatal("the reply checksum does not match the translated addresses")
			}
		}
		return true
	}
	query := bridgeTranslatorUdpSeed(own, instance)
	// A destination options header with one padding option, before UDP.
	options := []byte{bridgeProtocolUdp, 0, 1, 4, 0, 0, 0, 0}
	withOptions := append(bytes.Clone(query[:bridgeIpv6HeaderByteCount]), options...)
	withOptions = append(withOptions, query[bridgeIpv6HeaderByteCount:]...)
	withOptions[6] = bridgeIpv6NextDestinationOptions
	binary.BigEndian.PutUint16(withOptions[4:6], uint16(len(withOptions)-bridgeIpv6HeaderByteCount))
	for _, seed := range [][]byte{query, withOptions, bridgeTranslatorUdpSeed(target, local)} {
		if !check(f, seed) {
			f.Fatal("a valid UDP seed did not translate")
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		check(t, packet)
	})
}
