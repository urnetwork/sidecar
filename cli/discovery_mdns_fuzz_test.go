package main

import (
	"bytes"
	"net/netip"
	"reflect"
	"testing"
)

// FuzzMdnsWire checks the LAN codec's round trip through its bounded writer.
func FuzzMdnsWire(f *testing.F) {
	service := urMdnsNameOf("_ipp", "_tcp", "local")
	instance := urMdnsNameOf("Synthetic Print.2", "_ipp", "_tcp", "local")
	target := urMdnsNameOf("printer", "local")
	browse := &urMdnsMessage{
		questions: []urMdnsQuestion{{name: service, qtype: urMdnsTypePtr, unicast: true}},
	}
	response := &urMdnsMessage{
		response:      true,
		authoritative: true,
		answers:       []urMdnsRecord{{name: service, rrtype: urMdnsTypePtr, ttl: 120, target: instance}},
		additionals: []urMdnsRecord{
			{name: instance, rrtype: urMdnsTypeSrv, cacheFlush: true, ttl: 120, target: target, port: 631},
			{name: instance, rrtype: urMdnsTypeTxt, ttl: 120, txt: []byte("\x06rp=ipp")},
			{name: target, rrtype: urMdnsTypeA, ttl: 120, address: netip.MustParseAddr("192.0.2.10")},
			{name: target, rrtype: urMdnsTypeAaaa, ttl: 120, address: netip.MustParseAddr("2001:db8::10")},
		},
	}
	const inputMaxByteCount = 9000
	query := browse.pack(inputMaxByteCount)[0]
	// A printer announcement whose answer owner and PTR target share the
	// service name at the start of its question.
	compressed := bytes.Clone(query)
	compressed[2] = 0x84
	compressed[7] = 1
	compressed = append(compressed, 0xC0, 12, 0, urMdnsTypePtr, 0, 1, 0, 0, 0, 120, 0, 8,
		5, 'P', 'r', 'i', 'n', 't', 0xC0, 12)
	for _, seed := range []struct {
		packet []byte
		limit  uint16
	}{
		{query, 512},
		{response.pack(inputMaxByteCount)[0], 160},
		{compressed, 512},
	} {
		message, err := parseUrMdnsMessage(seed.packet)
		if err != nil || len(message.pack(int(seed.limit))) == 0 {
			f.Fatalf("a valid seed did not round trip: %v", err)
		}
		f.Add(seed.packet, seed.limit)
	}

	f.Fuzz(func(t *testing.T, packet []byte, byteCount uint16) {
		if inputMaxByteCount < len(packet) {
			return
		}
		message, err := parseUrMdnsMessage(packet)
		if err != nil {
			return
		}
		limit := max(urMdnsHeaderByteCount, min(int(byteCount), inputMaxByteCount))
		for _, part := range message.pack(limit) {
			if len(part) > limit {
				t.Fatalf("mDNS packet has %d bytes, limit %d", len(part), limit)
			}
			decoded, err := parseUrMdnsMessage(part)
			if err != nil {
				t.Fatalf("read packed mDNS packet: %v", err)
			}
			if decoded.id != message.id || decoded.response != message.response ||
				decoded.authoritative != message.authoritative || !reflect.DeepEqual(decoded.questions, message.questions) {
				t.Fatal("packing changed the message identity or question labels")
			}
			// Packing expands names, normalizes empty TXT, and may omit a
			// record that cannot fit. Each part it does emit is canonical.
			again := decoded.pack(limit)
			if len(again) != 1 || !bytes.Equal(again[0], part) {
				t.Fatal("the packed mDNS message changed after a round trip")
			}
		}
	})
}
