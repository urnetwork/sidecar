package device_test

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol"
)

// FuzzBridgeDiscoveryAnswer checks the resolver's authoritative UDP answers
// for private DNS-SD names, with the upstream held in memory.
func FuzzBridgeDiscoveryAnswer(f *testing.F) {
	const (
		browse = iota
		subtype
		service
		txt
		address
		noData
		noName
		formCount
	)
	for form := range formCount {
		f.Add("Synthetic Print.2", []byte("\x06rp=ipp"), uint16(631), uint8(form), uint16(0))
	}
	longTxt := bytes.Repeat(append([]byte{255}, bytes.Repeat([]byte("p"), 255)...), 4)
	f.Add("Synthetic Print.2", longTxt, uint16(631), uint8(txt), uint16(0))
	f.Add("Synthetic Print.2", longTxt, uint16(631), uint8(txt), uint16(1232))
	f.Add("_SuB", longTxt, uint16(631), uint8(txt), uint16(0))

	wire := protocol.DefaultDnsSdWireSettings()
	settings := device.DefaultBridgeSettings()
	f.Fuzz(func(t *testing.T, name string, txtData []byte, port uint16, form uint8, edns uint16) {
		if !protocol.ValidDnsSdInstanceName(name, wire) || !protocol.ValidDnsSdTxt(txtData, wire) || port == 0 {
			return
		}
		instance := discoveryTestInstances()[0]
		instance.Name, instance.Txt, instance.Port = name, txtData, port
		test := newDiscoveryTest(t, []*device.BridgeDiscoveryInstance{instance}, nil)
		zone := []string{"acme", "ur", "example"}
		browseLabels := []string{"_ipp", "_tcp"}
		instanceLabels := slices.Concat([]string{name}, browseLabels)
		targetLabels := []string{instance.HostLabel, instance.ClientName}
		var labels []string
		var qtype, rcode uint16
		want := discoveryTestRecord{}
		queryForm := form % formCount
		denied := queryForm == noData || queryForm == noName
		// The _sub label itself is the service's empty non-terminal.
		if (queryForm == service || queryForm == txt) && len(name) == len("_sub") && strings.EqualFold(name, "_sub") {
			denied = true
		}
		switch queryForm {
		case browse:
			labels, qtype = browseLabels, 12
			want.name = strings.Join(slices.Concat(instanceLabels, zone), ".")
		case subtype:
			labels, qtype = slices.Concat([]string{"_universal", "_sub"}, browseLabels), 12
			want.name = strings.Join(slices.Concat(instanceLabels, zone), ".")
		case service:
			labels, qtype = instanceLabels, 33
			want.name, want.port = strings.Join(slices.Concat(targetLabels, zone), "."), port
		case txt:
			labels, qtype = instanceLabels, 16
			want.rdata = txtData
			if len(want.rdata) == 0 {
				want.rdata = []byte{0}
			}
		case address:
			labels, qtype = targetLabels, 1
			want.rdata = instance.Ipv4.AsSlice()
		case noData:
			labels, qtype = targetLabels, 28
		case noName:
			labels, qtype, rcode = []string{"_missing", "_tcp"}, 12, 3
		}
		labels = slices.Concat(labels, zone)
		const id = 7
		question := discoveryTestQuery(id, labels, qtype, 0)[12:]
		query := discoveryTestQuery(id, labels, qtype, int(edns))
		test.send(resolverTestUdp(40000, query))
		var packet []byte
		select {
		case packet = <-test.written:
		default:
			t.Fatal("an owned DNS-SD query did not get a local answer")
		}
		if len(packet) < 28 || len(test.upstreamQueries()) != 0 {
			t.Fatal("the answer is short or the private query reached the upstream")
		}
		message := resolverTestReply(t, packet, 17)[8:]
		limit := max(settings.DiscoveryUdpByteCount, min(int(edns), settings.DiscoveryEdnsByteCount))
		if len(message) < 12 || limit < len(message) || binary.BigEndian.Uint16(message[0:2]) != id ||
			binary.BigEndian.Uint16(message[4:6]) != 1 || !bytes.HasPrefix(message[12:], question) {
			t.Fatalf("the DNS-SD response did not preserve its question within %d bytes", limit)
		}
		response := discoveryTestRead(t, message)
		if response.rcode != rcode || response.flags&0x8400 != 0x8400 {
			t.Fatalf("unexpected response flags %#x", response.flags)
		}
		// Only the TXT answer can exceed the limit on its own. Its
		// uncompressed owner is the question without the type and class.
		wantTruncated := !denied && qtype == 16 && 12+len(question)+len(question)-4+10+len(want.rdata) > limit
		if truncated := response.flags&0x0200 != 0; truncated != wantTruncated {
			t.Fatalf("truncation = %t, want %t at %d bytes", truncated, wantTruncated, limit)
		}
		if wantTruncated {
			if len(response.answers)+len(response.authorities)+len(response.additionals) != 0 {
				t.Fatal("a truncated answer carried a partial record set")
			}
			return
		}
		for _, records := range [][]discoveryTestRecord{response.answers, response.authorities, response.additionals} {
			for _, record := range records {
				if record.ttl != 10 {
					t.Fatalf("answer record type %d has TTL %d", record.rrtype, record.ttl)
				}
			}
		}
		if denied {
			if len(response.answers) != 0 || len(response.additionals) != 0 ||
				len(response.authorities) != 1 || response.authorities[0].rrtype != 6 ||
				response.authorities[0].owner != strings.Join(zone, ".") {
				t.Fatal("a denial did not contain the zone's SOA alone")
			}
			return
		}
		if len(response.answers) != 1 || len(response.authorities) != 0 {
			t.Fatal("a discovery name did not return its sole answer")
		}
		record := response.answers[0]
		if record.rrtype != qtype || record.owner != strings.Join(labels, ".") ||
			record.name != want.name || record.port != want.port ||
			(want.rdata != nil && !bytes.Equal(record.rdata, want.rdata)) {
			t.Fatal("the answer changed the requested discovery record")
		}
	})
}
