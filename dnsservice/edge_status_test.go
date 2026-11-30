package dnsservice_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar/dnsservice"
)

// A block's status (edge_status.go): each root at the serial its edge answers, zero before a view, with the NS
// addresses its view answers at <ns>.<root>, so a glue change in the journal moves the NS a block serves behind
// with no restart; its signer up when it signs in its own process, and as its client last found it otherwise.
func TestDnsEdgeStatusNamesEachRootsSerialAndNsAddresses(t *testing.T) {
	settings := edgeTestSettings(t)
	edge := newTestEdge(t, settings)
	status := dnsservice.NewDnsEdgeStatus(edge.edge, nil)()
	if !status.SignerUp || len(status.Served) != 1 || status.Served[0].Root != edgeTestRoot || status.Served[0].Serial != 0 || len(status.Served[0].NsAddresses) != 0 {
		t.Fatalf("before a view: %+v", status)
	}
	rows := append(edgeTestRows(),
		dnsservice.DnsRecordSet{Owner: "ns1." + edgeTestRoot, Type: dns.TypeA, Ttl: 3600, Kind: dnsservice.DnsRecordKindSystem, Rdata: []string{"192.0.2.53"}},
		dnsservice.DnsRecordSet{Owner: "ns1." + edgeTestRoot, Type: dns.TypeAAAA, Ttl: 3600, Kind: dnsservice.DnsRecordKindSystem, Rdata: []string{"2001:db8::53"}},
		dnsservice.DnsRecordSet{Owner: "ns2." + edgeTestRoot, Type: dns.TypeA, Ttl: 3600, Kind: dnsservice.DnsRecordKindSystem, Rdata: []string{"198.51.100.53"}},
	)
	edge.publish(t, edgeTestView(t, settings, 9, rows))
	status = dnsservice.NewDnsEdgeStatus(edge.edge, nil)()
	served := status.Served[0]
	if served.Serial != 9 {
		t.Errorf("serial %d", served.Serial)
	}
	if got := served.NsAddresses["ns1"]; !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}) {
		t.Errorf("ns1 %v", got)
	}
	if got := served.NsAddresses["ns2"]; !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.53")}) {
		t.Errorf("ns2 %v", got)
	}

	// a signer client that has not reached its signer reads as down
	client, err := dnsservice.NewDnsSignerClient(t.Context(), edge.host.ServiceHost(), settings, &dnsservice.DnsSignerClientDeps{
		Dial: func(ctx context.Context) (net.Conn, error) { return nil, errors.New("no signer") },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if status := dnsservice.NewDnsEdgeStatus(edge.edge, client)(); status.SignerUp {
		t.Error("a signer never reached reads as up")
	}
}
