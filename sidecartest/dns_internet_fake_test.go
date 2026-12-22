//go:build !sidecar_http

package sidecartest

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

// An internet with URnetwork's zone, zone.example, behind its relays: a FakeDnsHost of its own stands for
// ns1 and ns2.
func newTestDnsInternet(t *testing.T, adjust func(settings *FakeDnsInternetSettings)) (*FakeDnsInternet, *FakeDnsHost) {
	t.Helper()
	clock := NewFakeClock(DefaultClockStart())
	rootSettings := DefaultFakeDnsHostSettings()
	rootSettings.Name = "urnetwork"
	rootSettings.Clock = clock
	root, err := NewFakeDnsHost(rootSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(root.Close)
	if err := errors.Join(root.AddZone("zone.example", FakeDnsHostZoneSettings{Signed: true}), root.AddRecord("zone.example", "mx.label", "A", "192.0.2.80")); err != nil {
		t.Fatal(err)
	}
	settings := DefaultFakeDnsInternetSettings()
	settings.Clock = clock
	settings.Root = "zone.example"
	settings.RootSigners = []*dns.DS{root.ZoneKey("zone.example").Dnskey.ToDS(dns.SHA256)}
	for i, address := range []string{"192.0.2.53", "198.51.100.53"} {
		at := root.Servers()[i].Address
		settings.RootServers = append(settings.RootServers, FakeDnsInternetServer{
			Name: []string{"ns1", "ns2"}[i], Addresses: []netip.Addr{netip.MustParseAddr(address), netip.MustParseAddr([]string{"2001:db8::53", "2001:db8:1::53"}[i])},
			Authority: FakeDnsAuthorityFunc(func(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
				return root.Network().Exchange(ctx, from, at, query)
			}),
		})
	}
	if adjust != nil {
		adjust(settings)
	}
	internet, err := NewFakeDnsInternet(settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(internet.Close)
	return internet, root
}

// Every resolver reaches a customer at either host and URnetwork's zone through its relays, all secure from
// the registry's root key; a domain moved to the other host is answered there once its delegation expires.
func TestFakeDnsInternet(t *testing.T) {
	internet, _ := newTestDnsInternet(t, nil)
	clock := internet.settings.Clock.(*FakeClock)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(internet.AddDomain("shop.example", "examplehost", FakeDnsHostZoneSettings{Signed: true}))
	check(internet.AddDomain("plain.example", "plainhost", FakeDnsHostZoneSettings{}))
	check(internet.Host("examplehost").AddRecord("shop.example", "@", "MX", "10 mx.label.zone.example."))
	check(internet.Host("plainhost").AddRecord("plain.example", "@", "MX", "10 mx.label.zone.example."))
	ask := func(resolver string, name string, rrtype uint16) *dns.Msg {
		t.Helper()
		reply, err := internet.Resolver(resolver).Resolve(t.Context(), name, rrtype)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	cases := []struct {
		name   string
		rrtype uint16
		text   string
		secure bool
	}{
		{name: "shop.example.", rrtype: dns.TypeMX, text: "shop.example. MX 10 mx.label.zone.example.", secure: true},
		{name: "plain.example.", rrtype: dns.TypeMX, text: "plain.example. MX 10 mx.label.zone.example."},
		{name: "mx.label.zone.example.", rrtype: dns.TypeA, text: "mx.label.zone.example. A 192.0.2.80", secure: true},
		{name: "_domainconnect.shop.example.", rrtype: dns.TypeTXT, text: "_domainconnect.shop.example. TXT connect.examplehost.example", secure: true},
		{name: "ns1.plainhost.example.", rrtype: dns.TypeA, text: "ns1.plainhost.example. A 203.0.113.63", secure: true},
		{name: "ns.registry.example.", rrtype: dns.TypeA, text: "ns.registry.example. A 198.51.100.1", secure: true},
	}
	for _, resolver := range []string{"site", "outside", "public"} {
		for _, c := range cases {
			reply := ask(resolver, c.name, c.rrtype)
			answers := 0
			for _, rr := range reply.Answer {
				if fakeDnsRecordText(rr) == c.text {
					answers += 1
				}
			}
			if answers != 1 || reply.AuthenticatedData != c.secure {
				t.Errorf("%s at %s: secure %v, %v", c.name, resolver, reply.AuthenticatedData, reply.Answer)
			}
		}
	}
	if len(internet.Relay("ns1").Queries())+len(internet.Relay("ns2").Queries()) == 0 {
		t.Error("URnetwork's zone was read around its relays")
	}
	// each of its servers stands at an IPv4 and an IPv6 address, as its glue says, and one alone can fail
	referral := new(dns.Msg)
	referral.SetQuestion("mx.label.zone.example.", dns.TypeA)
	reply, err := internet.Network().Exchange(t.Context(), "test", netip.MustParseAddr("198.51.100.1"), referral)
	check(err)
	nameServers, glue := []string{}, []string{}
	for _, rr := range reply.Ns {
		if ns, ok := rr.(*dns.NS); ok {
			nameServers = append(nameServers, ns.Ns)
		}
	}
	for _, rr := range reply.Extra {
		if rr.Header().Rrtype == dns.TypeA || rr.Header().Rrtype == dns.TypeAAAA {
			glue = append(glue, fakeDnsRecordText(rr))
		}
	}
	slices.Sort(nameServers)
	slices.Sort(glue)
	if !slices.Equal(nameServers, []string{"ns1.zone.example.", "ns2.zone.example."}) || !slices.Equal(glue, []string{
		"ns1.zone.example. A 192.0.2.53", "ns1.zone.example. AAAA 2001:db8::53",
		"ns2.zone.example. A 198.51.100.53", "ns2.zone.example. AAAA 2001:db8:1::53",
	}) {
		t.Errorf("the delegation is %v at %v", nameServers, glue)
	}
	fault := internet.Relay("ns2").AddFault(FakeDnsFault{Kind: FakeDnsFaultRefused, Address: netip.MustParseAddr("2001:db8:1::53")})
	for _, transport := range []string{"udp", "tcp"} {
		for address, rcode := range map[string]int{
			"192.0.2.53:53": dns.RcodeSuccess, "[2001:db8::53]:53": dns.RcodeSuccess, "198.51.100.53:53": dns.RcodeSuccess, "[2001:db8:1::53]:53": dns.RcodeRefused,
		} {
			if reply := testDnsAsk(t, internet.Registry(), transport, address, "mx.label.zone.example.", dns.TypeA); reply.Rcode != rcode {
				t.Errorf("%s over %s: %v", address, transport, reply)
			}
		}
	}
	queries := internet.Relay("ns2").Queries()
	if last := queries[len(queries)-1]; fault.ActedCount() != 2 || !last.Address.IsValid() || last.Transport != "tcp" {
		t.Errorf("the fault on one address acted %d times; %+v", fault.ActedCount(), last)
	}
	fault.Remove()
	for name, serves := range map[string]bool{"mta-sts.shop.example": true, "plain.example.": true, "mx.label.zone.example.": false, "example.": false, "other.example.": false} {
		if internet.Serves(name) != serves {
			t.Errorf("serves %s: %v", name, !serves)
		}
	}
	endpoints, err := internet.Endpoints("site", "outside")
	if err != nil || len(endpoints) != 2 || endpoints[0] == endpoints[1] {
		t.Fatalf("endpoints %v, %v", endpoints, err)
	}
	if _, err := internet.Endpoints("elsewhere"); !errors.Is(err, ErrFakeDnsInternetUnknown) {
		t.Errorf("an unknown resolver gave %v", err)
	}
	conn, err := internet.Network().Dialer("urnetwork")(t.Context(), "udp", endpoints[0])
	check(err)
	check(conn.Close())

	check(internet.AddDomain("shop.example", "plainhost", FakeDnsHostZoneSettings{}))
	clock.Advance(internet.settings.RegistryTtl)
	if reply := ask("site", "_domainconnect.shop.example.", dns.TypeTXT); reply.Rcode != dns.RcodeNameError || reply.AuthenticatedData {
		t.Errorf("after the move: %v", reply)
	}
}
