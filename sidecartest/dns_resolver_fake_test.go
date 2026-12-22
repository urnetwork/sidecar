//go:build !sidecar_http

package sidecartest

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/sidecar"
)

// A registry over "." and "example.", both signed, a host with shop.example signed and plain.example not,
// and a resolver that trusts the root.
type testDnsTree struct {
	clock    *FakeClock
	network  *FakeDnsNetwork
	registry *FakeDnsHost
	host     *FakeDnsHost
	resolver *FakeValidatingResolver
}

// Starts the tree's servers and its resolver, on a clock the test moves.
func newTestDnsTree(t *testing.T) *testDnsTree {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tree := &testDnsTree{clock: NewFakeClock(DefaultClockStart()), network: NewFakeDnsNetwork(DefaultFakeDnsNetworkSettings())}
	registrySettings := DefaultFakeDnsHostSettings()
	registrySettings.Name = "registry"
	registrySettings.Clock = tree.clock
	registrySettings.Network = tree.network
	registrySettings.RecordTtl = time.Hour
	registrySettings.Servers = []FakeDnsHostServer{{Name: "ns.registry.example.", Address: netip.MustParseAddr("198.51.100.1")}}
	var err error
	tree.registry, err = NewFakeDnsHost(registrySettings)
	check(err)
	t.Cleanup(tree.registry.Close)
	check(tree.registry.AddZone(".", FakeDnsHostZoneSettings{Signed: true}))
	check(tree.registry.AddZone("example.", FakeDnsHostZoneSettings{Signed: true}))
	check(tree.registry.Delegate("example.", tree.registry))
	hostSettings := DefaultFakeDnsHostSettings()
	hostSettings.Clock = tree.clock
	hostSettings.Network = tree.network
	tree.host, err = NewFakeDnsHost(hostSettings)
	check(err)
	t.Cleanup(tree.host.Close)
	check(tree.host.AddZone("shop.example", FakeDnsHostZoneSettings{Signed: true}))
	check(tree.host.AddZone("plain.example", FakeDnsHostZoneSettings{}))
	check(tree.registry.Delegate("shop.example", tree.host))
	check(tree.registry.Delegate("plain.example", tree.host))
	for _, domain := range []string{"shop.example", "plain.example"} {
		check(tree.host.AddRecord(domain, "@", "TXT", "v=spf1 -all"))
		check(tree.host.AddRecord(domain, "www", "A", "192.0.2.10"))
		check(tree.host.AddRecord(domain, "deep.under.www", "A", "192.0.2.11"))
		check(tree.host.AddRecord(domain, "*.wild", "TXT", "wild"))
		check(tree.host.AddRecord(domain, "alias", "CNAME", "www."+domain+"."))
		check(tree.host.AddRecord(domain, "away", "CNAME", "www.shop.example."))
	}
	settings := DefaultFakeValidatingResolverSettings()
	settings.Clock = tree.clock
	settings.Network = tree.network
	settings.RootServers = []netip.Addr{netip.MustParseAddr("198.51.100.1")}
	settings.Anchors = []*dns.DNSKEY{tree.registry.ZoneKey(".").Dnskey}
	tree.resolver, err = NewFakeValidatingResolver(settings)
	check(err)
	t.Cleanup(tree.resolver.Close)
	return tree
}

// One question over the resolver's own socket.
func (self *testDnsTree) ask(t *testing.T, transport string, name string, rrtype uint16) *dns.Msg {
	t.Helper()
	query := new(dns.Msg)
	query.SetQuestion(name, rrtype)
	query.SetEdns0(1232, true)
	reply, _, err := (&dns.Client{Net: transport, Timeout: 10 * time.Second, UDPSize: 1232}).ExchangeContext(t.Context(), query, self.resolver.Endpoint())
	if err != nil {
		t.Fatalf("%s %s: %v", name, dns.TypeToString[rrtype], err)
	}
	return reply
}

// Whether the resolver answered that a signature chain is broken, which a server out of reach is not.
func testBogus(reply *dns.Msg) bool {
	if reply.Rcode != dns.RcodeServerFailure || reply.IsEdns0() == nil {
		return false
	}
	return slices.ContainsFunc(reply.IsEdns0().Option, func(option dns.EDNS0) bool {
		extended, ok := option.(*dns.EDNS0_EDE)
		return ok && extended.InfoCode == dns.ExtendedErrorCodeDNSBogus
	})
}

// It resolves from the root and says what validated: answers, aliases across zones, wildcards and every
// kind of denial.
func TestFakeValidatingResolverValidates(t *testing.T) {
	tree := newTestDnsTree(t)
	cases := []struct {
		name   string
		rrtype uint16
		rcode  int
		// how many records of the type come back
		count  int
		secure bool
	}{
		{name: "shop.example.", rrtype: dns.TypeTXT, count: 1, secure: true},
		{name: "www.shop.example.", rrtype: dns.TypeA, count: 1, secure: true},
		{name: "www.shop.example.", rrtype: dns.TypeAAAA, secure: true},
		{name: "under.www.shop.example.", rrtype: dns.TypeA, secure: true},
		{name: "any.wild.shop.example.", rrtype: dns.TypeTXT, count: 1, secure: true},
		{name: "a.b.wild.shop.example.", rrtype: dns.TypeTXT, count: 1, secure: true},
		{name: "any.wild.shop.example.", rrtype: dns.TypeA, secure: true},
		// the wildcard by its own name, as the mail records check reads a zone's
		{name: "*.wild.shop.example.", rrtype: dns.TypeTXT, count: 1, secure: true},
		{name: "*.wild.shop.example.", rrtype: dns.TypeA, secure: true},
		{name: "nothing.shop.example.", rrtype: dns.TypeA, rcode: dns.RcodeNameError, secure: true},
		{name: "a.nothing.shop.example.", rrtype: dns.TypeA, rcode: dns.RcodeNameError, secure: true},
		{name: "alias.shop.example.", rrtype: dns.TypeA, count: 1, secure: true},
		{name: "unregistered.example.", rrtype: dns.TypeA, rcode: dns.RcodeNameError, secure: true},
		{name: "shop.example.", rrtype: dns.TypeDS, count: 1, secure: true},
		{name: "plain.example.", rrtype: dns.TypeDS, secure: true},
		{name: "plain.example.", rrtype: dns.TypeTXT, count: 1},
		{name: "nothing.plain.example.", rrtype: dns.TypeTXT, rcode: dns.RcodeNameError},
		// an insecure alias to a secure name is insecure
		{name: "away.plain.example.", rrtype: dns.TypeA, count: 1},
		{name: "away.shop.example.", rrtype: dns.TypeA, count: 1, secure: true},
	}
	for _, c := range cases {
		reply := tree.ask(t, "udp", c.name, c.rrtype)
		count := 0
		for _, rr := range reply.Answer {
			if rr.Header().Rrtype == c.rrtype {
				count += 1
			}
		}
		if reply.Rcode != c.rcode || count != c.count || reply.AuthenticatedData != c.secure {
			t.Errorf("%s %s gave %s, %d records, secure %v; want %s, %d, %v (%v)", c.name, dns.TypeToString[c.rrtype],
				dns.RcodeToString[reply.Rcode], count, reply.AuthenticatedData, dns.RcodeToString[c.rcode], c.count, c.secure, tree.resolver.BogusReasons())
		}
	}
	if reasons := tree.resolver.BogusReasons(); len(reasons) != 0 {
		t.Errorf("found bogus: %v", reasons)
	}
	if texts, err := tree.resolver.LookupTxt(t.Context(), "shop.example"); err != nil || !slices.Equal(texts, []string{"v=spf1 -all"}) {
		t.Errorf("TXT %v, %v", texts, err)
	}
	var dnsErr *net.DNSError
	if _, err := tree.resolver.LookupTxt(t.Context(), "nothing.shop.example"); !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Errorf("a missing name gave %v", err)
	}
}

// The product's own validator, fed by the resolver, agrees on what is secure, insecure and bogus.
func TestFakeValidatingResolverAgreesWithProduct(t *testing.T) {
	tree := newTestDnsTree(t)
	const digest = "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := errors.Join(
		tree.host.AddRecord("shop.example", "@", "MX", "10 www.shop.example."),
		tree.host.AddRecord("shop.example", "_25._tcp.www", "TLSA", digest),
		tree.host.AddRecord("plain.example", "@", "MX", "10 www.plain.example."),
	); err != nil {
		t.Fatal(err)
	}
	anchor := tree.registry.ZoneKey(".").Dnskey.ToDS(dns.SHA256)
	wire := make([]byte, 512)
	length, err := dns.PackRR(anchor, wire, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	anchors, err := sidecar.NewSmtpDnssecAnchors(wire[:length])
	if err != nil {
		t.Fatal(err)
	}
	product := sidecar.NewSmtpMxDnsResolver(tree.resolver, anchors, nil, tree.clock)
	for domain, secure := range map[string]bool{"shop.example": true, "plain.example": false} {
		answer, err := product.LookupMx(t.Context(), domain)
		if err != nil || answer.Secure != secure || len(answer.Hosts) != 1 {
			t.Errorf("the product's MX of %s: %+v, %v", domain, answer, err)
		}
		if reply := tree.ask(t, "udp", domain+".", dns.TypeMX); reply.AuthenticatedData != secure {
			t.Errorf("the resolver's MX of %s: %v", domain, reply)
		}
	}
	if answer, err := product.LookupTlsa(t.Context(), "www.shop.example"); err != nil || !answer.Secure || len(answer.Records) != 1 {
		t.Errorf("the product's TLSA: %+v, %v", answer, err)
	}
	tree.host.AddFault(FakeDnsFault{Kind: FakeDnsFaultBadSignature, Zone: "shop.example", Type: dns.TypeMX})
	tree.resolver.Flush("shop.example")
	if answer, err := product.LookupMx(t.Context(), "shop.example"); err == nil && answer.Secure {
		t.Errorf("the product took an altered signature: %+v", answer)
	}
	if reply := tree.ask(t, "udp", "shop.example.", dns.TypeMX); !testBogus(reply) {
		t.Errorf("the resolver took an altered signature: %v", reply)
	}
}

// A signature altered on the way, one past its time, and a zone whose parent names another key are bogus,
// and nothing else is.
func TestFakeValidatingResolverFindsBogus(t *testing.T) {
	tree := newTestDnsTree(t)
	altered := tree.host.AddFault(FakeDnsFault{Kind: FakeDnsFaultBadSignature, Name: "www.shop.example.", Type: dns.TypeA})
	if reply := tree.ask(t, "udp", "www.shop.example.", dns.TypeA); !testBogus(reply) {
		t.Errorf("an altered signature gave %v", reply)
	}
	if altered.ActedCount() != 1 {
		t.Errorf("the fault acted %d times", altered.ActedCount())
	}
	if reply := tree.ask(t, "udp", "shop.example.", dns.TypeTXT); !reply.AuthenticatedData {
		t.Errorf("the zone's other names suffer: %v", reply)
	}
	// checking disabled still shows the records
	query := new(dns.Msg)
	query.SetQuestion("www.shop.example.", dns.TypeA)
	query.CheckingDisabled = true
	if reply, err := tree.resolver.ExchangeDns(t.Context(), "test", query); err != nil || len(reply.Answer) != 1 {
		t.Errorf("checking disabled gave %v, %v", reply, err)
	}
	altered.Remove()
	tree.resolver.Flush("www.shop.example")
	if reply := tree.ask(t, "udp", "www.shop.example.", dns.TypeA); !reply.AuthenticatedData {
		t.Errorf("after the repair %v", reply)
	}
	forged := &dns.TXT{Hdr: dns.RR_Header{Name: "shop.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"v=spf1 +all"}}
	tree.host.AddFault(FakeDnsFault{Kind: FakeDnsFaultForge, Name: "shop.example.", Type: dns.TypeTXT, Records: []dns.RR{forged}})
	tree.resolver.Flush("shop.example")
	if reply := tree.ask(t, "udp", "shop.example.", dns.TypeTXT); !testBogus(reply) {
		t.Errorf("a forged answer gave %v", reply)
	}
	otherKey, err := NewFakeDnsZoneKey("shop.example.", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := tree.registry.DelegateTo("shop.example", tree.host.Servers(), []*dns.DS{otherKey.Dnskey.ToDS(dns.SHA256)}); err != nil {
		t.Fatal(err)
	}
	tree.resolver.Flush(".")
	if reply := tree.ask(t, "udp", "www.shop.example.", dns.TypeA); !testBogus(reply) {
		t.Errorf("a DS of another key gave %v", reply)
	}
}

// An answer lives its TTL on the test's clock, capped and stretched as the settings say, and a denial its own.
func TestFakeValidatingResolverCaches(t *testing.T) {
	tree := newTestDnsTree(t)
	text := func() string {
		texts, err := tree.resolver.LookupTxt(t.Context(), "shop.example")
		if err != nil {
			return err.Error()
		}
		return strings.Join(texts, "|")
	}
	set := func(value string) {
		if err := tree.host.ReplaceRecord("shop.example", "@", "TXT", value); err != nil {
			t.Fatal(err)
		}
	}
	text()
	set("two")
	tree.clock.Advance(299 * time.Second)
	if got := text(); got != "v=spf1 -all" {
		t.Errorf("before the TTL %q", got)
	}
	tree.clock.Advance(time.Second)
	if got := text(); got != "two" {
		t.Errorf("after the TTL %q", got)
	}
	tree.resolver.Adjust(func(settings *FakeValidatingResolverSettings) { settings.KeepPastTtl = 6 * time.Hour })
	set("three")
	tree.clock.Advance(6 * time.Hour)
	if got := text(); got != "two" {
		t.Errorf("a sticky resolver gave %q", got)
	}
	// the log tells an answer kept too long from one still good
	queries := tree.resolver.Queries()
	stale := []bool{}
	for _, query := range queries {
		stale = append(stale, query.Stale)
	}
	if !slices.Equal(stale, []bool{false, false, false, true}) {
		t.Errorf("answers past their TTL %v", stale)
	}
	tree.clock.Advance(5 * time.Minute)
	if got := text(); got != "three" {
		t.Errorf("past its stickiness %q", got)
	}
	tree.resolver.Adjust(func(settings *FakeValidatingResolverSettings) {
		settings.KeepPastTtl = 0
		settings.MaxTtl = time.Minute
	})
	tree.resolver.Flush("shop.example")
	if reply := tree.ask(t, "tcp", "shop.example.", dns.TypeTXT); reply.Answer[0].Header().Ttl != 60 {
		t.Errorf("a capped TTL is %d", reply.Answer[0].Header().Ttl)
	}
	// one that keeps nothing asks afresh, a denial included, and its log names each party it forwards for
	tree.resolver.Adjust(func(settings *FakeValidatingResolverSettings) { settings.KeepNothing = true })
	set("four")
	if got := text(); got != "four" {
		t.Errorf("keeping nothing it gave %q", got)
	}
	for _, dnssec := range []bool{false, true} {
		forward := tree.resolver.Forwarder("laptop").Forward
		if dnssec {
			forward = tree.resolver.Forwarder("laptop").ForwardDnssec
		}
		packed, ok := forward(t.Context(), dnsmessage.TypeTXT, "shop.example")
		reply := new(dns.Msg)
		if !ok || reply.Unpack(packed) != nil || !slices.Contains(testAnswerTexts(reply), "shop.example. TXT four") {
			t.Errorf("a forwarded question gave %v, %v", reply, ok)
		}
		queries := tree.resolver.Queries()
		if last := queries[len(queries)-1]; last.From != "laptop" || last.Name != "shop.example." || last.Dnssec != dnssec {
			t.Errorf("the log has %+v", last)
		}
	}
	tree.resolver.Adjust(func(settings *FakeValidatingResolverSettings) { settings.KeepNothing = false })
	// a denial outlives the record's arrival by its own TTL
	if reply := tree.ask(t, "udp", "new.shop.example.", dns.TypeTXT); reply.Rcode != dns.RcodeNameError {
		t.Fatalf("new.shop.example. gave %v", reply)
	}
	if err := tree.host.AddRecord("shop.example", "new", "TXT", "here"); err != nil {
		t.Fatal(err)
	}
	if reply := tree.ask(t, "udp", "new.shop.example.", dns.TypeTXT); reply.Rcode != dns.RcodeNameError {
		t.Errorf("the denial was forgotten: %v", reply)
	}
	tree.clock.Advance(5 * time.Minute)
	if reply := tree.ask(t, "udp", "new.shop.example.", dns.TypeTXT); reply.Rcode != dns.RcodeSuccess {
		t.Errorf("the denial outlived its TTL: %v", reply)
	}
}

// A chain whose DS or DNSKEY no server gives is unreachable, not bogus, and validates once the servers are back.
func TestFakeValidatingResolverChainUnreachable(t *testing.T) {
	for _, c := range []struct {
		zone   string
		rrtype uint16
		silent func(tree *testDnsTree, fault FakeDnsFault) *FakeDnsFaultHandle
	}{
		{zone: "shop.example.", rrtype: dns.TypeDS, silent: func(tree *testDnsTree, fault FakeDnsFault) *FakeDnsFaultHandle { return tree.registry.AddFault(fault) }},
		{zone: "shop.example.", rrtype: dns.TypeDNSKEY, silent: func(tree *testDnsTree, fault FakeDnsFault) *FakeDnsFaultHandle { return tree.host.AddFault(fault) }},
	} {
		tree := newTestDnsTree(t)
		// the answer itself is at hand
		query := new(dns.Msg)
		query.SetQuestion("www.shop.example.", dns.TypeA)
		query.CheckingDisabled = true
		fault := c.silent(tree, FakeDnsFault{Kind: FakeDnsFaultNoAnswer, Name: c.zone, Type: c.rrtype})
		if reply, err := tree.resolver.ExchangeDns(t.Context(), "test", query); err != nil || len(reply.Answer) != 1 || reply.AuthenticatedData {
			t.Errorf("%s: checking disabled gave %v, %v", dns.TypeToString[c.rrtype], reply, err)
		}
		reply := tree.ask(t, "udp", "www.shop.example.", dns.TypeA)
		if reply.Rcode != dns.RcodeServerFailure || testBogus(reply) || fault.ActedCount() == 0 || len(tree.resolver.BogusReasons()) != 0 {
			t.Errorf("%s: with its servers silent %v, %v", dns.TypeToString[c.rrtype], reply, tree.resolver.BogusReasons())
		}
		fault.Remove()
		if reply := tree.ask(t, "udp", "www.shop.example.", dns.TypeA); reply.Rcode != dns.RcodeSuccess || !reply.AuthenticatedData {
			t.Errorf("%s: with its servers back %v", dns.TypeToString[c.rrtype], reply)
		}
	}
}

// It goes to the next server when one fails, answers as told when all do, and follows a domain to a new host.
func TestFakeValidatingResolverServers(t *testing.T) {
	tree := newTestDnsTree(t)
	tree.resolver.Prefer("ns2.examplehost.example")
	failing := tree.resolver.AddFault(FakeDnsFault{Kind: FakeDnsFaultServfail, Server: "ns2.examplehost.example"})
	if reply := tree.ask(t, "udp", "shop.example.", dns.TypeTXT); !reply.AuthenticatedData {
		t.Errorf("with one server failing %v", reply)
	}
	if failing.ActedCount() == 0 {
		t.Error("the preferred server was not asked")
	}
	silent := tree.host.AddFault(FakeDnsFault{Kind: FakeDnsFaultNoAnswer, Server: "ns1.examplehost.example", From: "resolver"})
	tree.resolver.Flush("shop.example")
	if reply := tree.ask(t, "udp", "shop.example.", dns.TypeTXT); reply.Rcode != dns.RcodeServerFailure || testBogus(reply) {
		t.Errorf("with both servers failing %v", reply)
	}
	failing.Remove()
	silent.Remove()
	told := tree.resolver.AddFault(FakeDnsFault{Kind: FakeDnsFaultBogus, Name: "shop.example.", Count: 1})
	if reply := tree.ask(t, "udp", "shop.example.", dns.TypeTXT); !testBogus(reply) || told.ActedCount() != 1 {
		t.Errorf("told to answer bogus, it gave %v", reply)
	}
	// the domain moves to another host, unsigned: its old answers go with their TTLs
	newSettings := DefaultFakeDnsHostSettings()
	newSettings.Name = "otherhost"
	newSettings.Clock = tree.clock
	newSettings.Network = tree.network
	newSettings.Servers = []FakeDnsHostServer{{Name: "ns1.otherhost.example.", Address: netip.MustParseAddr("203.0.113.153")}}
	other, err := NewFakeDnsHost(newSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	if err := errors.Join(
		other.AddZone("shop.example", FakeDnsHostZoneSettings{}),
		other.AddRecord("shop.example", "@", "TXT", "moved"),
		tree.registry.Delegate("shop.example", other),
	); err != nil {
		t.Fatal(err)
	}
	tree.host.RemoveZone("shop.example")
	tree.clock.Advance(time.Hour)
	if reply := tree.ask(t, "udp", "shop.example.", dns.TypeTXT); reply.AuthenticatedData || !slices.Equal(testAnswerTexts(reply), []string{"shop.example. TXT moved"}) {
		t.Errorf("after the move %v (%v)", reply, tree.resolver.BogusReasons())
	}
}

// A relay before a real server fails and forges for whom it is told to, and holds still while the zone moves.
func TestFakeDnsRelay(t *testing.T) {
	tree := newTestDnsTree(t)
	relay, err := NewFakeDnsRelay(&FakeDnsRelaySettings{
		Name: "ns2.zone.example.", Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.53")}, Network: tree.network, Clock: tree.clock,
		Authority: FakeDnsAuthorityFunc(func(ctx context.Context, from string, query *dns.Msg) (*dns.Msg, error) {
			return tree.network.Exchange(ctx, "relay", netip.MustParseAddr("203.0.113.53"), query)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.Close)
	ask := func() string {
		return strings.Join(testAnswerTexts(testDnsAsk(t, tree.host, "udp", "198.51.100.53:53", "shop.example.", dns.TypeTXT)), "|")
	}
	if got := ask(); got != "shop.example. TXT v=spf1 -all" {
		t.Fatalf("through the relay %q", got)
	}
	relay.Hold()
	if err := tree.host.ReplaceRecord("shop.example", "@", "TXT", "two"); err != nil {
		t.Fatal(err)
	}
	if got := ask(); got != "shop.example. TXT v=spf1 -all" {
		t.Errorf("a held relay gave %q", got)
	}
	// a question it was never asked has no old answer, and the log says so
	testDnsAsk(t, tree.host, "udp", "198.51.100.53:53", "www.shop.example.", dns.TypeA)
	if queries := relay.Queries(); len(queries) != 3 || queries[0].Stale || !queries[1].Stale || queries[1].Unscripted || queries[2].Stale || !queries[2].Unscripted {
		t.Errorf("a held relay logged %+v", queries)
	}
	relay.Release()
	if got := ask(); got != "shop.example. TXT two" {
		t.Errorf("a released relay gave %q", got)
	}
	forged := &dns.TXT{Hdr: dns.RR_Header{Name: "shop.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{"forged"}}
	fault := relay.AddFault(FakeDnsFault{Kind: FakeDnsFaultForge, From: "resolver", Type: dns.TypeTXT, Records: []dns.RR{forged}})
	tree.resolver.Stub("plain.example", relay.Server())
	if got := ask(); got != "shop.example. TXT two" || fault.ActedCount() != 0 {
		t.Errorf("another asker's fault gave %q", got)
	}
	forged.Hdr.Name = "plain.example."
	if texts, err := tree.resolver.LookupTxt(t.Context(), "plain.example"); err != nil || !slices.Equal(texts, []string{"forged"}) || fault.ActedCount() != 1 {
		t.Errorf("the resolver was told %v, %v", texts, err)
	}
	froms := []string{}
	for _, query := range relay.Queries() {
		froms = append(froms, query.From)
	}
	if !slices.Contains(froms, "urnetwork") || !slices.Contains(froms, "resolver") {
		t.Errorf("the relay's log names %v", froms)
	}
}
