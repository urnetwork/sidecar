package sidecartest

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/urnetwork/sidecar/dnsservice"
)

// A harness named name on net, its snapshots under the test's directory.
func newTestDnsHarness(t *testing.T, net *Net, name string) *DnsHarness {
	t.Helper()
	settings := DefaultDnsHarnessSettings()
	settings.Name = name
	settings.Directory = t.TempDir()
	harness, err := NewDnsHarness(t.Context(), net, settings)
	if err != nil {
		t.Fatal(err)
	}
	// before the directory goes, which an edge writes until it stops
	t.Cleanup(harness.Close)
	return harness
}

// A TXT row at label under net1 of the harness's root.
func dnsHarnessTestTxt(harness *DnsHarness, label string, text string) dnsservice.DnsRecordSet {
	return dnsservice.DnsRecordSet{
		Owner: label + ".net1." + harness.Root(),
		Type:  dns.TypeTXT,
		Ttl:   300,
		Kind:  dnsservice.DnsRecordKindUser,
		Rdata: []string{`"` + text + `"`},
	}
}

// What ns answers for name and rrType over TCP: the rcode and each record's RDATA, sorted.
func dnsHarnessTestAnswer(t *testing.T, harness *DnsHarness, ns string, name string, rrType uint16) (int, []string) {
	t.Helper()
	query := &dns.Msg{}
	query.SetQuestion(name, rrType)
	reply, err := harness.Query(t.Context(), ns, query)
	if err != nil {
		t.Fatalf("%s %s at %s: %v", name, dns.TypeToString[rrType], ns, err)
	}
	rdatas := []string{}
	for _, record := range reply.Answer {
		if record.Header().Rrtype == rrType {
			rdatas = append(rdatas, dnsHarnessRdata(record))
		}
	}
	slices.Sort(rdatas)
	return reply.Rcode, rdatas
}

// The SOA serial ns answers for the harness's root.
func dnsHarnessTestSoaSerial(t *testing.T, harness *DnsHarness, ns string) uint32 {
	t.Helper()
	serial, err := (&dnsHarnessSoaReader{harness: harness}).ReadSoa(t.Context(), harness.Root(), ns)
	if err != nil {
		t.Fatalf("SOA at %s: %v", ns, err)
	}
	return serial
}

// A write is served by both edges at the serial it took: the same SOA and the same record at each,
// over TCP and UDP alike.
func TestDnsHarnessWriteReachesBothEdgesAtOneSerial(t *testing.T) {
	net := newTestNet(t)
	harness := newTestDnsHarness(t, net, "dns")
	if len(harness.Settings().Ns) != 2 {
		t.Fatalf("ns %v", harness.Settings().Ns)
	}
	serial, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{
		Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "hello", "one")},
	})
	if err != nil {
		t.Fatal(err)
	}
	name := "hello.net1." + harness.Root()
	for _, ns := range harness.Settings().Ns {
		if soaSerial := dnsHarnessTestSoaSerial(t, harness, ns); soaSerial != uint32(serial) {
			t.Errorf("%s serves SOA %d, want %d", ns, soaSerial, serial)
		}
		if rcode, texts := dnsHarnessTestAnswer(t, harness, ns, name, dns.TypeTXT); rcode != dns.RcodeSuccess || !slices.Equal(texts, []string{`"one"`}) {
			t.Errorf("%s answers %s %v", ns, dns.RcodeToString[rcode], texts)
		}
		query := &dns.Msg{}
		query.SetQuestion(name, dns.TypeTXT)
		reply, err := harness.QueryUdp(t.Context(), ns, query, netip.MustParseAddr("198.51.100.7"))
		if err != nil || len(reply.Answer) != 1 || !reply.Authoritative {
			t.Errorf("%s over udp: %v %v", ns, reply, err)
		}
	}
	// a second write moves both on together
	next, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{
		Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "hello", "two")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if next != serial+1 {
		t.Errorf("serial %d after %d", next, serial)
	}
	for _, ns := range harness.Settings().Ns {
		if soaSerial := dnsHarnessTestSoaSerial(t, harness, ns); soaSerial != uint32(next) {
			t.Errorf("%s serves SOA %d, want %d", ns, soaSerial, next)
		}
		if _, texts := dnsHarnessTestAnswer(t, harness, ns, name, dns.TypeTXT); !slices.Equal(texts, []string{`"two"`}) {
			t.Errorf("%s answers %v", ns, texts)
		}
	}
}

// A failed interface leaves *, @ and the network's own names on both edges, and a router mx too, since
// a host that is down fails its 25 banner as well; a restored one comes back to both.
func TestDnsHarnessFailedInterfaceLeavesBothEdgesAnswers(t *testing.T) {
	net := newTestNet(t)
	harness := newTestDnsHarness(t, net, "dns")
	if _, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{Upserts: harness.NetworkRows("", "net1")}); err != nil {
		t.Fatal(err)
	}
	all := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
	check := func(what string, wantEdge []string, wantRouter []string) {
		t.Helper()
		for _, ns := range harness.Settings().Ns {
			for _, name := range []string{"www.net1." + harness.Root(), "net1." + harness.Root()} {
				if _, addresses := dnsHarnessTestAnswer(t, harness, ns, name, dns.TypeA); !slices.Equal(addresses, wantEdge) {
					t.Errorf("%s: %s answers %s with %v, want %v", what, ns, name, addresses, wantEdge)
				}
			}
			if _, addresses := dnsHarnessTestAnswer(t, harness, ns, "mx.net1."+harness.Root(), dns.TypeA); !slices.Equal(addresses, wantRouter) {
				t.Errorf("%s: %s answers mx with %v, want %v", what, ns, addresses, wantRouter)
			}
		}
	}
	check("all healthy", all, all[1:])
	if err := harness.FailInterface(t.Context(), "lb-2"); err != nil {
		t.Fatal(err)
	}
	check("lb-2 failed", []string{"192.0.2.1", "192.0.2.3"}, all[2:])
	for _, ns := range harness.Settings().Ns {
		if _, addresses := dnsHarnessTestAnswer(t, harness, ns, "www.net1."+harness.Root(), dns.TypeAAAA); !slices.Equal(addresses, []string{"2001:db8::1", "2001:db8::3"}) {
			t.Errorf("%s answers AAAA %v", ns, addresses)
		}
	}
	if err := harness.RestoreInterface(t.Context(), "lb-2"); err != nil {
		t.Fatal(err)
	}
	check("lb-2 restored", all, all[1:])
	// a drain takes an interface out of router answers as well
	if err := harness.DrainInterface(t.Context(), "lb-3"); err != nil {
		t.Fatal(err)
	}
	check("lb-3 drained", all[:2], all[1:2])
	if err := harness.UndrainInterface(t.Context(), "lb-3"); err != nil {
		t.Fatal(err)
	}
	check("lb-3 back", all, all[1:])
	if err := harness.FailInterface(t.Context(), "lb-9"); !errors.Is(err, ErrDnsHarnessSettings) {
		t.Errorf("an unknown interface: %v", err)
	}
	if err := harness.FailInterfaceBanner(t.Context(), "lb-9"); !errors.Is(err, ErrDnsHarnessSettings) {
		t.Errorf("an unknown interface's banner: %v", err)
	}
}

// Two harnesses on one Net share nothing: neither serves the other's writes, a failure in one leaves
// the other's answers alone, and each signs with keys of its own.
func TestDnsHarnessesShareNothing(t *testing.T) {
	net := newTestNet(t)
	first := newTestDnsHarness(t, net, "first")
	second := newTestDnsHarness(t, net, "second")
	for _, harness := range []*DnsHarness{first, second} {
		if _, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{Upserts: harness.NetworkRows("", "net1")}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := first.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{
		Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(first, "only", "first")},
	}); err != nil {
		t.Fatal(err)
	}
	for _, ns := range second.Settings().Ns {
		if rcode, texts := dnsHarnessTestAnswer(t, second, ns, "only.net1."+second.Root(), dns.TypeTXT); len(texts) != 0 {
			t.Errorf("second's %s answers first's write: %s %v", ns, dns.RcodeToString[rcode], texts)
		}
	}
	if err := first.FailInterface(t.Context(), "lb-1"); err != nil {
		t.Fatal(err)
	}
	for _, ns := range first.Settings().Ns {
		if _, addresses := dnsHarnessTestAnswer(t, first, ns, "www.net1."+first.Root(), dns.TypeA); slices.Contains(addresses, "192.0.2.1") {
			t.Errorf("first's %s still answers lb-1: %v", ns, addresses)
		}
		if _, addresses := dnsHarnessTestAnswer(t, second, ns, "www.net1."+second.Root(), dns.TypeA); !slices.Contains(addresses, "192.0.2.1") {
			t.Errorf("second's %s lost lb-1 to first's failure: %v", ns, addresses)
		}
	}
	_, firstKeys := dnsHarnessTestAnswer(t, first, "ns1", first.Root(), dns.TypeDNSKEY)
	_, secondKeys := dnsHarnessTestAnswer(t, second, "ns1", second.Root(), dns.TypeDNSKEY)
	if len(firstKeys) != 2 || len(secondKeys) != 2 || slices.ContainsFunc(firstKeys, func(key string) bool { return slices.Contains(secondKeys, key) }) {
		t.Errorf("DNSKEYs %v and %v", firstKeys, secondKeys)
	}
	if first.Bearer(dnsservice.DnsCallerEdge) == second.Bearer(dnsservice.DnsCallerEdge) || first.Store() == second.Store() {
		t.Error("the harnesses share a bearer or a store")
	}
	if first.EdgeMetrics("ns1") == second.EdgeMetrics("ns1") || first.EdgeMetrics("ns1") == first.EdgeMetrics("ns2") {
		t.Error("processes share metrics")
	}
}

// A second harness under a name already on the Net is refused before it starts anything.
func TestDnsHarnessRefusesANameAlreadyOnTheNet(t *testing.T) {
	net := newTestNet(t)
	newTestDnsHarness(t, net, "dns")
	settings := DefaultDnsHarnessSettings()
	settings.Directory = t.TempDir()
	if _, err := NewDnsHarness(t.Context(), net, settings); !errors.Is(err, ErrDnsHarnessSettings) {
		t.Errorf("a second dns: %v", err)
	}
	settings.Name = "other"
	settings.Dns.Edge.UdpReaderCount = 4
	if _, err := NewDnsHarness(t.Context(), net, settings); !errors.Is(err, ErrDnsHarnessSettings) {
		t.Errorf("four udp readers: %v", err)
	}
	settings.Dns.Edge.UdpReaderCount = 1
	settings.Directory = ""
	if _, err := NewDnsHarness(t.Context(), net, settings); !errors.Is(err, ErrDnsHarnessSettings) {
		t.Errorf("no directory: %v", err)
	}
}

// A net.Resolver from the harness looks names up through one edge, as TLS's and MAIL's tests do.
func TestDnsHarnessResolverLooksUpThroughAnEdge(t *testing.T) {
	net := newTestNet(t)
	harness := newTestDnsHarness(t, net, "dns")
	upserts := append(harness.NetworkRows("", "net1"), dnsHarnessTestTxt(harness, "notes", "resolved"))
	if _, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{Upserts: upserts}); err != nil {
		t.Fatal(err)
	}
	resolver := harness.Resolver("ns2")
	texts, err := resolver.LookupTXT(t.Context(), "notes.net1."+harness.Root())
	if err != nil || !slices.Equal(texts, []string{"resolved"}) {
		t.Errorf("TXT %v %v", texts, err)
	}
	addresses, err := resolver.LookupHost(t.Context(), "www.net1."+harness.Root())
	slices.Sort(addresses)
	want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1", "2001:db8::2", "2001:db8::3"}
	if err != nil || !slices.Equal(addresses, want) {
		t.Errorf("host %v %v", addresses, err)
	}
	mxs, err := resolver.LookupMX(t.Context(), "net1."+harness.Root())
	if err != nil || len(mxs) != 1 || mxs[0].Host != "mx.net1."+harness.Root() {
		t.Errorf("MX %v %v", mxs, err)
	}
	if _, err := resolver.LookupHost(t.Context(), "nothing.example."); err == nil {
		t.Error("a name in no root resolved")
	}
}

// With the block down the edges keep answering what they hold (D-DNS-3), and a write waits for it.
func TestDnsHarnessEdgesKeepServingWithTheBlockDown(t *testing.T) {
	net := newTestNet(t)
	harness := newTestDnsHarness(t, net, "dns")
	serial, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{
		Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "kept", "before")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := net.Kill(harness.ApiProcess()); err != nil {
		t.Fatal(err)
	}
	if harness.Api() != nil {
		t.Error("a killed block still reads as running")
	}
	if _, err := harness.Write(t.Context(), &dnsservice.DnsZoneWrite{
		Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "kept", "after")},
	}); err != nil {
		t.Fatal(err)
	}
	for _, ns := range harness.Settings().Ns {
		if soaSerial := dnsHarnessTestSoaSerial(t, harness, ns); soaSerial != uint32(serial) {
			t.Errorf("%s serves %d with the block down, want %d", ns, soaSerial, serial)
		}
		if _, texts := dnsHarnessTestAnswer(t, harness, ns, "kept.net1."+harness.Root(), dns.TypeTXT); !slices.Equal(texts, []string{`"before"`}) {
			t.Errorf("%s answers %v", ns, texts)
		}
	}
}

// A killed edge answers nothing, the other keeps serving, and a restart catches up from its local
// snapshot and the feed.
func TestDnsHarnessKilledEdgeRestartsAndCatchesUp(t *testing.T) {
	net := newTestNet(t)
	harness := newTestDnsHarness(t, net, "dns")
	if err := net.Kill(harness.EdgeProcess("ns1")); err != nil {
		t.Fatal(err)
	}
	query := &dns.Msg{}
	query.SetQuestion(harness.Root(), dns.TypeSOA)
	if _, err := harness.Query(t.Context(), "ns1", query); !errors.Is(err, ErrDnsHarnessDown) {
		t.Errorf("a killed edge: %v", err)
	}
	serial, err := harness.Write(t.Context(), &dnsservice.DnsZoneWrite{
		Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "late", "written")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.AwaitServed(t.Context(), harness.Root(), serial, "ns2"); err != nil {
		t.Fatal(err)
	}
	if err := net.Restart(harness.EdgeProcess("ns1"), harness.EdgeProcess("ns1")); err != nil {
		t.Fatal(err)
	}
	if err := harness.AwaitServed(t.Context(), harness.Root(), serial); err != nil {
		t.Fatal(err)
	}
	if _, texts := dnsHarnessTestAnswer(t, harness, "ns1", "late.net1."+harness.Root(), dns.TypeTXT); !slices.Equal(texts, []string{`"written"`}) {
		t.Errorf("the restarted edge answers %v", texts)
	}
}

// GET ready through the harness's block reads both edges' SOAs in memory: canary_failing until the
// site monitor reports, then ready, and waiting is never the answer once both serve the serial.
func TestDnsHarnessReadyReadsBothEdges(t *testing.T) {
	net := newTestNet(t)
	harness := newTestDnsHarness(t, net, "dns")
	challenge := dnsservice.DnsRecordSet{
		Owner: "_acme-challenge.www.net1." + harness.Root(),
		Type:  dns.TypeTXT,
		Ttl:   harness.Settings().Ttl.Challenge,
		Kind:  dnsservice.DnsRecordKindChallenge,
		Rdata: []string{`"challenge-digest"`},
	}
	serial, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{Upserts: []dnsservice.DnsRecordSet{challenge}})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := harness.Ready(t.Context(), harness.Root(), serial)
	if err != nil || answer.Answer != dnsservice.DnsReadyCanaryFailing {
		t.Fatalf("with no verdict: %v %v", answer, err)
	}
	harness.ReportCanary(harness.Root(), dnsservice.DnsCanarySourceSite, serial, true)
	answer, err = harness.Ready(t.Context(), harness.Root(), serial)
	if err != nil || answer.Answer != dnsservice.DnsReadyReady || answer.Serial != serial {
		t.Errorf("with a clean verdict: %v %v", answer, err)
	}
}

// Close stops every edge's writes before it returns, the local snapshots written, so the directory can
// go while the Net still runs, and nothing answers afterwards.
func TestDnsHarnessCloseStopsEveryWriteBeforeItReturns(t *testing.T) {
	net := newTestNet(t)
	settings := DefaultDnsHarnessSettings()
	settings.Directory = t.TempDir()
	harness, err := NewDnsHarness(t.Context(), net, settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{Upserts: harness.NetworkRows("", "net1")}); err != nil {
		t.Fatal(err)
	}
	// moves the clock past the snapshot writers' interval, so their writes are in flight
	if err := harness.ProbeRounds(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	harness.Close()
	for _, ns := range harness.Settings().Ns {
		matches, err := filepath.Glob(filepath.Join(settings.Directory, harness.EdgeProcess(ns), "*", "*"))
		if err != nil || len(matches) == 0 {
			t.Errorf("%s left no local snapshot: %v %v", ns, matches, err)
		}
	}
	if err := os.RemoveAll(settings.Directory); err != nil {
		t.Fatal(err)
	}
	query := &dns.Msg{}
	query.SetQuestion(harness.Root(), dns.TypeSOA)
	if _, err := harness.Query(t.Context(), "ns1", query); !errors.Is(err, ErrDnsHarnessDown) {
		t.Errorf("a closed harness answered: %v", err)
	}
	if _, err := os.Stat(settings.Directory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("something wrote after Close: %v", err)
	}
	harness.Close()
}

// A window that fails its self-check never serves (§12.6): once the block names one, both edges keep the window that
// passed, and an edge stopped and started to reload serves nothing until the block names a good one again.
func TestDnsHarnessKeyWindowFaultNeverServes(t *testing.T) {
	net := newTestNet(t)
	harness := newTestDnsHarness(t, net, "dns")
	inception := func(ns string) uint32 {
		t.Helper()
		query := &dns.Msg{}
		query.SetQuestion(harness.Root(), dns.TypeDNSKEY)
		query.SetEdns0(1232, true)
		reply, err := harness.Query(t.Context(), ns, query)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range reply.Answer {
			if rrsig, ok := record.(*dns.RRSIG); ok {
				return rrsig.Inception
			}
		}
		t.Fatalf("%s serves no DNSKEY RRSIG", ns)
		return 0
	}
	first := inception("ns1")
	harness.SetKeyWindowFault(func(window *dnsservice.DnsKeyWindow) *dnsservice.DnsKeyWindow {
		corrupt := *window
		corrupt.Rrsigs = []string{strings.Replace(window.Rrsigs[0], " harness.example. ", " harness.example. AAAA", 1)}
		return &corrupt
	})
	net.Clock().Advance(7 * 24 * time.Hour)
	if _, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "keys", "after the fault")}}); err != nil {
		t.Fatal(err)
	}
	for _, ns := range harness.Settings().Ns {
		if got := inception(ns); got != first {
			t.Errorf("%s serves a window from %d, not %d", ns, got, first)
		}
	}
	// stopped, its snapshot written, and started to reload: it may serve only what the failing window checks
	harness.SetRequireReload("ns2", true)
	if err := harness.StopEdge("ns2"); err != nil {
		t.Fatal(err)
	}
	if err := net.Restart(harness.EdgeProcess("ns2"), harness.EdgeProcess("ns2")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.Write(t.Context(), &dnsservice.DnsZoneWrite{Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "keys", "for the restart")}}); err != nil {
		t.Fatal(err)
	}
	for {
		_, timerAdded := net.Clock().WatchTimers()
		if 1 <= harness.EdgeMetrics("ns2").Value("urnetwork_dnsedge_self_checks_total", "fail") {
			break
		}
		select {
		case <-timerAdded:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
	}
	if harness.Edge("ns2").Ready() {
		t.Fatal("ready on a failing window")
	}
	harness.SetKeyWindowFault(nil)
	if err := harness.StopEdge("ns2"); err != nil {
		t.Fatal(err)
	}
	if err := net.Restart(harness.EdgeProcess("ns2"), harness.EdgeProcess("ns2")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "keys", "after the fix")}}); err != nil {
		t.Fatal(err)
	}
	for _, ns := range harness.Settings().Ns {
		if got := inception(ns); got == first {
			t.Errorf("%s still serves the first window", ns)
		}
	}
}

// Every RRSIG in reply's answer and authority verifies with zsk over the RRset it covers, and every
// RRset there has one.
func dnsHarnessTestSigned(t *testing.T, reply *dns.Msg, zsk *dns.DNSKEY) {
	t.Helper()
	for _, section := range [][]dns.RR{reply.Answer, reply.Ns} {
		rrsets := map[string][]dns.RR{}
		for _, record := range section {
			if _, ok := record.(*dns.RRSIG); !ok {
				key := dns.CanonicalName(record.Header().Name) + " " + dns.TypeToString[record.Header().Rrtype]
				rrsets[key] = append(rrsets[key], record)
			}
		}
		for _, record := range section {
			rrsig, ok := record.(*dns.RRSIG)
			if !ok {
				continue
			}
			key := dns.CanonicalName(rrsig.Hdr.Name) + " " + dns.TypeToString[rrsig.TypeCovered]
			if err := rrsig.Verify(zsk, rrsets[key]); err != nil {
				t.Errorf("%s: %v", key, err)
			}
			delete(rrsets, key)
		}
		if len(rrsets) != 0 {
			t.Errorf("unsigned %v in %v", rrsets, reply)
		}
	}
}

// With the ZSK in a signer process of its own, as on an edge host (owner decision 809): both edges
// serve answers it signed, and with the signer killed an answer whose signatures they cached still
// answers while one needing a fresh signature is SERVFAIL.
func TestDnsHarnessRemoteSignerServesSignedAnswers(t *testing.T) {
	net := newTestNet(t)
	settings := DefaultDnsHarnessSettings()
	settings.Name = "dns"
	settings.Directory = t.TempDir()
	settings.RemoteSigner = true
	harness, err := NewDnsHarness(t.Context(), net, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	if _, err := harness.WriteServed(t.Context(), &dnsservice.DnsZoneWrite{
		Upserts: []dnsservice.DnsRecordSet{dnsHarnessTestTxt(harness, "signed", "by the signer")},
	}); err != nil {
		t.Fatal(err)
	}
	zsk := harness.keys.rootDnskeys[harness.Root()][1]
	ask := func(ns string, name string) *dns.Msg {
		t.Helper()
		query := &dns.Msg{}
		query.SetQuestion(name, dns.TypeTXT)
		query.SetEdns0(1232, true)
		reply, err := harness.Query(t.Context(), ns, query)
		if err != nil {
			t.Fatalf("%s at %s: %v", name, ns, err)
		}
		return reply
	}
	name := "signed.net1." + harness.Root()
	for _, ns := range harness.Settings().Ns {
		reply := ask(ns, name)
		if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 2 {
			t.Fatalf("%s answers %v", ns, reply)
		}
		dnsHarnessTestSigned(t, reply, zsk)
	}
	if signatures := harness.SignerMetrics().Value("urnetwork_dnssigner_signatures_total", "answer"); signatures == 0 {
		t.Error("the signer counted no answer's signature")
	}
	if err := net.Kill(harness.SignerProcess()); err != nil {
		t.Fatal(err)
	}
	for _, ns := range harness.Settings().Ns {
		cached := ask(ns, name)
		if cached.Rcode != dns.RcodeSuccess || len(cached.Answer) != 2 {
			t.Errorf("%s with the signer killed answers %v", ns, cached)
		}
		dnsHarnessTestSigned(t, cached, zsk)
		if fresh := ask(ns, "fresh.net1."+harness.Root()); fresh.Rcode != dns.RcodeServerFailure || len(fresh.Answer) != 0 || len(fresh.Ns) != 0 {
			t.Errorf("%s answers a name needing a fresh signature with the signer killed: %v", ns, fresh)
		}
	}
}
