package dnsservice_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/dnsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Every block's report as the API keeps it (api_edges.go; owner decisions 808, 810; QD-1458's sixth and
// seventh answers): the entry a route-probes post keeps, the feed's failed marks from another host's fresh
// verdicts alone, the reported reader's every-block rule, GET edges for the site's monitor alone, ready
// waiting on every block behind each NS, and a block with no store behaving as before.

// The inventory these tests' blocks name: lb-1 on edge-a, lb-2 on edge-b, a router, and lb-3 on no host the
// inventory gives. Documentation addresses.
func edgesTestInterfaces() []dnsservice.DnsLbInterface {
	return []dnsservice.DnsLbInterface{
		{Name: "lb-1", Host: "edge-a", Ipv4: netip.MustParseAddr("192.0.2.1"), Ipv6: netip.MustParseAddr("2001:db8::1")},
		{Name: "lb-2", Host: "edge-b", Ipv4: netip.MustParseAddr("192.0.2.2"), Ipv6: netip.MustParseAddr("2001:db8::2"), Router: true},
		{Name: "lb-3", Ipv4: netip.MustParseAddr("192.0.2.3")},
	}
}

// A block with the fake report store and map store, the edges' inventory, and the reported reader as its
// SOA reader.
type testEdgesApi struct {
	*testApi
	reports *sidecartest.FakeDnsEdgeReportStore
}

// A block over the fakes, the edges' inventory its interfaces.
func newTestEdgesApi(t testing.TB) *testEdgesApi {
	t.Helper()
	reports := sidecartest.NewFakeDnsEdgeReportStore(nil)
	api := newTestApi(t, func(deps *dnsservice.DnsApiDeps) {
		deps.EdgeReports = reports
		deps.CustomHostMaps = sidecartest.NewFakeDnsCustomHostMapStore()
		deps.Interfaces = edgesTestInterfaces
	})
	return &testEdgesApi{testApi: api, reports: reports}
}

// A block's report: host and block, serving the test root at serial behind ns, its signer up, and verdicts.
func edgesTestReport(host string, block string, serial uint64, ns []string, verdicts ...dnsservice.DnsProbeVerdict) *dnsservice.DnsRouteProbeReport {
	return &dnsservice.DnsRouteProbeReport{
		Format:     dnsservice.DnsFormat,
		Interfaces: []dnsservice.DnsRouteProbeResult{},
		Host:       host,
		Block:      block,
		Served:     []dnsservice.DnsEdgeServed{{Root: edgeTestRoot, Serial: serial, Ns: ns}},
		SignerUp:   true,
		Verdicts:   verdicts,
	}
}

// One verdict.
func edgesTestVerdict(name string, kind string, family string, failed bool) dnsservice.DnsProbeVerdict {
	return dnsservice.DnsProbeVerdict{Name: name, Kind: kind, Family: family, Failed: failed}
}

// Posts report to route-probes as an edge does, wanting 204.
func (self *testEdgesApi) post(t testing.TB, report *dnsservice.DnsRouteProbeReport) {
	t.Helper()
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if recorder := self.serve(self.request(http.MethodPost, dnsservice.DnsRouteProbesPath, dnsservice.DnsCallerEdge, string(body))); recorder.Code != http.StatusNoContent {
		t.Fatalf("route-probes: %d %s", recorder.Code, recorder.Body.String())
	}
}

// The feed's answer for a caller at the root's serial, with nothing new: the interfaces it names now.
func (self *testEdgesApi) feedInterfaces(t testing.TB) map[string]dnsservice.DnsLbInterface {
	t.Helper()
	// a poll behind the serial answers at once
	answer := awaitFeedAnswer(t, self.askJournal(t, 0))
	interfaces := map[string]dnsservice.DnsLbInterface{}
	for _, lbInterface := range answer.Interfaces {
		interfaces[lbInterface.Name] = lbInterface
	}
	return interfaces
}

// The entries the store keeps now.
func (self *testEdgesApi) kept(t testing.TB) []*dnsservice.DnsEdgeReport {
	t.Helper()
	reports, err := self.reports.EdgeReports(t.Context(), edgeTestRoot, self.clock.Now(), time.Duration(self.settings.Api.EdgeReportKeepSeconds)*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return reports
}

// A post keeps the block's entry at the API's own time: the root's served serial, the NS dns.yml lists alone,
// the signer and the verdicts; a later post replaces it; a report naming no block keeps nothing.
func TestRouteProbesKeepEachBlocksEntry(t *testing.T) {
	api := newTestEdgesApi(t)
	verdict := edgesTestVerdict("lb-2", dnsservice.DnsProbeKindEdge, dnsservice.DnsProbeFamilyIpv4, true)
	api.post(t, edgesTestReport("edge-a", "g1", 7, []string{"ns1", "ns9"}, verdict))
	kept := api.kept(t)
	if len(kept) != 1 {
		t.Fatalf("kept %d", len(kept))
	}
	entry := kept[0]
	if entry.Host != "edge-a" || entry.Block != "g1" || entry.ServedSerial != 7 || !slices.Equal(entry.Ns, []string{"ns1"}) ||
		!entry.SignerUp || !slices.Equal(entry.Verdicts, []dnsservice.DnsProbeVerdict{verdict}) || !entry.ReportTime.Equal(api.clock.Now()) {
		t.Fatalf("kept %+v", entry)
	}
	api.clock.Advance(time.Second)
	later := edgesTestReport("edge-a", "g1", 8, []string{"ns1", "ns2"})
	later.SignerUp = false
	api.post(t, later)
	if kept := api.kept(t); len(kept) != 1 || kept[0].ServedSerial != 8 || kept[0].SignerUp || !slices.Equal(kept[0].Ns, []string{"ns1", "ns2"}) {
		t.Fatalf("after a later post: %+v", kept[0])
	}
	count, _ := api.reports.Records()
	api.post(t, &dnsservice.DnsRouteProbeReport{Format: dnsservice.DnsFormat, Interfaces: []dnsservice.DnsRouteProbeResult{}})
	if after, _ := api.reports.Records(); after != count {
		t.Errorf("a report naming no block kept an entry")
	}
	// a block serving another root only names no serial for this one
	other := edgesTestReport("edge-b", "g1", 0, nil)
	other.Served = []dnsservice.DnsEdgeServed{{Root: "other.example.", Serial: 99, Ns: []string{"ns1"}}}
	api.post(t, other)
	for _, entry := range api.kept(t) {
		if entry.Host == "edge-b" && (entry.ServedSerial != 0 || len(entry.Ns) != 0) {
			t.Errorf("another root's serial read as this one's: %+v", entry)
		}
	}
}

// The feed names a kind and family failed only by a fresh failed verdict from a block on another host than
// the interface's: never by the interface's own host, a passing verdict, a verdict on an interface the
// inventory gives no host, or one past probe.verdict_fresh_s.
func TestFeedNamesAFamilyFailedOnlyByAFreshVerdictFromAnotherHost(t *testing.T) {
	api := newTestEdgesApi(t)
	api.post(t, edgesTestReport("edge-a", "g1", 1, nil,
		// its own host's interface: no mark
		edgesTestVerdict("lb-1", dnsservice.DnsProbeKindEdge, dnsservice.DnsProbeFamilyIpv4, true),
		// another host's: marks edge/ipv6 alone
		edgesTestVerdict("lb-2", dnsservice.DnsProbeKindEdge, dnsservice.DnsProbeFamilyIpv6, true),
		edgesTestVerdict("lb-2", dnsservice.DnsProbeKindRouter, dnsservice.DnsProbeFamilyIpv4, false),
		// no host in the inventory: no mark
		edgesTestVerdict("lb-3", dnsservice.DnsProbeKindEdge, dnsservice.DnsProbeFamilyIpv4, true),
	))
	// lb-2's own host failing its router ipv4 marks nothing
	api.post(t, edgesTestReport("edge-b", "g1", 1, nil, edgesTestVerdict("lb-2", dnsservice.DnsProbeKindRouter, dnsservice.DnsProbeFamilyIpv4, true)))
	interfaces := api.feedInterfaces(t)
	want := []dnsservice.DnsProbeClass{{Kind: dnsservice.DnsProbeKindEdge, Family: dnsservice.DnsProbeFamilyIpv6}}
	if got := interfaces["lb-2"].Failed; !slices.Equal(got, want) {
		t.Errorf("lb-2 failed %+v, want %+v", got, want)
	}
	for _, name := range []string{"lb-1", "lb-3"} {
		if failed := interfaces[name].Failed; len(failed) != 0 {
			t.Errorf("%s failed %+v", name, failed)
		}
	}
	if interfaces["lb-1"].Host != "edge-a" {
		t.Errorf("the feed lost the host: %+v", interfaces["lb-1"])
	}
	// past the verdicts' freshness, and past the marks' round, nothing is failed
	api.clock.Advance(time.Duration(api.settings.Probe.VerdictFreshSeconds+1) * time.Second)
	if failed := api.feedInterfaces(t)["lb-2"].Failed; len(failed) != 0 {
		t.Errorf("a stale verdict still marks: %+v", failed)
	}
}

// The marks are worked out once a round: a verdict posted within the round shows from the next.
func TestFeedMarksAreWorkedOutOnceARound(t *testing.T) {
	api := newTestEdgesApi(t)
	if failed := api.feedInterfaces(t)["lb-2"].Failed; len(failed) != 0 {
		t.Fatalf("before any verdict: %+v", failed)
	}
	api.post(t, edgesTestReport("edge-a", "g1", 1, nil, edgesTestVerdict("lb-2", dnsservice.DnsProbeKindEdge, dnsservice.DnsProbeFamilyIpv4, true)))
	if failed := api.feedInterfaces(t)["lb-2"].Failed; len(failed) != 0 {
		t.Errorf("within the round: %+v", failed)
	}
	api.clock.Advance(time.Duration(api.settings.Probe.IntervalSeconds) * time.Second)
	if failed := api.feedInterfaces(t)["lb-2"].Failed; len(failed) != 1 {
		t.Errorf("the next round: %+v", failed)
	}
}

// An NS's served serial is the least of the fresh blocks behind it; one silent block there, or none at all,
// reads as not answering; a block forgotten at keep counts no more.
func TestReportedSoaReaderReadsEveryBlockBehindAnNs(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := edgeTestSettings(t)
	store := sidecartest.NewFakeDnsEdgeReportStore(nil)
	reader := dnsservice.NewDnsReportedSoaReader(store, settings, clock)
	keep := time.Duration(settings.Api.EdgeReportKeepSeconds) * time.Second
	record := func(host string, block string, serial uint64, ns ...string) {
		t.Helper()
		report := &dnsservice.DnsEdgeReport{Format: dnsservice.DnsFormat, Host: host, Block: block, Ns: ns, ServedSerial: serial, ReportTime: clock.Now()}
		if err := store.RecordEdgeReport(t.Context(), edgeTestRoot, report, keep); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reader.ReadSoa(t.Context(), edgeTestRoot, "ns1"); !errors.Is(err, dnsservice.ErrDnsNsSilent) {
		t.Fatalf("no block: %v", err)
	}
	record("edge-a", "g1", 1<<32+9, "ns1")
	record("edge-a", "g2", 1<<32+7, "ns1")
	record("edge-b", "g1", 12, "ns2")
	record("edge-c", "g1", 3)
	if serial, err := reader.ServedSerial(t.Context(), edgeTestRoot, "ns1"); err != nil || serial != 1<<32+7 {
		t.Fatalf("ns1: %d %v", serial, err)
	}
	if soa, err := reader.ReadSoa(t.Context(), edgeTestRoot, "ns1"); err != nil || soa != 7 {
		t.Fatalf("ns1's SOA: %d %v", soa, err)
	}
	if serial, err := reader.ServedSerial(t.Context(), edgeTestRoot, "ns2"); err != nil || serial != 12 {
		t.Fatalf("ns2: %d %v", serial, err)
	}
	if highest, err := dnsservice.DnsEdgeReportsMaxServed(t.Context(), store, settings, edgeTestRoot, clock.Now()); err != nil || highest != 1<<32+9 {
		t.Fatalf("the highest: %d %v", highest, err)
	}
	// g2 goes silent while g1 reports on
	clock.Advance(time.Duration(settings.Api.EdgeReportFreshSeconds) * time.Second)
	record("edge-a", "g1", 1<<32+10, "ns1")
	if _, err := reader.ServedSerial(t.Context(), edgeTestRoot, "ns1"); !errors.Is(err, dnsservice.ErrDnsNsSilent) || !strings.Contains(err.Error(), "edge-a/g2") {
		t.Fatalf("a silent block behind ns1: %v", err)
	}
	// silent ones still count toward the highest
	if highest, err := dnsservice.DnsEdgeReportsMaxServed(t.Context(), store, settings, edgeTestRoot, clock.Now()); err != nil || highest != 1<<32+10 {
		t.Fatalf("the highest with a silent block: %d %v", highest, err)
	}
	// g2 forgotten at keep, as a block retired for good
	clock.Advance(keep)
	record("edge-a", "g1", 1<<32+11, "ns1")
	if serial, err := reader.ServedSerial(t.Context(), edgeTestRoot, "ns1"); err != nil || serial != 1<<32+11 {
		t.Fatalf("after g2 is forgotten: %d %v", serial, err)
	}
}

// A block behind an NS counts though its report is from after the reader's now, as one is that another API block took
// on a clock ahead of this one's, or that landed as the reader read the store: the NS stays at that block's serial, and
// the restore lands above it. Left out, the block was waited for by nobody, so GET ready answered ready while it still
// served the zone from before a challenge. One further ahead than an entry is fresh reads as silent, which waits too.
func TestReportedSoaReaderCountsABlockWhoseReportIsAheadOfItsClock(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := edgeTestSettings(t)
	store := sidecartest.NewFakeDnsEdgeReportStore(nil)
	reader := dnsservice.NewDnsReportedSoaReader(store, settings, clock)
	record := func(block string, serial uint64, reportTime time.Time) {
		t.Helper()
		report := &dnsservice.DnsEdgeReport{Format: dnsservice.DnsFormat, Host: "edge-a", Block: block, Ns: []string{"ns1"}, ServedSerial: serial, ReportTime: reportTime}
		if err := store.RecordEdgeReport(t.Context(), edgeTestRoot, report, time.Duration(settings.Api.EdgeReportKeepSeconds)*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	fresh := time.Duration(settings.Api.EdgeReportFreshSeconds) * time.Second
	record("g1", 9, clock.Now())
	record("g2", 7, clock.Now().Add(time.Millisecond))
	if serial, err := reader.ServedSerial(t.Context(), edgeTestRoot, "ns1"); err != nil || serial != 7 {
		t.Fatalf("a block a millisecond ahead: %d %v, want its 7", serial, err)
	}
	record("g2", 12, clock.Now().Add(time.Millisecond))
	if highest, err := dnsservice.DnsEdgeReportsMaxServed(t.Context(), store, settings, edgeTestRoot, clock.Now()); err != nil || highest != 12 {
		t.Fatalf("the highest with a block ahead: %d %v, want its 12", highest, err)
	}
	record("g2", 12, clock.Now().Add(fresh))
	if _, err := reader.ServedSerial(t.Context(), edgeTestRoot, "ns1"); !errors.Is(err, dnsservice.ErrDnsNsSilent) {
		t.Fatalf("a block further ahead than fresh: %v", err)
	}
}

// GET edges lists every kept block for the site's monitor alone, with the root's serial and which are fresh,
// and a block with no store answers it 503.
func TestEdgesListsEveryBlockForTheSiteMonitor(t *testing.T) {
	api := newTestEdgesApi(t)
	api.post(t, edgesTestReport("edge-b", "g1", 1, []string{"ns2"}))
	api.clock.Advance(time.Duration(api.settings.Api.EdgeReportFreshSeconds) * time.Second)
	silentAt := api.clock.Now()
	api.post(t, edgesTestReport("edge-a", "g1", 1, []string{"ns1"}))
	reply := api.serve(api.request(http.MethodGet, dnsservice.DnsEdgesPath, dnsservice.DnsCallerMonitor, ""))
	answer := &dnsservice.DnsEdgesAnswer{}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), answer) != nil {
		t.Fatalf("edges: %d %s", reply.Code, reply.Body.String())
	}
	if answer.Root != edgeTestRoot || answer.Serial != 1 || len(answer.Edges) != 2 {
		t.Fatalf("edges %+v", answer)
	}
	first, second := answer.Edges[0], answer.Edges[1]
	if first.Host != "edge-a" || !first.Fresh || !first.ReportTime.Equal(silentAt) || !slices.Equal(first.Ns, []string{"ns1"}) || !first.SignerUp {
		t.Errorf("edge-a %+v", first)
	}
	if second.Host != "edge-b" || second.Fresh {
		t.Errorf("edge-b, silent, %+v", second)
	}
	for _, class := range []dnsservice.DnsCallerClass{dnsservice.DnsCallerEdge, dnsservice.DnsCallerCerts, dnsservice.DnsCallerMonitorOutside} {
		if reply := api.serve(api.request(http.MethodGet, dnsservice.DnsEdgesPath, class, "")); reply.Code != http.StatusForbidden {
			t.Errorf("%s read the edges: %d", class, reply.Code)
		}
	}
	bare := newTestApi(t, nil)
	if reply := bare.serve(bare.request(http.MethodGet, dnsservice.DnsEdgesPath, dnsservice.DnsCallerMonitor, "")); reply.Code != http.StatusServiceUnavailable {
		t.Errorf("with no store: %d", reply.Code)
	}
}

// A DnsSoaReader whose reader is set once the block it reads for has its clock.
type edgesLateSoaReader struct {
	reader *dnsservice.DnsReportedSoaReader
}

// The set reader's read.
func (self *edgesLateSoaReader) ReadSoa(ctx context.Context, root string, ns string) (uint32, error) {
	return self.reader.ReadSoa(ctx, root, ns)
}

// GET ready over the reported reader, as a host wires it, holds until every block behind each running NS
// serves the serial, and a silent block behind one keeps it waiting to the hold's end.
func TestReadyWaitsOnEveryBlockBehindEachNs(t *testing.T) {
	reports := sidecartest.NewFakeDnsEdgeReportStore(nil)
	late := &edgesLateSoaReader{}
	api := newTestApi(t, func(deps *dnsservice.DnsApiDeps) {
		deps.EdgeReports = reports
		deps.CustomHostMaps = sidecartest.NewFakeDnsCustomHostMapStore()
		deps.Interfaces = edgesTestInterfaces
		deps.SoaReader = late
	})
	late.reader = dnsservice.NewDnsReportedSoaReader(reports, api.settings, api.clock)
	edges := &testEdgesApi{testApi: api, reports: reports}
	api.cleanCanary()
	edges.post(t, edgesTestReport("edge-a", "g1", 1, []string{"ns1"}))
	edges.post(t, edgesTestReport("edge-a", "g2", 0, []string{"ns1"}))
	edges.post(t, edgesTestReport("edge-b", "g1", 1, []string{"ns2"}))
	answers := api.askReady(t, 1)
	api.awaitParked(t, 1)
	// g2 reloads and serves the serial; the next round a second on reads every block at it
	edges.post(t, edgesTestReport("edge-a", "g2", 1, []string{"ns1"}))
	api.clock.Advance(time.Second)
	if answer := api.awaitAnswer(t, answers); answer.Answer != dnsservice.DnsReadyReady {
		t.Fatalf("every block at the serial: %+v", answer)
	}
	// g2 goes silent while the others report on
	api.clock.Advance(time.Duration(api.settings.Api.EdgeReportFreshSeconds) * time.Second)
	edges.post(t, edgesTestReport("edge-a", "g1", 1, []string{"ns1"}))
	edges.post(t, edgesTestReport("edge-b", "g1", 1, []string{"ns2"}))
	answers = api.askReady(t, 1)
	api.awaitParked(t, 1)
	api.clock.Advance(time.Duration(api.settings.Api.ReadyHoldSeconds) * time.Second)
	if answer := api.awaitAnswer(t, answers); answer.Answer != dnsservice.DnsReadyWaiting {
		t.Fatalf("a silent block behind ns1: %+v", answer)
	}
}

// With no store the block keeps no entry, names no failed mark and answers route probes as before.
func TestNoEdgeReportStoreKeepsTheFeedAsBefore(t *testing.T) {
	api := newTestApi(t, func(deps *dnsservice.DnsApiDeps) {
		deps.CustomHostMaps = sidecartest.NewFakeDnsCustomHostMapStore()
		deps.Interfaces = edgesTestInterfaces
	})
	edges := &testEdgesApi{testApi: api}
	edges.post(t, edgesTestReport("edge-a", "g1", 1, nil, edgesTestVerdict("lb-2", dnsservice.DnsProbeKindEdge, dnsservice.DnsProbeFamilyIpv4, true)))
	api.clock.Advance(time.Duration(api.settings.Probe.IntervalSeconds) * time.Second)
	for name, lbInterface := range edges.feedInterfaces(t) {
		if len(lbInterface.Failed) != 0 {
			t.Errorf("%s failed %+v with no store", name, lbInterface.Failed)
		}
	}
}

// edge_report_keep_s must outlast edge_report_fresh_s, so a silent block is told from a forgotten one, and the
// name bound must hold a name.
func TestEdgeReportSettingsRefuseWhatCannotHold(t *testing.T) {
	settings := edgeTestSettings(t)
	settings.Api.EdgeReportKeepSeconds = settings.Api.EdgeReportFreshSeconds
	if err := settings.Validate(); err == nil {
		t.Error("keep at fresh passed")
	}
	settings = edgeTestSettings(t)
	settings.Probe.NameMaxByteCount = 0
	if err := settings.Validate(); err == nil {
		t.Error("a name bound of zero passed")
	}
	if defaults := dnsservice.DefaultDnsSettings(); defaults.Api.EdgeReportKeepSeconds != 3600 || defaults.Probe.NameMaxByteCount != 253 {
		t.Errorf("defaults %d %d", defaults.Api.EdgeReportKeepSeconds, defaults.Probe.NameMaxByteCount)
	}
}
