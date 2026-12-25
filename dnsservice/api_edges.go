// Every block's report, as the API keeps it (§12.6, §12.8; owner decisions 808, 810; QD-1458's sixth and
// seventh answers): what readiness, the restore step, the monitor and the feed's failed marks read in
// place of an SOA read at an NS's glue, which saw one block a read and needed TCP 53.
//
// Each block that knows its host posts its report every round with its route probes (probe_route.go). With
// DnsApiDeps.EdgeReports set, POST route-probes keeps it as the block's entry, one per <host>/<block> for
// each root, stamped with the API block's own time; with it unset nothing is kept and the API behaves as
// before the reports. An entry is:
//
//   - fresh while it is younger than api.edge_report_fresh_s, when the block answers at its served serial
//     behind the NS it names;
//   - silent once older, when the block does not answer: an NS behind it reads as not answering, which
//     holds GET ready, stops the NS at a restore, and refuses `sidecarctl dns ns start`, and the monitor
//     warns of it after its 10 minutes (§12.6's "or silent");
//   - forgotten at api.edge_report_keep_s, as a block retired for good is, and then counted nowhere.
//
// An entry from after a reader's now is read like one from before it: another API block took it, whose clock may run
// ahead, or it landed between the reader's look at its clock and at the store. It is fresh within
// api.edge_report_fresh_s of now and silent past that, never left out, since a block left out is one nobody waits for.
//
// So an NS's served serial is every block's behind its address (§12.6's running NS): the least of the fresh
// blocks that name it, and none at all while any that names it is silent or none names it
// (NewDnsReportedSoaReader). The restore's serial rises above every block's, silent ones included, since a
// block may serve what it last said it did.
//
// The feed names, on each interface it lists, each kind and family an edge on another host has failed: a
// verdict failed in a fresh report, younger than probe.verdict_fresh_s, whose host is not the interface's,
// and any one such block is enough (owner decision 810; QD-1458's seventh answer). An interface whose host
// the inventory does not give is named by none, and nor is a report with no host. The marks are worked out
// at most once a probe.interval_s for each root, since verdicts move a round at a time and every edge's
// every poll answer names them.
//
// GET /dns/internal/edges lists the entries for the site's monitor, with the root's serial, so it can warn of
// a block behind the serial the root had a minute earlier, a silent one, or a host whose signer is down.

package dnsservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// GET /dns/internal/edges?root= (the site's monitor): every block the API keeps a report of.
const DnsEdgesPath = DnsInternalPathPrefix + "edges"

// An NS with no fresh block behind it, or with one that is silent: it does not answer.
var ErrDnsNsSilent = errors.New("dns ns has no block answering behind it")

// One block's last report for one root, as the API keeps it: {dns}edges:<root>'s field <host>/<block>. Stored
// JSON that API blocks on N and N+1 share, so N ignores what N+1 adds and a higher format is skipped.
type DnsEdgeReport struct {
	// Read before the rest.
	Format int    `json:"format"`
	Host   string `json:"host"`
	Block  string `json:"block"`
	// The NS labels dns.yml lists that the block serves behind, sorted.
	Ns []string `json:"ns,omitempty"`
	// The serial the block answers the root at, zero before any view or where it named the root not at all.
	ServedSerial uint64 `json:"served_serial"`
	SignerUp     bool   `json:"signer_up,omitempty"`
	// The block's own verdicts as it posted them.
	Verdicts []DnsProbeVerdict `json:"verdicts,omitempty"`
	// When the API block took it, on that block's clock.
	ReportTime time.Time `json:"report_time"`
}

// The entry's field in its root's hash: <host>/<block>.
func (self *DnsEdgeReport) Key() string {
	return self.Host + "/" + self.Block
}

// Whether the entry is fresh at now under fresh: less than it from now, on either side (see the file header).
func (self *DnsEdgeReport) freshAt(now time.Time, fresh time.Duration) bool {
	return now.Sub(self.ReportTime).Abs() < fresh
}

// A copy that shares nothing with this one.
func (self *DnsEdgeReport) Clone() *DnsEdgeReport {
	clone := *self
	clone.Ns = slices.Clone(self.Ns)
	clone.Verdicts = slices.Clone(self.Verdicts)
	return &clone
}

// The entry as a store keeps it.
func EncodeDnsEdgeReport(report *DnsEdgeReport) ([]byte, error) {
	return json.Marshal(report)
}

// Reads one kept entry, stopping at a format this release does not read, which ErrDnsFormatTooNew says, so a
// store skips it rather than read it wrong.
func DecodeDnsEdgeReport(data []byte) (*DnsEdgeReport, error) {
	var header struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDnsRowMalformed, err)
	}
	if err := checkDnsFormat(header.Format); err != nil {
		return nil, err
	}
	report := &DnsEdgeReport{}
	if err := json.Unmarshal(data, report); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDnsRowMalformed, err)
	}
	if report.Host == "" || report.Block == "" || strings.Contains(report.Host, "/") {
		return nil, fmt.Errorf("%w: an entry with no host and block", ErrDnsRowMalformed)
	}
	return report, nil
}

// Where the API keeps every block's last report: dnshost.EdgeReports on Redis, as {dns}edges:<root>, or
// sidecartest's fake; sidecartest.RunDnsEdgeReportStoreSuite holds both to these promises (D-TEST-2). Soft
// state: every entry comes back within a round of being lost. Safe for concurrent use; none may be called
// with a state lock held.
type DnsEdgeReportStore interface {
	// Keeps report as root's entry for its host and block, replacing that block's last, for keep after its
	// report time.
	RecordEdgeReport(ctx context.Context, root string, report *DnsEdgeReport, keep time.Duration) error
	// Every entry of root whose report time is no more than keep before now, those from after now among them (see
	// the file header), in host then block order. An entry the store cannot read is left out.
	EdgeReports(ctx context.Context, root string, now time.Time, keep time.Duration) ([]*DnsEdgeReport, error)
}

// The block's entry for root from a report it took at now (see the file header): the root's served serial
// and NS, those dns.yml lists, sorted, and the verdicts as posted. nil for a report naming no block.
func (self *DnsApi) edgeReportOf(root string, report *DnsRouteProbeReport, now time.Time) *DnsEdgeReport {
	if report.Host == "" {
		return nil
	}
	entry := &DnsEdgeReport{
		Format:     DnsFormat,
		Host:       report.Host,
		Block:      report.Block,
		Ns:         []string{},
		SignerUp:   report.SignerUp,
		Verdicts:   slices.Clone(report.Verdicts),
		ReportTime: now,
	}
	for index := range report.Served {
		served := &report.Served[index]
		if served.Root != root {
			continue
		}
		entry.ServedSerial = served.Serial
		for _, label := range served.Ns {
			if slices.Contains(self.settings.Ns, label) {
				entry.Ns = append(entry.Ns, label)
			}
		}
	}
	slices.Sort(entry.Ns)
	return entry
}

// Keeps a route-probes report's block entry for root, where the block has a store and the report names a
// block. A store that does not take it answers its error, for the edge to post again next round.
func (self *DnsApi) recordEdgeReport(ctx context.Context, root string, report *DnsRouteProbeReport, now time.Time) error {
	if self.deps.EdgeReports == nil {
		return nil
	}
	entry := self.edgeReportOf(root, report, now)
	if entry == nil {
		return nil
	}
	return self.deps.EdgeReports.RecordEdgeReport(ctx, root, entry, dnsSeconds(self.settings.Api.EdgeReportKeepSeconds))
}

// The marks of one root, as last worked out.
type dnsEdgeMarks struct {
	// by interface name
	failed      map[string][]DnsProbeClass
	computeTime time.Time
}

// The failed marks of each root, worked out at most once a probe.interval_s. Safe for concurrent use.
type dnsEdgeMarkCache struct {
	stateLock sync.Mutex
	roots     map[string]*dnsEdgeMarks
}

// An empty cache: the first answer for each root works its marks out.
func newDnsEdgeMarkCache() *dnsEdgeMarkCache {
	return &dnsEdgeMarkCache{roots: map[string]*dnsEdgeMarks{}}
}

// Each interface's failed kinds and families by fresh verdicts of edges on other hosts (see the file header),
// from reports and the inventory's interfaces at now.
func DnsEdgeFailedMarks(reports []*DnsEdgeReport, interfaces []DnsLbInterface, now time.Time, verdictFresh time.Duration) map[string][]DnsProbeClass {
	hosts := map[string]string{}
	for index := range interfaces {
		hosts[interfaces[index].Name] = interfaces[index].Host
	}
	failed := map[string][]DnsProbeClass{}
	for _, report := range reports {
		if report.Host == "" || !report.freshAt(now, verdictFresh) {
			continue
		}
		for index := range report.Verdicts {
			verdict := &report.Verdicts[index]
			host, listed := hosts[verdict.Name]
			if !verdict.Failed || !listed || host == "" || host == report.Host || !verdict.Class().known() {
				continue
			}
			if class := verdict.Class(); !slices.Contains(failed[verdict.Name], class) {
				failed[verdict.Name] = append(failed[verdict.Name], class)
			}
		}
	}
	for name := range failed {
		slices.SortFunc(failed[name], func(a DnsProbeClass, b DnsProbeClass) int {
			return strings.Compare(a.Kind+"/"+a.Family, b.Kind+"/"+b.Family)
		})
	}
	return failed
}

// root's failed marks now, from the cache while it is younger than a probe.interval_s. A store that does
// not answer marks nothing for that while, so the feed still answers and no interface is dropped for it.
func (self *DnsApi) edgeFailedMarks(ctx context.Context, root string) map[string][]DnsProbeClass {
	now := self.clock.Now()
	interval := dnsSeconds(self.settings.Probe.IntervalSeconds)
	if marks := func() *dnsEdgeMarks {
		self.edgeMarks.stateLock.Lock()
		defer self.edgeMarks.stateLock.Unlock()
		marks, ok := self.edgeMarks.roots[root]
		if !ok || now.Before(marks.computeTime) || interval <= now.Sub(marks.computeTime) {
			return nil
		}
		return marks
	}(); marks != nil {
		return marks.failed
	}
	failed := map[string][]DnsProbeClass{}
	reports, err := self.deps.EdgeReports.EdgeReports(ctx, root, now, dnsSeconds(self.settings.Api.EdgeReportKeepSeconds))
	if err != nil {
		self.log.Warningf("[dns]edge reports unread, the feed names no interface failed: %v", err)
	} else {
		var interfaces []DnsLbInterface
		if self.deps.Interfaces != nil {
			interfaces = self.deps.Interfaces()
		}
		failed = DnsEdgeFailedMarks(reports, interfaces, now, dnsSeconds(self.settings.Probe.VerdictFreshSeconds))
	}
	self.edgeMarks.stateLock.Lock()
	defer self.edgeMarks.stateLock.Unlock()
	self.edgeMarks.roots[root] = &dnsEdgeMarks{failed: failed, computeTime: now}
	return failed
}

// Names each interface's failed kinds and families on a feed answer's copy of the inventory (§12.6's feed).
// Nothing with no store.
func (self *DnsApi) fillFailedInterfaces(ctx context.Context, root string, interfaces []DnsLbInterface) {
	if self.deps.EdgeReports == nil || len(interfaces) == 0 {
		return
	}
	failed := self.edgeFailedMarks(ctx, root)
	for index := range interfaces {
		interfaces[index].Failed = slices.Clone(failed[interfaces[index].Name])
	}
}

// GET /dns/internal/edges's answer.
type DnsEdgesAnswer struct {
	Format int    `json:"format"`
	Root   string `json:"root"`
	// The root's serial as the answer was made.
	Serial uint64 `json:"serial"`
	// Every block kept, in host then block order.
	Edges []DnsEdgeListing `json:"edges"`
}

// One block as the listing names it.
type DnsEdgeListing struct {
	Host         string    `json:"host"`
	Block        string    `json:"block"`
	Ns           []string  `json:"ns,omitempty"`
	ServedSerial uint64    `json:"served_serial"`
	SignerUp     bool      `json:"signer_up"`
	ReportTime   time.Time `json:"report_time"`
	// Reported within api.edge_report_fresh_s; false is a silent block.
	Fresh bool `json:"fresh"`
}

// The edges' listing route.
func (self *DnsApi) edgeRoutes() []*dnsApiRoute {
	return []*dnsApiRoute{
		{method: http.MethodGet, path: DnsEdgesPath, class: DnsCallerMonitor, serve: self.serveEdges},
	}
}

// GET edges (see the file header): 503 with no store, so the monitor reports itself blind rather than read
// an empty fleet as a healthy one.
func (self *DnsApi) serveEdges(writer http.ResponseWriter, request *http.Request) {
	if self.deps.EdgeReports == nil {
		dnsStoreUnavailable(writer)
		return
	}
	root, ok := self.requestRoot(request)
	if !ok {
		http.Error(writer, "no such root", http.StatusBadRequest)
		return
	}
	state, err := self.store.RootState(request.Context(), root)
	if err != nil {
		dnsStoreUnavailable(writer)
		return
	}
	now := self.clock.Now()
	reports, err := self.deps.EdgeReports.EdgeReports(request.Context(), root, now, dnsSeconds(self.settings.Api.EdgeReportKeepSeconds))
	if err != nil {
		dnsStoreUnavailable(writer)
		return
	}
	answer := &DnsEdgesAnswer{Format: DnsFormat, Root: root, Serial: state.Serial, Edges: []DnsEdgeListing{}}
	fresh := dnsSeconds(self.settings.Api.EdgeReportFreshSeconds)
	for _, report := range reports {
		answer.Edges = append(answer.Edges, DnsEdgeListing{
			Host:         report.Host,
			Block:        report.Block,
			Ns:           slices.Clone(report.Ns),
			ServedSerial: report.ServedSerial,
			SignerUp:     report.SignerUp,
			ReportTime:   report.ReportTime,
			Fresh:        report.freshAt(now, fresh),
		})
	}
	dnsWriteJson(writer, answer)
}

// An NS's served serial from the blocks' reports (see the file header), as GET ready, the restore step and
// `sidecarctl dns ns start` read it. Safe for concurrent use.
type DnsReportedSoaReader struct {
	store    DnsEdgeReportStore
	settings *DnsSettings
	clock    sidecar.Clock
}

var _ DnsSoaReader = (*DnsReportedSoaReader)(nil)

// A reader over store under settings' freshness and keep, on clock, nil for real time.
func NewDnsReportedSoaReader(store DnsEdgeReportStore, settings *DnsSettings, clock sidecar.Clock) *DnsReportedSoaReader {
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return &DnsReportedSoaReader{store: store, settings: settings, clock: clock}
}

// The least served serial of the blocks behind ns for root, in full, or ErrDnsNsSilent while none answers
// behind it or one there is silent.
func (self *DnsReportedSoaReader) ServedSerial(ctx context.Context, root string, ns string) (uint64, error) {
	now := self.clock.Now()
	reports, err := self.store.EdgeReports(ctx, root, now, dnsSeconds(self.settings.Api.EdgeReportKeepSeconds))
	if err != nil {
		return 0, err
	}
	fresh := dnsSeconds(self.settings.Api.EdgeReportFreshSeconds)
	behindCount := 0
	least := uint64(0)
	for _, report := range reports {
		if !slices.Contains(report.Ns, ns) {
			continue
		}
		if !report.freshAt(now, fresh) {
			return 0, fmt.Errorf("%w: %s's block %s is silent", ErrDnsNsSilent, ns, report.Key())
		}
		if behindCount == 0 || report.ServedSerial < least {
			least = report.ServedSerial
		}
		behindCount += 1
	}
	if behindCount == 0 {
		return 0, fmt.Errorf("%w: no block reports %s", ErrDnsNsSilent, ns)
	}
	return least, nil
}

// ServedSerial's low 32 bits, as an SOA carries them.
func (self *DnsReportedSoaReader) ReadSoa(ctx context.Context, root string, ns string) (uint32, error) {
	serial, err := self.ServedSerial(ctx, root, ns)
	if err != nil {
		return 0, err
	}
	return uint32(serial), nil
}

// The highest serial any kept block of root says it serves, silent ones included, zero with none: what the
// restore lands above (§12.6's restore).
func DnsEdgeReportsMaxServed(ctx context.Context, store DnsEdgeReportStore, settings *DnsSettings, root string, now time.Time) (uint64, error) {
	reports, err := store.EdgeReports(ctx, root, now, dnsSeconds(settings.Api.EdgeReportKeepSeconds))
	if err != nil {
		return 0, err
	}
	highest := uint64(0)
	for _, report := range reports {
		highest = max(highest, report.ServedSerial)
	}
	return highest, nil
}
