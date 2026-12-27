// T2's dnsservice.DnsEdgeReportStore (owner decisions 808, 810; QD-1458's sixth and seventh answers): every
// block's last report for each root, in memory, one entry for each <host>/<block> as dnshost.EdgeReports keeps
// {dns}edges:<root>'s fields. An entry leaves once a read's now is past its report time and keep, as the real
// store's reads judge it, so a test moves its own clock and no entry expires on a timer. RunDnsEdgeReportStoreSuite
// holds this fake and dnshost.EdgeReports to the same promises (D-TEST-2).
//
// A call goes through hostCall, so a schedule reaches it by FaultOpHost and the keys below. Safe for concurrent use.

package sidecartest

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/dnsservice"
)

// The FaultOpHost keys of the fake.
const (
	// One block's report kept.
	FaultDnsRecordEdgeReport = "dns.RecordEdgeReport"
	// One read of a root's entries.
	FaultDnsEdgeReports = "dns.EdgeReports"
)

var _ dnsservice.DnsEdgeReportStore = (*FakeDnsEdgeReportStore)(nil)

// One kept entry and how long it is kept after its report time.
type fakeDnsEdgeReportEntry struct {
	report *dnsservice.DnsEdgeReport
	keep   time.Duration
}

// The fake. See the file header.
type FakeDnsEdgeReportStore struct {
	faults *FaultQueue

	stateLock sync.Mutex
	// by root, then <host>/<block>
	roots map[string]map[string]*fakeDnsEdgeReportEntry
	// reports kept, which a test waits on to know a post has landed
	records *sidecar.MonitorValue[int]
}

// An empty store whose calls take faults' plans; faults nil takes none.
func NewFakeDnsEdgeReportStore(faults *FaultQueue) *FakeDnsEdgeReportStore {
	if faults == nil {
		faults = NewFaultQueue()
	}
	return &FakeDnsEdgeReportStore{
		faults:  faults,
		roots:   map[string]map[string]*fakeDnsEdgeReportEntry{},
		records: sidecar.NewMonitorValue(0),
	}
}

// How many reports were kept, and a channel that closes at the next.
func (self *FakeDnsEdgeReportStore) Records() (int, chan struct{}) {
	return self.records.Get()
}

// Keeps a copy of report as root's entry for its host and block.
func (self *FakeDnsEdgeReportStore) RecordEdgeReport(ctx context.Context, root string, report *dnsservice.DnsEdgeReport, keep time.Duration) error {
	err := hostWrite(ctx, self.faults, FaultDnsRecordEdgeReport, func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entries, ok := self.roots[root]
		if !ok {
			entries = map[string]*fakeDnsEdgeReportEntry{}
			self.roots[root] = entries
		}
		entries[report.Key()] = &fakeDnsEdgeReportEntry{report: report.Clone(), keep: keep}
		return nil
	})
	if err == nil {
		self.records.Update(func(count int) int { return count + 1 })
	}
	return err
}

// Copies of root's entries kept at now: each within its own keep and the read's, as the real store's per-field
// expiry and its read both bound it, those from after now among them.
func (self *FakeDnsEdgeReportStore) EdgeReports(ctx context.Context, root string, now time.Time, keep time.Duration) ([]*dnsservice.DnsEdgeReport, error) {
	reports := []*dnsservice.DnsEdgeReport{}
	err := hostCall(ctx, self.faults, FaultDnsEdgeReports, func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, entry := range self.roots[root] {
			age := now.Sub(entry.report.ReportTime)
			if keep < age || entry.keep < age {
				continue
			}
			reports = append(reports, entry.report.Clone())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(reports, func(a *dnsservice.DnsEdgeReport, b *dnsservice.DnsEdgeReport) int {
		return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.Block, b.Block))
	})
	return reports, nil
}
