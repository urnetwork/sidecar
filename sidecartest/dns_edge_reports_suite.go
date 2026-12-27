// The conformance suite for dnsservice.DnsEdgeReportStore (owner decisions 808, 810; QD-1458's sixth and seventh
// answers): what api_edges.go declares, run on FakeDnsEdgeReportStore here and on dnshost.EdgeReports over Redis
// in server, so the fake stays honest (D-TEST-2). Every report time and read time is the suite's own, fixed, so a
// store bounds an entry by the report time it holds, never by when it was written, and no case waits on a clock.

package sidecartest

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/dnsservice"
)

// What the suite needs of a store's world beyond the interface.
type DnsEdgeReportStoreSubject struct {
	Store dnsservice.DnsEdgeReportStore
	// A root the store holds nothing of, a fresh one each call.
	NewRoot func(ctx context.Context) (string, error)
}

// One case, run on a fresh root.
type dnsEdgeReportSuiteCase struct {
	name string
	run  func(ctx context.Context, store dnsservice.DnsEdgeReportStore, root string) error
}

// Runs every case on subject, each on a fresh root.
func RunDnsEdgeReportStoreSuite(t testing.TB, subject *DnsEdgeReportStoreSubject) {
	t.Helper()
	for _, suiteCase := range dnsEdgeReportSuiteCases() {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), dnsSuiteCaseTimeout)
			defer cancel()
			root, err := subject.NewRoot(ctx)
			if err != nil {
				t.Errorf("%s: %v", suiteCase.name, err)
				return
			}
			if err := suiteCase.run(ctx, subject.Store, root); err != nil {
				t.Errorf("%s: %v", suiteCase.name, err)
			}
		}()
	}
}

// A block's report at reportTime serving serial behind ns, its signer up, one verdict failed.
func dnsEdgeReportSuiteReport(host string, block string, serial uint64, reportTime time.Time, ns ...string) *dnsservice.DnsEdgeReport {
	return &dnsservice.DnsEdgeReport{
		Format:       dnsservice.DnsFormat,
		Host:         host,
		Block:        block,
		Ns:           ns,
		ServedSerial: serial,
		SignerUp:     true,
		Verdicts: []dnsservice.DnsProbeVerdict{
			{Name: "edge-a-eth0", Kind: dnsservice.DnsProbeKindEdge, Family: dnsservice.DnsProbeFamilyIpv4, Failed: true},
			{Name: "edge-a-eth0", Kind: dnsservice.DnsProbeKindRouter, Family: dnsservice.DnsProbeFamilyIpv6},
		},
		ReportTime: reportTime,
	}
}

// Whether a read's entry is want, field by field, the report time by its instant.
func dnsEdgeReportSuiteEqual(got *dnsservice.DnsEdgeReport, want *dnsservice.DnsEdgeReport) error {
	switch {
	case got.Format != want.Format || got.Host != want.Host || got.Block != want.Block:
		return fmt.Errorf("%s: read as %d %s/%s", want.Key(), got.Format, got.Host, got.Block)
	case !slices.Equal(got.Ns, want.Ns) || got.ServedSerial != want.ServedSerial || got.SignerUp != want.SignerUp:
		return fmt.Errorf("%s: read ns %v serial %d signer %v, want %v %d %v", want.Key(), got.Ns, got.ServedSerial, got.SignerUp, want.Ns, want.ServedSerial, want.SignerUp)
	case !slices.Equal(got.Verdicts, want.Verdicts):
		return fmt.Errorf("%s: read verdicts %+v, want %+v", want.Key(), got.Verdicts, want.Verdicts)
	case !got.ReportTime.Equal(want.ReportTime):
		return fmt.Errorf("%s: read at %v, want %v", want.Key(), got.ReportTime, want.ReportTime)
	}
	return nil
}

// The entries' keys, in the order read.
func dnsEdgeReportSuiteKeys(reports []*dnsservice.DnsEdgeReport) []string {
	keys := []string{}
	for _, report := range reports {
		keys = append(keys, report.Key())
	}
	return keys
}

// The suite's cases, in the order they run.
func dnsEdgeReportSuiteCases() []dnsEdgeReportSuiteCase {
	suiteTime := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	keep := time.Hour
	return []dnsEdgeReportSuiteCase{
		{
			name: "a root with no report lists none",
			run: func(ctx context.Context, store dnsservice.DnsEdgeReportStore, root string) error {
				reports, err := store.EdgeReports(ctx, root, suiteTime, keep)
				if err != nil || len(reports) != 0 {
					return fmt.Errorf("read %v %v", dnsEdgeReportSuiteKeys(reports), err)
				}
				return nil
			},
		},
		{
			name: "a report reads back whole",
			run: func(ctx context.Context, store dnsservice.DnsEdgeReportStore, root string) error {
				report := dnsEdgeReportSuiteReport("edge-a", "g1", 1<<40+7, suiteTime.Add(-time.Second), "ns1", "ns2")
				if err := store.RecordEdgeReport(ctx, root, report, keep); err != nil {
					return err
				}
				reports, err := store.EdgeReports(ctx, root, suiteTime, keep)
				if err != nil {
					return err
				}
				if len(reports) != 1 {
					return fmt.Errorf("read %v", dnsEdgeReportSuiteKeys(reports))
				}
				return dnsEdgeReportSuiteEqual(reports[0], report)
			},
		},
		{
			name: "a block's later report replaces its last",
			run: func(ctx context.Context, store dnsservice.DnsEdgeReportStore, root string) error {
				first := dnsEdgeReportSuiteReport("edge-a", "g1", 40, suiteTime.Add(-20*time.Second), "ns1")
				later := dnsEdgeReportSuiteReport("edge-a", "g1", 41, suiteTime.Add(-10*time.Second))
				later.SignerUp = false
				later.Verdicts = nil
				for _, report := range []*dnsservice.DnsEdgeReport{first, later} {
					if err := store.RecordEdgeReport(ctx, root, report, keep); err != nil {
						return err
					}
				}
				reports, err := store.EdgeReports(ctx, root, suiteTime, keep)
				if err != nil {
					return err
				}
				if len(reports) != 1 {
					return fmt.Errorf("read %v", dnsEdgeReportSuiteKeys(reports))
				}
				return dnsEdgeReportSuiteEqual(reports[0], later)
			},
		},
		{
			name: "each block of each host is its own entry, in host then block order, and each root keeps its own",
			run: func(ctx context.Context, store dnsservice.DnsEdgeReportStore, root string) error {
				for _, report := range []*dnsservice.DnsEdgeReport{
					dnsEdgeReportSuiteReport("edge-b", "g1", 5, suiteTime),
					dnsEdgeReportSuiteReport("edge-a", "g2", 6, suiteTime),
					dnsEdgeReportSuiteReport("edge-a", "g1", 7, suiteTime),
				} {
					if err := store.RecordEdgeReport(ctx, root, report, keep); err != nil {
						return err
					}
				}
				reports, err := store.EdgeReports(ctx, root, suiteTime, keep)
				if err != nil {
					return err
				}
				if keys := dnsEdgeReportSuiteKeys(reports); !slices.Equal(keys, []string{"edge-a/g1", "edge-a/g2", "edge-b/g1"}) {
					return fmt.Errorf("read %v", keys)
				}
				other, err := store.EdgeReports(ctx, "other-"+root, suiteTime, keep)
				if err != nil || len(other) != 0 {
					return fmt.Errorf("another root read %v %v", dnsEdgeReportSuiteKeys(other), err)
				}
				return nil
			},
		},
		{
			name: "an entry is kept for keep after its report time and gone after, and one from after now is read",
			run: func(ctx context.Context, store dnsservice.DnsEdgeReportStore, root string) error {
				report := dnsEdgeReportSuiteReport("edge-a", "g1", 9, suiteTime)
				if err := store.RecordEdgeReport(ctx, root, report, keep); err != nil {
					return err
				}
				for _, read := range []struct {
					now  time.Time
					keep time.Duration
					want int
				}{
					// another API block's clock may run ahead of the reader's, and a block left out is waited for by nobody
					{now: suiteTime.Add(-time.Second), keep: keep, want: 1},
					{now: suiteTime, keep: keep, want: 1},
					{now: suiteTime.Add(keep), keep: keep, want: 1},
					{now: suiteTime.Add(keep + time.Second), keep: keep, want: 0},
					{now: suiteTime.Add(time.Minute), keep: time.Second, want: 0},
				} {
					reports, err := store.EdgeReports(ctx, root, read.now, read.keep)
					if err != nil {
						return err
					}
					if len(reports) != read.want {
						return fmt.Errorf("read at %v with keep %v: %v, want %d", read.now, read.keep, dnsEdgeReportSuiteKeys(reports), read.want)
					}
				}
				return nil
			},
		},
	}
}
