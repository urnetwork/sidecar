package dnsservice_test

// Exercises concurrent SOA reads through the block-report restore fixture.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/dnsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A fake report store that lets the test pause a report before the write applies.
type restoreTestGatedReports struct {
	*sidecartest.FakeDnsEdgeReportStore
	beforeRecord func()
}

// Runs the optional gate before handing the report to the fake store.
func (self *restoreTestGatedReports) RecordEdgeReport(ctx context.Context, root string, report *dnsservice.DnsEdgeReport, keep time.Duration) error {
	if self.beforeRecord != nil {
		self.beforeRecord()
	}
	return self.FakeDnsEdgeReportStore.RecordEdgeReport(ctx, root, report, keep)
}

// The fake root-state read checks the context before the fixture can take its reload lock.
type restoreTestReadContext struct {
	context.Context
	started func()
}

// Signals read entry through the caller's one-shot callback and forwards the context error.
func (self restoreTestReadContext) Err() error {
	self.started()
	return self.Context.Err()
}

// A reader that could take the fixture lock during publication could answer with a seeded serial.
// Both readers must see the restored serial after each followed block publishes its report and diff.
func TestRestoreBlockReportsPublishBeforeSoaReadsReturn(t *testing.T) {
	test := newRestoreTest(t)
	servedSerial := test.write(t, "before."+edgeTestRoot)
	reports := &restoreTestGatedReports{FakeDnsEdgeReportStore: sidecartest.NewFakeDnsEdgeReportStore(nil)}
	blocks := newRestoreTestBlocks(test, reports)
	blocks.report(t, "edge-a", "g1", servedSerial, "ns1")
	blocks.report(t, "edge-b", "g1", servedSerial, "ns2")
	blocks.follow("edge-a", "g1", "ns1")
	blocks.follow("edge-b", "g1", "ns2")
	if err := test.step.SetRestoring(t.Context(), edgeTestRoot, true); err != nil {
		t.Fatal(err)
	}
	restoreSerial, err := test.store.CommitRestore(t.Context(), edgeTestRoot, sidecar.NewId(), servedSerial)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), sidecartest.Scaled(10*time.Second))
	defer cancel()
	firstReport := make(chan struct{})
	release := make(chan struct{})
	reports.beforeRecord = sync.OnceFunc(func() {
		close(firstReport)
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	type soaResult struct {
		ns     string
		serial uint32
		err    error
	}
	results := make(chan soaResult, 2)
	readSoa := func(ctx context.Context, ns string) {
		serial, err := blocks.ReadSoa(ctx, edgeTestRoot, ns)
		results <- soaResult{ns: ns, serial: serial, err: err}
	}
	go readSoa(ctx, "ns1")
	select {
	case <-firstReport:
	case result := <-results:
		t.Fatalf("%s returned %d, %v before the first report", result.ns, result.serial, result.err)
	case <-ctx.Done():
		t.Fatalf("first report did not reach publication: %v", ctx.Err())
	}
	if blocks.stateLock.TryLock() {
		blocks.stateLock.Unlock()
		t.Fatal("fixture mutex released before the first reload report was published")
	}

	secondRead := make(chan struct{})
	secondCtx := restoreTestReadContext{Context: ctx, started: sync.OnceFunc(func() { close(secondRead) })}
	go readSoa(secondCtx, "ns2")
	select {
	case <-secondRead:
	case <-ctx.Done():
		t.Fatalf("second SOA read did not start: %v", ctx.Err())
	}
	close(release)
	for range 2 {
		select {
		case result := <-results:
			if result.err != nil || result.serial != uint32(restoreSerial) {
				t.Errorf("%s returned %d, %v, want restore serial %d", result.ns, result.serial, result.err, restoreSerial)
			}
		case <-ctx.Done():
			t.Fatalf("SOA read did not finish: %v", ctx.Err())
		}
	}
	if count, _ := reports.Records(); count != 4 {
		t.Errorf("%d report writes, want two seed and two reload writes", count)
	}
	diffs, err := test.store.ReloadDiffs(ctx, edgeTestRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(diffs) != 2 {
		t.Fatalf("%d reload diffs, want one per followed block", len(diffs))
	}
	for _, diff := range diffs {
		if diff.Serial != restoreSerial {
			t.Errorf("diff serial %d, want %d", diff.Serial, restoreSerial)
		}
	}
}
