package sidecartest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/dnsservice"
)

// The fake holds the edge report store's contract (D-TEST-2).
func TestFakeDnsEdgeReportStorePassesItsSuite(t *testing.T) {
	RunDnsEdgeReportStoreSuite(t, &DnsEdgeReportStoreSubject{
		Store: NewFakeDnsEdgeReportStore(nil),
		NewRoot: func(ctx context.Context) (string, error) {
			return "e" + sidecar.NewId().String()[24:] + ".example.", nil
		},
	})
}

// A fault plan reaches the fake's calls by their keys: a refused write keeps nothing, and a refused read
// answers its error.
func TestFakeDnsEdgeReportStoreTakesFaultPlans(t *testing.T) {
	faults := NewFaultQueue()
	store := NewFakeDnsEdgeReportStore(faults)
	root := "faults.example."
	now := DefaultClockStart()
	report := &dnsservice.DnsEdgeReport{Format: dnsservice.DnsFormat, Host: "edge-a", Block: "g1", ServedSerial: 3, ReportTime: now}
	if _, err := faults.Add(&FaultPlan{Op: FaultOpHost, KeyPrefix: FaultDnsRecordEdgeReport, Result: FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordEdgeReport(t.Context(), root, report, time.Hour); err == nil {
		t.Fatal("a refused write answered no error")
	}
	if reports, err := store.EdgeReports(t.Context(), root, now, time.Hour); err != nil || len(reports) != 0 {
		t.Fatalf("after a refused write: %v %v", reports, err)
	}
	if count, _ := store.Records(); count != 0 {
		t.Errorf("records %d", count)
	}
	if err := store.RecordEdgeReport(t.Context(), root, report, time.Hour); err != nil {
		t.Fatal(err)
	}
	if count, _ := store.Records(); count != 1 {
		t.Errorf("records %d", count)
	}
	if _, err := faults.Add(&FaultPlan{Op: FaultOpHost, KeyPrefix: FaultDnsEdgeReports, Result: FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EdgeReports(t.Context(), root, now, time.Hour); !errors.Is(err, errHostTransport) {
		t.Fatalf("a refused read: %v", err)
	}
	if reports, err := store.EdgeReports(t.Context(), root, now, time.Hour); err != nil || len(reports) != 1 {
		t.Fatalf("after the plan: %v %v", reports, err)
	}
}
