// tls-3's records off the path: a store that fails keeps its batch for the next flush, and a queue at its
// bound drops records, never connections.

package tlsedgeservice_test

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/tlsedgeservice"
)

func sidecartestStore() *sidecartest.FakeTlsEdgeStore {
	return sidecartest.NewFakeTlsEdgeStore(nil)
}

// Runs one connection to a clean end.
func testServeOne(t *testing.T, world *testPathWorld, host string) {
	t.Helper()
	conn, stream, _ := world.open(t, host)
	conn.CloseWrite()
	stream.listenerReadAll(t)
	stream.listenerCloseWrite()
	stream.awaitEngineClose(t)
}

// A write that fails leaves its batch waiting, and the next flush writes it once.
func TestTlsEdgeRecordsFailedFlushKeepsBatch(t *testing.T) {
	faults := sidecartest.NewFaultQueue()
	world := newTestPathWorldOn(t, sidecartest.NewFakeTlsEdgeStore(faults), nil, nil)
	testServeOne(t, world, "blog")
	world.awaitEnded(t, 1)
	if _, err := faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpHost, KeyPrefix: "tlsedge.InsertConnectionRecords", Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	flushCount := world.service.RecordFlushCountForTest().Value()
	world.clock.Advance(10 * time.Second)
	testAwaitCount(t, world.service.RecordFlushCountForTest(), flushCount+1)
	if got := world.service.RecordsPendingCountForTest(); got != 1 {
		t.Fatalf("%d records wait after a failed write", got)
	}
	if got := world.host.Metrics.Value("urnetwork_tlsedge_record_flushes_total", "failed"); got != 1 {
		t.Fatalf("%v failed flushes counted", got)
	}
	world.clock.Advance(10 * time.Second)
	testAwaitCount(t, world.service.RecordFlushCountForTest(), flushCount+2)
	if got := len(world.store.Records()); got != 1 {
		t.Fatalf("%d records written", got)
	}
	if got := world.service.RecordsPendingCountForTest(); got != 0 {
		t.Fatalf("%d records still wait", got)
	}
}

// Past the queue's bound a record is dropped and counted, and its connection was served all the same.
func TestTlsEdgeRecordsQueueBoundDropsOnlyRecords(t *testing.T) {
	world := newTestPathWorld(t, func(settings *tlsedgeservice.TlsEdgeSettings) {
		settings.RecordQueueCount = 1
	})
	testServeOne(t, world, "blog")
	testServeOne(t, world, "shop")
	world.awaitEnded(t, 2)
	if got := world.host.Metrics.Value("urnetwork_tlsedge_connections_total", "spliced"); got != 2 {
		t.Fatalf("%v connections spliced", got)
	}
	if got := world.host.Metrics.Value("urnetwork_tlsedge_records_total", "dropped"); got != 1 {
		t.Fatalf("%v records dropped", got)
	}
	flushCount := world.service.RecordFlushCountForTest().Value()
	world.clock.Advance(10 * time.Second)
	testAwaitCount(t, world.service.RecordFlushCountForTest(), flushCount+1)
	if got := len(world.store.Records()); got != 1 {
		t.Fatalf("%d records written", got)
	}
}

// tls-3's payer (§13.6; owner decisions 812 and 813): a connection a visitor's grant bound names the grant, the
// visitor's network and the bytes that network paid for, both ways, from the bind on; a connection never bound
// names none of the three, and neither record holds an address.
func TestTlsEdgeRecordsNameTheChargeGrantAndPayer(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	bound := world.open(t, "blog", "192.0.2.10")
	unbound := world.open(t, "shop", "192.0.2.20")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.roundTrip(t, bound, 7)
	world.mustBind(t, bound, claims)
	world.roundTrip(t, bound, 300)
	world.visitorSend(t, bound, 200)
	world.roundTrip(t, unbound, 50)
	world.closeClean(t, bound, 1)
	world.closeClean(t, unbound, 2)
	flushCount := world.service.RecordFlushCountForTest().Value()
	world.clock.Advance(world.settings.RecordFlushInterval)
	testAwaitCount(t, world.service.RecordFlushCountForTest(), flushCount+1)
	records := world.store.Records()
	if len(records) != 2 {
		t.Fatalf("%d records", len(records))
	}
	for _, record := range records {
		switch record.Host {
		case "blog":
			if record.GrantId != claims.GrantId || record.PayerNetworkId != world.visitorNetworkId || record.BoundByteCount != 500 ||
				record.ByteCount != int64(bound.helloLength+507) || record.NetworkId != world.networkId {
				t.Errorf("the bound record is %+v", record)
			}
		case "shop":
			if record.GrantId != (sidecar.Id{}) || record.PayerNetworkId != (sidecar.Id{}) || record.BoundByteCount != 0 ||
				record.ByteCount != int64(unbound.helloLength+50) {
				t.Errorf("the unbound record is %+v", record)
			}
		default:
			t.Errorf("a record of %q", record.Host)
		}
		for _, visitor := range []string{"192.0.2.10", "192.0.2.20"} {
			if strings.Contains(fmt.Sprintf("%+v", record), visitor) {
				t.Errorf("a record holds the visitor's address %s", visitor)
			}
		}
		if bytes.Contains(record.VisitorHash, netip.MustParseAddr("192.0.2.10").AsSlice()) {
			t.Error("the visitor hash holds the address")
		}
	}
}
