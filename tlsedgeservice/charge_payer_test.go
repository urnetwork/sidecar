// Who pays for a bound connection (§13.6, §20.6; owner decisions 812 and 813), on the charge world of
// charge_rpc_test.go: bytes split at the bind, both ways; a visitor's lease that runs out falls back under ask and
// resets under required; a revocation's event ends a binding with no move of the clock, a failed read is retried
// within 5 s and a lost event is caught by the recheck; a grant's exp ends its binding; a spent listening network
// leaves a visitor-paid connection going and a spent visitor ends every binding it pays for; and the bind's path
// touches no store (I-12). Every wait is on a monitor or the fake clock.

package tlsedgeservice_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/tlsedgeservice"
)

// The visitor sends byteCount bytes, which the listener reads.
func (self *testChargeWorld) visitorSend(t *testing.T, visitor *testChargeVisitor, byteCount int) {
	t.Helper()
	payload := bytes.Repeat([]byte{0xa5}, byteCount)
	if _, err := visitor.conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if read := visitor.stream.listenerRead(t, byteCount); !bytes.Equal(read, payload) {
		t.Fatal("the listener read other bytes")
	}
}

// Ends the visitor's connection cleanly, both halves, and waits for the engine to count it ended.
func (self *testChargeWorld) closeClean(t *testing.T, visitor *testChargeVisitor, endedCount uint64) {
	t.Helper()
	visitor.conn.CloseWrite()
	visitor.stream.listenerReadAll(t)
	visitor.stream.listenerCloseWrite()
	visitor.stream.awaitEngineClose(t)
	testAwaitCount(t, self.service.ConnectionEndCountForTest(), endedCount)
}

// Writes what waits in the record queue, and returns every record written.
func (self *testChargeWorld) flushedRecords(t *testing.T) []*testChargeRecord {
	t.Helper()
	flushCount := self.service.RecordFlushCountForTest().Value()
	self.clock.Advance(self.settings.RecordFlushInterval)
	testAwaitCount(t, self.service.RecordFlushCountForTest(), flushCount+1)
	records := []*testChargeRecord{}
	for _, record := range self.store.Records() {
		records = append(records, &testChargeRecord{
			networkId:      record.NetworkId,
			byteCount:      record.ByteCount,
			grantId:        record.GrantId,
			payerNetworkId: record.PayerNetworkId,
			boundByteCount: record.BoundByteCount,
		})
	}
	return records
}

// The fields of a record a charge test reads.
type testChargeRecord struct {
	networkId      sidecar.Id
	byteCount      int64
	grantId        sidecar.Id
	payerNetworkId sidecar.Id
	boundByteCount int64
}

// Waits for the next maintenance pass.
func (self *testChargeWorld) awaitChargePass(t *testing.T, before uint64) {
	t.Helper()
	testAwaitCount(t, self.service.ChargePassCountForTest(), before+1)
}

// Waits for the next pass that processes a live event or its retry.
func (self *testChargeWorld) awaitChargeEventPass(t *testing.T, before uint64) {
	t.Helper()
	testAwaitCount(t, self.service.ChargeEventPassCountForTest(), before+1)
}

// Early ends counted for cause and action.
func (self *testChargeWorld) chargeEnds(cause string, action string) float64 {
	return self.host.Metrics.Value("urnetwork_tlsedge_charge_ends_total", cause, action)
}

// Binds visitor under a grant of claims, which must answer BOUND.
func (self *testChargeWorld) mustBind(t *testing.T, visitor *testChargeVisitor, claims *sidecar.TlsChargeGrantClaims) {
	t.Helper()
	if status := self.bind(t, visitor, self.grant(t, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the bind answered %v", status)
	}
}

// Sets the grant's {tcr_} mark, as api's revoke does.
func (self *testChargeWorld) revoke(t *testing.T, grantId sidecar.Id) {
	t.Helper()
	if err := self.host.Redis.Set(self.ctx, sidecar.TlsChargeRevokedKey(grantId), []byte("1"), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
}

// Starts an action and waits until its read of this grant is parked in Redis.
func (self *testChargeWorld) holdChargeMarkRead(t *testing.T, grantId sidecar.Id, delay sidecartest.FaultDelay, start func()) {
	t.Helper()
	fired, err := self.host.Redis.Faults().Add(&sidecartest.FaultPlan{
		Op:        sidecartest.FaultOpRedis,
		KeyPrefix: sidecar.TlsChargeRevokedKey(grantId),
		Result:    sidecartest.Delay,
		Delay:     delay,
	})
	if err != nil {
		t.Fatal(err)
	}
	start()
	select {
	case <-fired:
	case <-time.After(testGuardTimeout):
		t.Fatal("the mark read did not park")
	}
}

// Fails if the stream was reset.
func testNotReset(t *testing.T, stream *testPathStream) {
	t.Helper()
	select {
	case code := <-stream.resetCodes:
		t.Fatalf("the connection was reset with %v", code)
	default:
	}
}

// The hello and the bytes before the bind, both ways, go on the listening network's lease, and every byte after it,
// both ways, on the visitor's network's; the record names the grant, the visitor's network and the bound bytes.
func TestTlsChargeBoundBytesSpendTheVisitorsLeaseFromTheBindOn(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	world.roundTrip(t, visitor, 50)
	world.visitorSend(t, visitor, 30)
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	world.roundTrip(t, visitor, 100)
	world.visitorSend(t, visitor, 40)
	world.closeClean(t, visitor, 1)
	listening, visitorBytes := world.usedBytes(t)
	if listening != int64(visitor.helloLength+80) || visitorBytes != 140 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
	records := world.flushedRecords(t)
	if len(records) != 1 {
		t.Fatalf("%d records", len(records))
	}
	record := records[0]
	if record.networkId != world.networkId || record.byteCount != int64(visitor.helloLength+220) || record.grantId != claims.GrantId ||
		record.payerNetworkId != world.visitorNetworkId || record.boundByteCount != 140 {
		t.Fatalf("the record is %+v", record)
	}
	// the binding ended with its connection, its lease given back
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("live bindings %v after the connection ended", counts)
	}
	if got := world.chargeEnds("balance", "fallback") + world.chargeEnds("revoked", "fallback") + world.chargeEnds("expired", "fallback"); got != 0 {
		t.Fatalf("%v early ends counted for a binding that ended with its connection", got)
	}
}

// Under ask, a visitor's lease that runs out ends the binding, and the connection goes on paid for by the listening
// network, the chunk the visitor could not pay for included; the record's bound bytes stop at the fallback.
func TestTlsChargeAskFallsBackWhenTheVisitorsLeaseRunsOut(t *testing.T) {
	options := defaultTestChargeOptions()
	options.visitorBalance = 2000
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	world.roundTrip(t, visitor, 1500)
	// 500 left: this chunk falls back whole
	world.roundTrip(t, visitor, 1000)
	world.roundTrip(t, visitor, 10)
	testNotReset(t, visitor.stream)
	if got := world.chargeEnds("balance", "fallback"); got != 1 {
		t.Fatalf("%v fallbacks counted", got)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("live bindings %v", counts)
	}
	if counts := world.service.PayerConnectionCountsForTest(); counts[world.networkId] != 1 || counts[world.visitorNetworkId] != 0 {
		t.Fatalf("payers %v", counts)
	}
	world.closeClean(t, visitor, 1)
	listening, visitorBytes := world.usedBytes(t)
	if listening != int64(visitor.helloLength+1010) || visitorBytes != 1500 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
	records := world.flushedRecords(t)
	if len(records) != 1 || records[0].boundByteCount != 1500 || records[0].grantId != claims.GrantId || records[0].payerNetworkId != world.visitorNetworkId {
		t.Fatalf("the records are %+v", records)
	}
}

// A write interrupted before carrying a byte leaves both the visitor's debit and the bound count at zero.
func TestTlsChargeUnwrittenBytesDoNotDebit(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	world.mustBind(t, visitor, claims)
	visitor.stream.toListener.fail(errTestStreamReset)
	if _, err := visitor.conn.Write(bytes.Repeat([]byte{0xa5}, 128)); err != nil {
		t.Fatal(err)
	}
	testAwaitCount(t, world.service.ConnectionEndCountForTest(), 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength) || visitorBytes != 0 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
	records := world.flushedRecords(t)
	if len(records) != 1 {
		t.Fatalf("%d records", len(records))
	}
	record := records[0]
	if record.grantId != claims.GrantId || record.payerNetworkId != world.visitorNetworkId ||
		record.byteCount != int64(visitor.helloLength) || record.boundByteCount != 0 {
		t.Fatalf("the record is %+v", record)
	}
}

// Under required, a visitor's lease that runs out resets the connection with RST_QUOTA, and no byte past the bind
// goes on the listening network's lease.
func TestTlsChargeRequiredResetsWhenTheVisitorsLeaseRunsOut(t *testing.T) {
	options := defaultTestChargeOptions()
	options.visitorBalance = 2000
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	world.mustBind(t, visitor, claims)
	world.roundTrip(t, visitor, 1500)
	visitor.stream.listenerWrite(t, bytes.Repeat([]byte{1}, 1000))
	if code := visitor.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
		t.Fatalf("the stream was reset with %v", code)
	}
	testAwaitCount(t, world.service.ConnectionEndCountForTest(), 1)
	if got := world.chargeEnds("balance", "reset"); got != 1 {
		t.Fatalf("%v resets counted", got)
	}
	listening, visitorBytes := world.usedBytes(t)
	if listening != int64(visitor.helloLength) || visitorBytes != 1500 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
	records := world.flushedRecords(t)
	if len(records) != 1 || records[0].boundByteCount != 1500 || records[0].byteCount != int64(visitor.helloLength+1500) {
		t.Fatalf("the records are %+v", records)
	}
}

// A revocation's key event ends an ask binding with no move of the clock, inside §13.6's 5 s: the connection goes on,
// paid for by the listening network.
func TestTlsChargeRevocationEventFallsBackAnAskBinding(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	world.roundTrip(t, visitor, 10)
	start := world.clock.Now()
	passes := world.service.ChargeEventPassCountForTest().Value()
	world.revoke(t, claims.GrantId)
	world.service.ChargeGrantRevoked(claims.GrantId)
	world.awaitChargeEventPass(t, passes)
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("live bindings %v after the revocation", counts)
	}
	if elapsed := world.clock.Now().Sub(start); 5*time.Second < elapsed {
		t.Fatalf("the revocation took %v", elapsed)
	}
	if got := world.chargeEnds("revoked", "fallback"); got != 1 {
		t.Fatalf("%v fallbacks counted", got)
	}
	world.roundTrip(t, visitor, 20)
	testNotReset(t, visitor.stream)
	world.closeClean(t, visitor, 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength+20) || visitorBytes != 10 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}

	control := world.open(t, "shop", "192.0.2.10")
	controlClaims := world.claims("shop", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, control, controlClaims)
	reads := world.host.Redis.OpCounts()["get"]
	world.holdChargeMarkRead(t, controlClaims.GrantId, sidecartest.DelayInNetwork, func() {
		world.service.ChargeGrantRevoked(sidecar.NewId())
		world.service.ChargeGrantRevoked(controlClaims.GrantId)
	})
	// Sample while the control read is parked, then wait for the live pass that includes it.
	passes = world.service.ChargeEventPassCountForTest().Value()
	if got := world.host.Redis.DeliverDelayed(); got != 1 {
		t.Fatalf("delivered %d delayed reads, want 1", got)
	}
	world.awaitChargeEventPass(t, passes)
	if got := world.host.Redis.OpCounts()["get"] - reads; got != 1 {
		t.Fatalf("%d mark reads for both events, want 1 for the bound grant", got)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 1 || counts[controlClaims.GrantId] != 1 {
		t.Fatalf("live bindings after the unmarked event: %v", counts)
	}
	world.closeClean(t, control, 2)
}

// Under required the same event resets the connection with RST_QUOTA.
func TestTlsChargeRevocationEventResetsARequiredBinding(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	world.mustBind(t, visitor, claims)
	world.roundTrip(t, visitor, 10)
	passes := world.service.ChargeEventPassCountForTest().Value()
	world.service.ChargeGrantRevoked(claims.GrantId)
	world.awaitChargeEventPass(t, passes)
	testNotReset(t, visitor.stream)
	world.revoke(t, claims.GrantId)
	world.service.ChargeGrantRevoked(claims.GrantId)
	if code := visitor.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
		t.Fatalf("the stream was reset with %v", code)
	}
	if got := world.chargeEnds("revoked", "reset"); got != 1 {
		t.Fatalf("%v resets counted", got)
	}
	if !world.clock.Now().Equal(sidecartest.DefaultClockStart()) {
		t.Fatal("the clock moved")
	}
}

// A live event can finish while a periodic read of another grant is still parked.
func TestTlsChargeRevocationEventPassesDelayedRecheck(t *testing.T) {
	testTlsChargeRevocationEventPassesDelayedSweep(t, false, func(world *testChargeWorld) {
		world.clock.Advance(world.settings.ChargeRevokedRecheckInterval)
	})
}

// A failed live read can retry while the resync read of another grant is still parked.
func TestTlsChargeRevocationRetryPassesDelayedResync(t *testing.T) {
	testTlsChargeRevocationEventPassesDelayedSweep(t, true, func(world *testChargeWorld) {
		world.service.ChargeRevocationsResync()
	})
}

// Confirms the targeted reset and the unrelated binding while the unrelated sweep read is still parked.
func testTlsChargeRevocationEventPassesDelayedSweep(t *testing.T, failFirst bool, startSweep func(*testChargeWorld)) {
	t.Helper()
	options := defaultTestChargeOptions()
	options.configure = func(settings *tlsedgeservice.TlsEdgeSettings) {
		settings.RedisTimeout = 3 * time.Second
	}
	world := newTestChargeWorld(t, options)
	unrelated := world.open(t, "blog", "192.0.2.10")
	unrelatedClaims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, unrelated, unrelatedClaims)
	target := world.open(t, "shop", "192.0.2.10")
	targetClaims := world.claims("shop", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	world.mustBind(t, target, targetClaims)

	sweeps := world.service.ChargePassCountForTest().Value()
	world.holdChargeMarkRead(t, unrelatedClaims.GrantId, sidecartest.DelayInNetwork, func() {
		startSweep(world)
	})
	start := world.clock.Now()
	world.revoke(t, targetClaims.GrantId)
	if failFirst {
		if _, err := world.host.Redis.Faults().Add(&sidecartest.FaultPlan{
			Op:        sidecartest.FaultOpRedis,
			KeyPrefix: sidecar.TlsChargeRevokedKey(targetClaims.GrantId),
			Result:    sidecartest.FailBeforeApply,
		}); err != nil {
			t.Fatal(err)
		}
	}
	passes := world.service.ChargeEventPassCountForTest().Value()
	world.service.ChargeGrantRevoked(targetClaims.GrantId)
	if failFirst {
		world.awaitChargeEventPass(t, passes)
		testNotReset(t, target.stream)
		if got := world.host.Metrics.Value("urnetwork_tlsedge_charge_mark_reads_total", "failed"); got != 1 {
			t.Fatalf("failed mark reads %v, want 1", got)
		}
		world.clock.Advance(world.settings.ChargeRetryDelay)
	}
	if code := target.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
		t.Fatalf("the stream was reset with %v", code)
	}
	if elapsed := world.clock.Now().Sub(start); 5*time.Second < elapsed {
		t.Fatalf("the revocation took %v", elapsed)
	}
	if got := world.service.ChargePassCountForTest().Value(); got != sweeps {
		t.Fatal("the sweep finished before the live revocation")
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 1 || counts[unrelatedClaims.GrantId] != 1 {
		t.Fatalf("live bindings after revocation: %v", counts)
	}
	testNotReset(t, unrelated.stream)
	if got := world.host.Redis.DeliverDelayed(); got != 1 {
		t.Fatalf("delivered %d delayed reads, want 1", got)
	}
	world.awaitChargePass(t, sweeps)
}

// A new event that arrives during an earlier read of the same grant is ready as soon as that read fails.
func TestTlsChargeRevocationEventDuringReadIsNotLost(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	passes := world.service.ChargeEventPassCountForTest().Value()
	world.holdChargeMarkRead(t, claims.GrantId, sidecartest.DelayNeverLands, func() {
		world.service.ChargeGrantRevoked(claims.GrantId)
	})
	world.revoke(t, claims.GrantId)
	world.service.ChargeGrantRevoked(claims.GrantId)
	world.service.ChargeGrantRevoked(claims.GrantId)
	world.clock.Advance(world.settings.RedisTimeout)
	world.awaitChargeEventPass(t, passes+1)
	if got := world.host.Metrics.Value("urnetwork_tlsedge_charge_mark_reads_total", "set"); got != 1 {
		t.Fatalf("confirmed mark reads %v, want 1", got)
	}
	if got := world.chargeEnds("revoked", "fallback"); got != 1 {
		t.Fatalf("fallbacks %v, want 1", got)
	}
	world.roundTrip(t, visitor, 10)
	testNotReset(t, visitor.stream)
}

// A parked live worker keeps queued events only for grants with a remaining binding.
func TestTlsChargeRevocationQueueDropsGrantsAfterLastBinding(t *testing.T) {
	options := defaultTestChargeOptions()
	options.configure = func(settings *tlsedgeservice.TlsEdgeSettings) {
		settings.MaxConnectionCount = 3
	}
	world := newTestChargeWorld(t, options)
	blocker := world.open(t, "blog", "192.0.2.10")
	blockerClaims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, blocker, blockerClaims)
	first := world.open(t, "shop", "192.0.2.10")
	second := world.open(t, "shop", "192.0.2.10")
	sharedClaims := world.claims("shop", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	world.mustBind(t, first, sharedClaims)
	world.mustBind(t, second, sharedClaims)

	passes := world.service.ChargeEventPassCountForTest().Value()
	world.holdChargeMarkRead(t, blockerClaims.GrantId, sidecartest.DelayInNetwork, func() {
		world.service.ChargeGrantRevoked(blockerClaims.GrantId)
	})
	world.revoke(t, sharedClaims.GrantId)
	world.service.ChargeGrantRevoked(sharedClaims.GrantId)
	endedCount := uint64(1)
	world.closeClean(t, first, endedCount)
	if got := world.service.ChargePendingGrantCountForTest(); got != 1 {
		t.Fatalf("%d queued grants after closing one of two bindings, want 1", got)
	}

	for range world.settings.MaxConnectionCount + 1 {
		visitor := world.open(t, "blog", "192.0.2.10")
		claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
		world.mustBind(t, visitor, claims)
		world.service.ChargeGrantRevoked(claims.GrantId)
		if got := world.service.ChargePendingGrantCountForTest(); got != 2 {
			t.Fatalf("%d queued grants while the new grant is bound, want 2", got)
		}
		endedCount++
		world.closeClean(t, visitor, endedCount)
		if got := world.service.ChargePendingGrantCountForTest(); got != 1 {
			t.Fatalf("%d queued grants after the new grant's last binding closed, want 1", got)
		}
	}

	if got := world.host.Redis.DeliverDelayed(); got != 1 {
		t.Fatalf("delivered %d delayed reads, want 1", got)
	}
	world.awaitChargeEventPass(t, passes+1)
	if code := second.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
		t.Fatalf("the remaining binding's stream was reset with %v", code)
	}
	testNotReset(t, blocker.stream)
	world.closeClean(t, blocker, endedCount+2)
}

// Both workers can confirm the same mark. The delayed confirmation cannot settle the binding again.
func TestTlsChargeRevocationSweepAndEventEndBindingOnce(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	world.revoke(t, claims.GrantId)
	sweeps := world.service.ChargePassCountForTest().Value()
	world.holdChargeMarkRead(t, claims.GrantId, sidecartest.DelayInNetwork, world.service.ChargeRevocationsResync)
	passes := world.service.ChargeEventPassCountForTest().Value()
	world.service.ChargeGrantRevoked(claims.GrantId)
	world.awaitChargeEventPass(t, passes)
	if got := world.host.Redis.DeliverDelayed(); got != 1 {
		t.Fatalf("delivered %d delayed reads, want 1", got)
	}
	world.awaitChargePass(t, sweeps)
	if got := world.host.Metrics.Value("urnetwork_tlsedge_charge_mark_reads_total", "set"); got != 2 {
		t.Fatalf("confirmed mark reads %v, want 2", got)
	}
	if got := world.chargeEnds("revoked", "fallback"); got != 1 {
		t.Fatalf("fallbacks %v, want 1", got)
	}
	world.roundTrip(t, visitor, 10)
	testNotReset(t, visitor.stream)
}

// Closing the service releases both workers without moving the fake clock past either read's deadline.
func TestTlsChargeRevocationCloseCancelsBothReads(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	world.holdChargeMarkRead(t, claims.GrantId, sidecartest.DelayNeverLands, world.service.ChargeRevocationsResync)
	world.holdChargeMarkRead(t, claims.GrantId, sidecartest.DelayNeverLands, func() {
		world.service.ChargeGrantRevoked(claims.GrantId)
	})
	closed := make(chan struct{})
	go func() {
		world.service.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(testGuardTimeout):
		world.clock.Advance(world.settings.RedisTimeout)
		t.Fatal("Close waited for the parked reads to time out")
	}
}

// A mark read that fails is tried again after ChargeRetryDelay, so the revocation still lands within 5 s.
func TestTlsChargeRevocationRetriesAFailedReadWithinFiveSeconds(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	start := world.clock.Now()
	world.revoke(t, claims.GrantId)
	if _, err := world.host.Redis.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpRedis, KeyPrefix: "{tcr_", Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	passes := world.service.ChargeEventPassCountForTest().Value()
	world.service.ChargeGrantRevoked(claims.GrantId)
	world.awaitChargeEventPass(t, passes)
	if counts := world.service.LiveBindingCountsForTest(); counts[claims.GrantId] != 1 {
		t.Fatalf("the binding ended on a read that failed: %v", counts)
	}
	if got := world.host.Metrics.Value("urnetwork_tlsedge_charge_mark_reads_total", "failed"); got != 1 {
		t.Fatalf("%v failed reads counted", got)
	}
	world.clock.AdvanceTo(start.Add(world.settings.ChargeRetryDelay))
	world.awaitChargeEventPass(t, passes+1)
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("live bindings %v after the retry", counts)
	}
	if elapsed := world.clock.Now().Sub(start); 5*time.Second < elapsed {
		t.Fatalf("the revocation took %v", elapsed)
	}
}

// A pass clears a still-future retry for a grant whose last binding has ended.
func TestTlsChargeRevocationSweepDropsAnUnboundRetry(t *testing.T) {
	options := defaultTestChargeOptions()
	options.configure = func(settings *tlsedgeservice.TlsEdgeSettings) {
		settings.ChargeRetryDelay = 7 * time.Second
	}
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	if _, err := world.host.Redis.Faults().Add(&sidecartest.FaultPlan{
		Op:        sidecartest.FaultOpRedis,
		KeyPrefix: sidecar.TlsChargeRevokedKey(claims.GrantId),
		Result:    sidecartest.FailBeforeApply,
	}); err != nil {
		t.Fatal(err)
	}
	sweeps := world.service.ChargePassCountForTest().Value()
	world.service.ChargeRevocationsResync()
	world.awaitChargePass(t, sweeps)
	retryAt := world.clock.Now().Add(world.settings.ChargeRetryDelay)
	if !slices.ContainsFunc(world.clock.PendingTimers(), retryAt.Equal) {
		t.Fatal("the failed read did not schedule a retry while the grant was bound")
	}

	world.closeClean(t, visitor, 1)
	sweeps = world.service.ChargePassCountForTest().Value()
	world.service.ChargeRevocationsResync()
	world.awaitChargePass(t, sweeps)
	if slices.ContainsFunc(world.clock.PendingTimers(), retryAt.Equal) {
		t.Fatal("the retry remained scheduled after the grant's last binding closed")
	}
}

// A Redis timeout after the grant's final unbind leaves no retry to arm.
func TestTlsChargeRevocationReadFailureAfterUnbindDoesNotRetry(t *testing.T) {
	options := defaultTestChargeOptions()
	options.configure = func(settings *tlsedgeservice.TlsEdgeSettings) {
		settings.ChargeRetryDelay = 7 * time.Second
	}
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, visitor, claims)
	sweeps := world.service.ChargePassCountForTest().Value()
	world.holdChargeMarkRead(t, claims.GrantId, sidecartest.DelayNeverLands, world.service.ChargeRevocationsResync)
	world.closeClean(t, visitor, 1)
	world.clock.Advance(world.settings.RedisTimeout)
	world.awaitChargePass(t, sweeps)
	if got := world.host.Metrics.Value("urnetwork_tlsedge_charge_mark_reads_total", "failed"); got != 1 {
		t.Fatalf("%v failed mark reads, want 1", got)
	}
	retryAt := world.clock.Now().Add(world.settings.ChargeRetryDelay)
	if slices.ContainsFunc(world.clock.PendingTimers(), retryAt.Equal) {
		t.Fatal("the read scheduled a retry for an unbound grant")
	}
}

// A revocation whose key event was lost is caught by the recheck within ChargeRevokedRecheckInterval, and a
// resubscription's resync reads every bound grant's mark at once.
func TestTlsChargeRecheckCatchesALostRevocation(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	first := world.open(t, "blog", "192.0.2.10")
	second := world.open(t, "shop", "192.0.2.10")
	firstClaims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	secondClaims := world.claims("shop", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	world.mustBind(t, first, firstClaims)
	world.mustBind(t, second, secondClaims)

	// the event is lost: only the recheck sees the mark
	world.revoke(t, firstClaims.GrantId)
	passes := world.service.ChargePassCountForTest().Value()
	recheckAt := sidecartest.DefaultClockStart().Add(world.settings.ChargeRevokedRecheckInterval)
	world.clock.AdvanceTo(recheckAt)
	world.awaitChargePass(t, passes)
	if counts := world.service.LiveBindingCountsForTest(); counts[firstClaims.GrantId] != 0 || counts[secondClaims.GrantId] != 1 {
		t.Fatalf("live bindings %v after the recheck", counts)
	}

	// a resync reads at once, with no move of the clock
	world.revoke(t, secondClaims.GrantId)
	passes = world.service.ChargePassCountForTest().Value()
	world.service.ChargeRevocationsResync()
	world.awaitChargePass(t, passes)
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("live bindings %v after the resync", counts)
	}
	if got := world.chargeEnds("revoked", "fallback"); got != 2 {
		t.Fatalf("%v fallbacks counted", got)
	}
}

// A grant's exp ends its binding, the visitor's consent having lapsed: the connection falls back under ask.
func TestTlsChargeExpiryEndsTheBinding(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	claims.ExpireAt = world.clock.Now().Add(10 * time.Minute).Unix()
	world.mustBind(t, visitor, claims)
	world.roundTrip(t, visitor, 10)
	world.clock.AdvanceTo(claims.ExpireTime())
	if got := world.chargeEnds("expired", "fallback"); got != 1 {
		t.Fatalf("%v expiries counted", got)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("live bindings %v past the grant's exp", counts)
	}
	world.roundTrip(t, visitor, 20)
	world.closeClean(t, visitor, 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength+20) || visitorBytes != 10 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
}

// The listening network running out resets the connections it pays for and leaves one a visitor pays for going.
func TestTlsChargeSpentListeningNetworkLeavesAVisitorPaidConnection(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	helloLength := len(testEdgeHello(world.name("blog"), []string{"h2", "http/1.1"}, 0))
	world.host.Quota.SetBalance(connect.Id(world.networkId), int64(2*helloLength+100))
	paid := world.open(t, "blog", "192.0.2.10")
	unpaid := world.open(t, "blog", "192.0.2.20")
	world.mustBind(t, paid, world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk))
	// 100 left of the listening network's: this spends it out
	unpaid.stream.listenerWrite(t, bytes.Repeat([]byte{1}, 200))
	if code := unpaid.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
		t.Fatalf("the listening network's own connection was reset with %v", code)
	}
	world.roundTrip(t, paid, 50)
	testNotReset(t, paid.stream)
	world.closeClean(t, paid, 2)
	if _, visitorBytes := world.usedBytes(t); visitorBytes != 50 {
		t.Fatalf("the visitor's network paid %d", visitorBytes)
	}
}

// A network that ran out and bought more serves its next visitor at once, though a connection a visitor pays for
// still holds the lease that ran out: that one may stay open for hours, and until it ended every new connection
// was refused. The new one spends from a lease of its own, and neither ends the other.
func TestTlsChargeToppedUpNetworkOpensBesideAVisitorPaidConnection(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	helloLength := len(testEdgeHello(world.name("blog"), []string{"h2", "http/1.1"}, 0))
	world.host.Quota.SetBalance(connect.Id(world.networkId), int64(2*helloLength+100))
	paid := world.open(t, "blog", "192.0.2.10")
	unpaid := world.open(t, "blog", "192.0.2.20")
	world.mustBind(t, paid, world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk))
	// this spends the listening network out
	unpaid.stream.listenerWrite(t, bytes.Repeat([]byte{1}, 200))
	if code := unpaid.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
		t.Fatalf("the listening network's own connection was reset with %v", code)
	}
	testAwaitCount(t, world.service.ConnectionEndCountForTest(), 1)
	world.roundTrip(t, paid, 10)

	leaseCount := world.quota.leaseCount.Load()
	world.host.Quota.SetBalance(connect.Id(world.networkId), 1<<20)
	next := world.open(t, "blog", "192.0.2.30")
	world.roundTrip(t, next, 300)
	if got := world.quota.leaseCount.Load(); got != leaseCount+1 {
		t.Fatalf("%d leases asked for after the purchase", got-leaseCount)
	}
	// the network's connections share the new lease as they did the old one
	another := world.open(t, "shop", "192.0.2.40")
	world.roundTrip(t, another, 20)
	if got := world.quota.leaseCount.Load(); got != leaseCount+1 {
		t.Fatalf("%d leases asked for by two connections after the purchase", got-leaseCount)
	}
	world.roundTrip(t, paid, 40)
	testNotReset(t, paid.stream)
	testNotReset(t, next.stream)
	// the spent lease's last holder leaves the new lease standing
	world.closeClean(t, paid, 2)
	world.roundTrip(t, next, 5)
	world.closeClean(t, next, 3)
	world.closeClean(t, another, 4)
	if _, visitorBytes := world.usedBytes(t); visitorBytes != 50 {
		t.Fatalf("the visitor's network paid %d", visitorBytes)
	}
}

// A connection whose visitor stops paying under ask goes on where the listening network ran out meanwhile and bought
// more since, as a new connection would: it held only the lease that ran out, and was reset for want of bytes the
// network had. Its bytes from then on are the listening network's, on the lease the network's others share. With
// nothing bought it resets with RST_QUOTA.
func TestTlsChargeFallsBackOnWhatTheListeningNetworkBoughtSince(t *testing.T) {
	for _, bought := range []bool{true, false} {
		world := newTestChargeWorld(t, nil)
		helloLength := len(testEdgeHello(world.name("blog"), []string{"h2", "http/1.1"}, 0))
		world.host.Quota.SetBalance(connect.Id(world.networkId), int64(2*helloLength+100))
		paid := world.open(t, "blog", "192.0.2.10")
		unpaid := world.open(t, "blog", "192.0.2.20")
		claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
		claims.ExpireAt = world.clock.Now().Add(10 * time.Minute).Unix()
		world.mustBind(t, paid, claims)
		// this spends the listening network out
		unpaid.stream.listenerWrite(t, bytes.Repeat([]byte{1}, 200))
		if code := unpaid.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
			t.Fatalf("bought %t: the listening network's own connection was reset with %v", bought, code)
		}
		testAwaitCount(t, world.service.ConnectionEndCountForTest(), 1)
		world.roundTrip(t, paid, 10)

		leaseCount := world.quota.leaseCount.Load()
		balance := int64(0)
		if bought {
			balance = 1 << 20
		}
		world.host.Quota.SetBalance(connect.Id(world.networkId), balance)
		world.clock.AdvanceTo(claims.ExpireTime())
		if got := world.chargeEnds("expired", "fallback"); got != 1 {
			t.Fatalf("bought %t: %v expiries counted", bought, got)
		}
		if got := world.quota.leaseCount.Load(); got != leaseCount {
			t.Fatalf("bought %t: the binding's end asked for %d leases", bought, got-leaseCount)
		}
		if !bought {
			paid.stream.listenerWrite(t, bytes.Repeat([]byte{1}, 200))
			if code := paid.stream.awaitReset(t); code != protocol.StreamResetCode_RST_QUOTA {
				t.Fatalf("the connection nobody can pay for was reset with %v", code)
			}
			testAwaitCount(t, world.service.ConnectionEndCountForTest(), 2)
			if _, visitorBytes := world.usedBytes(t); visitorBytes != 10 {
				t.Fatalf("the visitor's network paid %d past its grant", visitorBytes)
			}
			continue
		}
		// more than the 100 bytes the first lease had left
		world.roundTrip(t, paid, 300)
		world.visitorSend(t, paid, 30)
		testNotReset(t, paid.stream)
		// one lease for both directions, and the network's next connection shares it
		next := world.open(t, "shop", "192.0.2.30")
		world.roundTrip(t, next, 5)
		if got := world.quota.leaseCount.Load(); got != leaseCount+1 {
			t.Fatalf("%d leases asked for after the purchase", got-leaseCount)
		}
		world.closeClean(t, paid, 2)
		world.roundTrip(t, next, 5)
		world.closeClean(t, next, 3)
		listening, visitorBytes := world.usedBytes(t)
		if listening != int64(paid.helloLength+unpaid.helloLength+next.helloLength+340) || visitorBytes != 10 {
			t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
		}
	}
}

// The visitor's network running out ends every binding it pays for: under ask both fall back.
func TestTlsChargeSpentVisitorEndsEveryBindingItPays(t *testing.T) {
	options := defaultTestChargeOptions()
	options.visitorBalance = 1000
	world := newTestChargeWorld(t, options)
	first := world.open(t, "blog", "192.0.2.10")
	second := world.open(t, "shop", "192.0.2.10")
	world.mustBind(t, first, world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk))
	world.mustBind(t, second, world.claims("shop", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk))
	world.roundTrip(t, first, 600)
	world.roundTrip(t, second, 600)
	if got := world.chargeEnds("balance", "fallback"); got != 2 {
		t.Fatalf("%v fallbacks counted", got)
	}
	if counts := world.service.PayerConnectionCountsForTest(); counts[world.networkId] != 2 || counts[world.visitorNetworkId] != 0 {
		t.Fatalf("payers %v", counts)
	}
	world.roundTrip(t, first, 10)
	testNotReset(t, first.stream)
	testNotReset(t, second.stream)
	world.closeClean(t, first, 1)
	world.closeClean(t, second, 2)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(first.helloLength+second.helloLength+610) || visitorBytes != 600 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
}

// The bind and its bound bytes touch no store (I-12): the store's call counts stand still across both.
func TestTlsChargeBindPathTouchesNoStore(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	storeCounts := world.store.OpCounts()
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	world.mustBind(t, visitor, claims)
	world.roundTrip(t, visitor, 100)
	world.visitorSend(t, visitor, 100)
	world.revoke(t, claims.GrantId)
	world.service.ChargeGrantRevoked(claims.GrantId)
	visitor.stream.awaitReset(t)
	if after := world.store.OpCounts(); len(after) != len(storeCounts) {
		t.Fatalf("the store was called: %v, then %v", storeCounts, after)
	} else {
		for op, count := range after {
			if storeCounts[op] != count {
				t.Fatalf("the store's %s ran %d times on the path", op, count-storeCounts[op])
			}
		}
	}
}
