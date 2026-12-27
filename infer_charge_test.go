//go:build !ios_extension && !sidecar_http

package sidecar_test

// Checking a remote call's charge on the device (INFER-M12-06; DESIGN-COMPUTE §6.7, §9.7's step 5): the charge watch
// over a test dispute route on a fake clock: within the tolerance nothing; past it, charge_mismatch raised as an event
// naming the request id, kept for `ur status` and the apps, and disputed with both numbers; a refused receipt reported
// with its request id.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The dispute route as a test runs it: each dispute recorded, answered recorded, or refused where a test sets it.
type testDisputeBroker struct {
	stateLock sync.Mutex
	disputes  []*protocol.InferDispute
	refusal   error
}

func (self *testDisputeBroker) Dispute(ctx context.Context, dispute *protocol.InferDispute) (*protocol.InferDisputeAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.disputes = append(self.disputes, dispute)
	if self.refusal != nil {
		return nil, self.refusal
	}
	return &protocol.InferDisputeAnswer{Recorded: true}, nil
}

func (self *testDisputeBroker) filed() []*protocol.InferDispute {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.disputes)
}

// A watch over disputes on clock, its events gathered, ended with the test.
type testChargeWatch struct {
	watch    *sidecar.InferChargeWatch
	disputes *testDisputeBroker
	clock    *sidecartest.FakeClock

	stateLock sync.Mutex
	events    []sidecar.SidecarEvent
}

func newTestChargeWatch(t *testing.T) *testChargeWatch {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	world := &testChargeWatch{disputes: &testDisputeBroker{}, clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())}
	watch, err := sidecar.NewInferChargeWatch(ctx, &sidecar.InferChargeWatchArgs{
		Settings: sidecar.DefaultInferSettings(),
		Disputes: world.disputes,
		Emit: func(event sidecar.SidecarEvent) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.events = append(world.events, event)
		},
		Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.watch = watch
	return world
}

func (self *testChargeWatch) raised() []sidecar.SidecarEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.events)
}

// Within 50 tokens, or within 2% of the device's count where that is more, a charge raises nothing, on each of the
// three counts.
func TestChargeWithinToleranceRaisesNothing(t *testing.T) {
	world := newTestChargeWatch(t)
	for _, charged := range []*sidecar.InferUsage{
		{InputTokens: 1000, OutputTokens: 500},
		// 50 tokens over a small call
		{InputTokens: 1050, OutputTokens: 450, CachedTokens: 50},
		// 2% over a large one: 2,000 of 100,000
		{InputTokens: 102_000, OutputTokens: 500},
	} {
		device := &sidecar.InferUsage{InputTokens: 1000, OutputTokens: 500}
		if 100_000 < charged.InputTokens {
			device.InputTokens = 100_000
		}
		if world.watch.CheckCharge(sidecar.NewId(), testDirectPathName, "engy", sidecar.Id{}, device, charged) {
			t.Errorf("charged %+v against %+v raised a mismatch", charged, device)
		}
	}
	world.watch.Wait()
	if len(world.raised()) != 0 || len(world.disputes.filed()) != 0 || len(world.watch.Mismatches()) != 0 {
		t.Fatal("a charge within tolerance raised something")
	}
	// nothing to compare: no usage seen
	if world.watch.CheckCharge(sidecar.NewId(), testDirectPathName, "engy", sidecar.Id{}, nil, &sidecar.InferUsage{InputTokens: 9}) {
		t.Fatal("a call with no usage seen raised a mismatch")
	}
}

// Past 50 tokens on a small call, and past 2% on a large one, a charge raises charge_mismatch naming the request id,
// is kept with both numbers for ur status and the apps, and is disputed with the request id, the provider, the charge
// and both numbers; a dispute the broker refuses is kept as not filed, with why.
func TestChargeMismatchOverTwoPercentOrFiftyTokens(t *testing.T) {
	world := newTestChargeWatch(t)
	small, large := sidecar.NewId(), sidecar.NewId()
	chargeId := sidecar.NewId()
	if !world.watch.CheckCharge(small, testDirectPathName, "engy", chargeId, &sidecar.InferUsage{InputTokens: 1000, OutputTokens: 500},
		&sidecar.InferUsage{InputTokens: 1000, OutputTokens: 551, ChargeNanoUsd: 9}) {
		t.Fatal("51 tokens over a small call raised nothing")
	}
	world.watch.Wait()
	world.disputes.stateLock.Lock()
	world.disputes.refusal = &sidecar.ComputeServiceError{Route: "POST /v1/infer/dispute", Status: 429, Code: "rate_limited", Reason: "dispute_limit"}
	world.disputes.stateLock.Unlock()
	world.clock.Advance(time.Second)
	if !world.watch.CheckCharge(large, testDirectPathName, "engy", sidecar.Id{}, &sidecar.InferUsage{InputTokens: 100_000, OutputTokens: 500},
		&sidecar.InferUsage{InputTokens: 102_001, OutputTokens: 500}) {
		t.Fatal("past 2% on a large call raised nothing")
	}
	world.watch.Wait()

	events := world.raised()
	if len(events) != 2 || events[0].Kind != sidecar.SidecarEventChargeMismatch || *events[0].RequestId != small ||
		*events[1].RequestId != large {
		t.Fatalf("events %+v", events)
	}
	filed := world.disputes.filed()
	if len(filed) != 2 || !bytes.Equal(filed[0].GetRequestId(), small.Bytes()) || filed[0].GetProvider() != "engy" ||
		!bytes.Equal(filed[0].GetChargeId(), chargeId.Bytes()) || filed[0].GetDeviceUsage().GetOutputTokens() != 500 ||
		filed[0].GetProviderUsage().GetOutputTokens() != 551 || 0 < len(filed[1].GetChargeId()) {
		t.Fatalf("disputes %v", filed)
	}
	mismatches := world.watch.Mismatches()
	if len(mismatches) != 2 || mismatches[0].RequestId != large || mismatches[0].Disputed || mismatches[0].DisputeError == "" ||
		mismatches[1].RequestId != small || !mismatches[1].Disputed || mismatches[1].Charged.OutputTokens != 551 ||
		mismatches[1].Device.OutputTokens != 500 || mismatches[1].Name != testDirectPathName {
		t.Fatalf("mismatches %+v %+v", mismatches[0], mismatches[1])
	}
	// shown a week, then gone
	world.clock.Advance(sidecar.DefaultInferSettings().ChargeMismatchKeepMaxAge)
	if len(world.watch.Mismatches()) != 0 {
		t.Fatal("a mismatch outlived its keep")
	}
}

// Cache writes are priced apart from input (DESIGN-SECOND-PASS.md entry 25 §50.11, QD-1884), so a charge whose writes,
// or whose longer lifetime's part of them, differ past the tolerance raises charge_mismatch though its input matches,
// and its dispute carries each side's writes by lifetime, the longer one's never more than all of them; writes within
// the tolerance raise nothing.
func TestChargeMismatchOnCacheWritesDisputesThemByLifetime(t *testing.T) {
	world := newTestChargeWatch(t)
	device := &sidecar.InferUsage{InputTokens: 10_000, CachedTokens: 4_000, CacheWriteTokens: 3_000, CacheWriteLongTokens: 1_000, OutputTokens: 500}
	within := *device
	within.CacheWriteTokens, within.CacheWriteLongTokens = 3_050, 1_050
	if world.watch.CheckCharge(sidecar.NewId(), testDirectPathName, "engy", sidecar.Id{}, device, &within) {
		t.Fatal("writes within 50 tokens raised a mismatch")
	}
	written, lived := sidecar.NewId(), sidecar.NewId()
	more := *device
	more.CacheWriteTokens = 3_200
	if !world.watch.CheckCharge(written, testDirectPathName, "engy", sidecar.Id{}, device, &more) {
		t.Fatal("200 more writes raised nothing")
	}
	// every write the same, but 900 of them moved to the longer lifetime's price
	longer := *device
	longer.CacheWriteLongTokens = 1_900
	if !world.watch.CheckCharge(lived, testDirectPathName, "engy", sidecar.Id{}, device, &longer) {
		t.Fatal("writes moved to the longer lifetime raised nothing")
	}
	// a side whose longer-lived writes pass its writes is disputed within them, as the broker takes no other
	pastId := sidecar.NewId()
	past := sidecar.InferUsage{InputTokens: 10_000, CacheWriteTokens: 100, CacheWriteLongTokens: 400}
	if !world.watch.CheckCharge(pastId, testDirectPathName, "engy", sidecar.Id{}, device, &past) {
		t.Fatal("a charge with fewer writes raised nothing")
	}
	world.watch.Wait()
	// each dispute is filed on its own goroutine, so they reach the route in any order
	filed := map[sidecar.Id]*protocol.InferDispute{}
	for _, dispute := range world.disputes.filed() {
		requestId, err := sidecar.IdFromBytes(dispute.GetRequestId())
		if err != nil {
			t.Fatal(err)
		}
		filed[requestId] = dispute
	}
	if len(filed) != 3 || filed[written] == nil || filed[lived] == nil || filed[pastId] == nil {
		t.Fatalf("disputes %v", filed)
	}
	if device, provider := filed[written].GetDeviceUsage(), filed[written].GetProviderUsage(); device.GetCacheWriteTokens() != 3_000 ||
		device.GetCacheWriteLongTokens() != 1_000 || provider.GetCacheWriteTokens() != 3_200 || provider.GetCacheWriteLongTokens() != 1_000 ||
		provider.GetInputTokens() != 10_000 || provider.GetCachedTokens() != 4_000 {
		t.Errorf("the writes' dispute %v", filed[written])
	}
	if provider := filed[lived].GetProviderUsage(); provider.GetCacheWriteTokens() != 3_000 || provider.GetCacheWriteLongTokens() != 1_900 {
		t.Errorf("the longer lifetime's dispute %v", filed[lived])
	}
	if provider := filed[pastId].GetProviderUsage(); provider.GetCacheWriteTokens() != 100 || provider.GetCacheWriteLongTokens() != 100 {
		t.Errorf("longer-lived writes past the writes disputed as %v", provider)
	}
	mismatches := world.watch.Mismatches()
	if len(mismatches) != 3 || mismatches[2].Charged.CacheWriteTokens != 3_200 || mismatches[2].Device.CacheWriteLongTokens != 1_000 {
		t.Fatalf("mismatches %+v", mismatches)
	}
}

// A receipt the direct path refused is reported on the dispute route with its request id and the provider, and no
// numbers of its own.
func TestRefusedReceiptIsReportedWithItsRequestId(t *testing.T) {
	world := newTestChargeWatch(t)
	requestId := sidecar.NewId()
	world.watch.ReportReceipt(context.Background(), &sidecar.InferDirectReceiptReport{
		RequestId: requestId, Name: testDirectPathName, Provider: "engy", ServedModelId: "glm-5.2-max", Reason: "another model",
	})
	world.watch.Wait()
	filed := world.disputes.filed()
	if len(filed) != 1 || !bytes.Equal(filed[0].GetRequestId(), requestId.Bytes()) || filed[0].GetProvider() != "engy" ||
		filed[0].GetDeviceUsage().GetInputTokens() != 0 || filed[0].GetProviderUsage().GetInputTokens() != 0 {
		t.Fatalf("disputes %v", filed)
	}
	if len(world.raised()) != 0 {
		t.Error("a refused receipt raised a charge_mismatch, which the router's model_refused already says")
	}
}

// A web search charge with no search behind it (§21.8) raises charge_mismatch once by its request id, kept with the
// searches charged, and its dispute names the charge and one search against none; one the broker refuses is kept as not
// disputed yet, and raised again only files again.
func TestChargeWatchDisputesASearchOnce(t *testing.T) {
	world := newTestChargeWatch(t)
	requestId, chargeId := sidecar.NewId(), sidecar.NewId()
	refusal := &sidecar.ComputeServiceError{Route: "POST /v1/infer/dispute", Status: 429, Code: "rate_limited", Reason: "dispute_limit"}
	world.disputes.refusal = refusal
	if err := world.watch.DisputeSearch(context.Background(), requestId, chargeId, "parallel", 1); !errors.Is(err, refusal) {
		t.Fatalf("a refused dispute: %v", err)
	}
	mismatches := world.watch.Mismatches()
	if len(mismatches) != 1 || mismatches[0].RequestId != requestId || mismatches[0].Name != sidecar.WebSearchToolName ||
		mismatches[0].Provider != "parallel" || mismatches[0].ChargedSearches != 1 || mismatches[0].Disputed || mismatches[0].DisputeError != refusal.Error() {
		t.Fatalf("mismatches %+v", mismatches)
	}
	world.disputes.stateLock.Lock()
	world.disputes.refusal = nil
	world.disputes.stateLock.Unlock()
	if err := world.watch.DisputeSearch(context.Background(), requestId, chargeId, "parallel", 1); err != nil {
		t.Fatal(err)
	}
	if mismatches = world.watch.Mismatches(); len(mismatches) != 1 || !mismatches[0].Disputed || mismatches[0].DisputeError != "" {
		t.Fatalf("after the second dispute: %+v", mismatches)
	}
	if events := world.raised(); len(events) != 1 || events[0].Kind != sidecar.SidecarEventChargeMismatch || events[0].RequestId == nil || *events[0].RequestId != requestId {
		t.Fatalf("events %+v", events)
	}
	filed := world.disputes.filed()
	if len(filed) != 2 {
		t.Fatalf("%d disputes filed", len(filed))
	}
	for _, dispute := range filed {
		if !bytes.Equal(dispute.GetRequestId(), requestId.Bytes()) || !bytes.Equal(dispute.GetChargeId(), chargeId.Bytes()) || dispute.GetProvider() != "parallel" ||
			dispute.GetDeviceUsage().GetSearches() != 0 || dispute.GetProviderUsage().GetSearches() != 1 {
			t.Fatalf("the dispute %v", dispute)
		}
	}
}
