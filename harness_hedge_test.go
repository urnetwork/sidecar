//go:build !ios_extension && !sidecar_http

// Keep prompt bands, providers and catalog fallbacks independent.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// Keep prompt bands, providers and catalog fallbacks independent.
func TestHarnessHedgeBands(t *testing.T) {
	settings := DefaultHarnessSettings()
	times := &harnessTokenTimes{}
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh)
	entry.Remote.FirstTokenP95 = &InferFirstTokenTimes{Under8K: 2000}
	for _, c := range []struct {
		tokens int64
		band   harnessPromptBand
	}{
		{tokens: 0, band: harnessUnder8K}, {tokens: 8191, band: harnessUnder8K}, {tokens: 8192, band: harnessUnder32K}, {tokens: 32767, band: harnessUnder32K},
		{tokens: 32768, band: harnessThrough128K}, {tokens: 131072, band: harnessThrough128K}, {tokens: 131073, band: harnessOver128K},
	} {
		if key := harnessTiming(entry, c.tokens); key.band != c.band {
			t.Errorf("%d tokens, band %d", c.tokens, key.band)
		}
	}
	key := harnessTiming(entry, 100)
	for i := 1; i <= 49; i += 1 {
		times.record(key, time.Duration(i)*time.Millisecond, settings.HedgeHistoryCount)
	}
	if delay := times.delay(key, entry, settings); delay != 2*time.Second {
		t.Fatalf("catalog p95 %v", delay)
	}
	times.record(key, 50*time.Millisecond, settings.HedgeHistoryCount)
	if delay := times.delay(key, entry, settings); delay != 48*time.Millisecond {
		t.Fatalf("measured p95 %v", delay)
	}
	if delay := times.delay(harnessTiming(entry, 40000), entry, settings); delay != 30*time.Second {
		t.Fatalf("fallback p95 %v", delay)
	}
	copy := entry.clone()
	copy.Provider = "saygm"
	copy.Remote.FirstTokenP95.Under8K = 1000
	if delay := times.delay(harnessTiming(copy, 100), copy, settings); delay != time.Second || entry.Remote.FirstTokenP95.Under8K != 2000 {
		t.Fatal("provider timing shared")
	}
	for _, mode := range []HarnessHedge{"", HarnessHedgeAuto, HarnessHedgeOn, HarnessHedgeOff} {
		if mode.enabled(true) != (mode != HarnessHedgeOff) || mode.enabled(false) != (mode == HarnessHedgeOn) {
			t.Errorf("attendance %q", mode)
		}
	}
}

// Exercise both orders of transport completion and cancellation.
func TestHarnessHedgeSettlement(t *testing.T) {
	for _, finished := range []bool{true, false} {
		charge := &inferTurnCharge{}
		reports := []uint64{}
		settle := func(usage *InferUsage) { reports = append(reports, usage.ChargeNanoUsd) }
		if !finished {
			charge.discard(settle)
		}
		charge.record(&InferUsage{ChargeNanoUsd: 15})
		charge.record(&InferUsage{ChargeNanoUsd: 22})
		charge.finish()
		if finished {
			charge.discard(settle)
		}
		if !slices.Equal(reports, []uint64{22}) {
			t.Errorf("settlements %v", reports)
		}
	}
	meter := &HarnessTurnMeter{Hedges: 2, HedgeNanoUsd: 30_000_000}
	if !strings.Contains(meter.PersonText(), "hedges 2 ($0.03)") {
		t.Errorf("meter %s", meter.PersonText())
	}
}

// Fire only the requested timer without waiting on the wall clock.
type testHedgeClock struct {
	fixedClock
	delay time.Duration
}

// Record the delay and make the deadline observable immediately.
func (self *testHedgeClock) After(delay time.Duration) <-chan time.Time {
	self.delay = delay
	due := make(chan time.Time, 1)
	due <- self.Now().Add(delay)
	return due
}

// K-5 observes an immediate fake timer, as the standalone route clock does.
func (self *testHedgeClock) AfterFunc(delay time.Duration, f func()) func() bool {
	self.delay = delay
	f()
	return func() bool { return false }
}

// Bind the two fake entries to one test policy, just as native catalog
// construction binds each model in a verified snapshot.
func testHedgeRoute(t *testing.T, world *testInferCheckWorld, mode HarnessHedge) *harnessTurnRoute {
	t.Helper()
	world.policy.policy.signature = []byte{1}
	catalog := world.router.remoteCatalog.(*testInferRemoteCatalog)
	for _, entry := range catalog.entries {
		entry.HarnessStrength = HarnessStrengthStrong
		entry.policyModel = &inferCatalogPolicyModel{policy: world.policy.policy, provider: entry.Provider,
			model: entry.Model, kind: entry.Kind, label: entry.Label, providerModelId: entry.Remote.ProviderModelId, harnessStrength: entry.HarnessStrength, defaultEffort: entry.DefaultEffort}
		entry.Remote.FirstTokenP95 = &InferFirstTokenTimes{Under8K: 2000}
	}
	world.key.read.Key.Alternates = map[string][]string{testAlternatePrimary: {testAlternateOther}}
	world.acks.acknowledge("inference:saygm", 1)
	agent := &harnessAgent{id: NewId(), harness: &Harness{router: world.router, settings: DefaultHarnessSettings(), clock: &testHedgeClock{},
		ui: NewHarnessUiBroker(&HarnessUiBrokerArgs{})}, run: &HarnessRun{runId: NewId()}, spec: &HarnessAgentSpec{Hedge: mode}}
	primary, err := agent.harness.turnModelEntry(context.Background(), testAlternatePrimary)
	if err != nil {
		t.Fatal(err)
	}
	return agent.turnRoute(t.Context(), testInferRequest(testAlternatePrimary, ""), primary)
}

// Cancel the unanswered primary once the alternate emits content.
func TestHarnessHedgeFirstAnswer(t *testing.T) {
	world := newTestAlternateWorld(t)
	route := testHedgeRoute(t, world, HarnessHedgeAuto)
	detach := route.agent.harness.ui.AttachPerson(route.agent.run.Id())
	defer detach()
	canceled := make(chan struct{})
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		if call.Name == testAlternatePrimary {
			emit(&InferEvent{Kind: InferEventStart})
			<-ctx.Done()
			close(canceled)
			return ctx.Err()
		}
		return testInferAnswer("alternate")(ctx, call, emit)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	winner, event, err := route.choose(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer winner.cancel()
	if !winner.hedge || winner.selection.Name != testAlternateOther || event.Text != "alternate" {
		t.Fatalf("winner %v, event %#v", winner.selection.Name, event)
	}
	testInferDrain(t, winner.events)
	select {
	case <-canceled:
	case <-ctx.Done():
		t.Fatal("loser was not canceled")
	}
	if route.agent.harness.clock.(*testHedgeClock).delay != 2*time.Second || world.dispatched() != 2 || route.agent.meter.hedges != 1 {
		t.Fatal("expected one hedge at 2 seconds")
	}
}

// A capacity move must preserve the logical request hash.
func TestHarnessHedgeCapacityMove(t *testing.T) {
	world := newTestAlternateWorld(t)
	route := testHedgeRoute(t, world, HarnessHedgeOff)
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		if call.Name == testAlternatePrimary {
			return newInferError(InferErrorCapacity, "rate limited")
		}
		return testInferAnswer("moved")(ctx, call, emit)
	}
	winner, event, err := route.choose(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer winner.cancel()
	if winner.hedge || winner.selection.Name != testAlternateOther || event.Text != "moved" || world.dispatched() != 2 {
		t.Fatal("capacity did not move to approved provider")
	}
	testInferDrain(t, winner.events)
	calls := world.direct.called()
	first, err := SessionRequestSha256Of(calls[0].Request)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SessionRequestSha256Of(calls[1].Request)
	if err != nil || first != second {
		t.Fatal("logical request changed")
	}
}

// Hold the alternate's settings read until the winning stream cancels it.
type testHedgeWaitingKey struct {
	start chan struct{}
	done  chan struct{}
}

// Hold the settings read until the pending dispatch is canceled.
func (self *testHedgeWaitingKey) ModelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	close(self.start)
	<-ctx.Done()
	close(self.done)
	return nil, ctx.Err()
}

// A delayed alternate grant cannot stall a working primary.
func TestHarnessHedgeAdmissionLeavesFirstStreamLive(t *testing.T) {
	world := newTestAlternateWorld(t)
	route := testHedgeRoute(t, world, HarnessHedgeOn)
	key := &testHedgeWaitingKey{start: make(chan struct{}), done: make(chan struct{})}
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		select {
		case <-key.start:
			return testInferAnswer("first")(ctx, call, emit)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	primary, err := route.open(ctx, route.primary, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	world.router.checker.(*inferSourceChecker).sources.ModelsKey = key
	winner, first, err := route.race(ctx, primary)
	if err != nil {
		t.Fatal(err)
	}
	defer winner.cancel()
	if winner != primary || first.Text != "first" {
		t.Fatal("admission held up the primary")
	}
	testInferDrain(t, winner.events)
	select {
	case <-key.done:
	case <-ctx.Done():
		t.Fatal("the losing settings read did not cancel")
	}
}

// Provider pauses and stops must not be described as an outage.
func TestHarnessHedgeNotice(t *testing.T) {
	if notice := (&harnessTurnRoute{}).moveNotice(true, "one", "one"); notice != "A second verified instance at one answered" {
		t.Fatalf("same seller hedge %s", notice)
	}

	if notice := (&harnessTurnRoute{}).moveNotice(false, "saygm", "engy"); notice != "SayGM answered: engy was busy" {
		t.Fatalf("a refused call's move %s", notice)
	}
	for _, kind := range []string{"stopped", "paused"} {
		route := &harnessTurnRoute{moveReason: "provider_" + kind}
		if route.moveNotice(false, "two", "one") != "two answered: one was "+kind {
			t.Fatalf("missing provider %s", kind)
		}
		if route.moveNotice(true, "two", "one") != "two answered instead of one" {
			t.Fatal("a hedge showed the wrong cause")
		}
	}
}
