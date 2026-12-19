//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The direct candidate contains only the fixed head, no transcript.
// A changed quote, redacted prefix or setting invalidates a paid read.
func TestHarnessCachePauseHead(t *testing.T) {
	clock := newHarnessTestClock()
	router := &inferRouter{fanout: newInferCacheFanout(nil, clock), cacheLonger: func(context.Context) string { return HarnessCacheLongerAuto }}
	run, agent := NewId(), NewId()
	call := testInferCacheFanoutCall(run, 6000, "private-input")
	call.Policy = &ComputePolicy{Version: 1, NotAfterMs: clock.Now().Add(time.Hour).UnixMilli()}
	call.Request.Model = call.Name
	call.Request.cacheTaskType = "code"
	call.Request.RunId, call.Request.AgentId = &run, &agent
	call.Entry.Remote.InputNanoUsdPerMillion = 100
	call.Entry.Remote.CachedInputNanoUsdPerMillion = 10
	call.Entry.Remote.Cache = &InferRemoteCache{ReadRenews: true, Lifetimes: []*InferRemoteCacheLifetime{{Seconds: 300, WriteNanoUsdPerMillion: 125}}}
	if router.fanout.candidate(call) != nil {
		t.Fatal("unmeasured TEE renewal")
	}
	call.Entry.Kind = InferCatalogKindDirect
	head := router.fanout.candidate(call)
	if head == nil || len(head.request.Messages) != 2 || head.request.Messages[1].Text() != "." {
		t.Fatal("renewal retained a transcript or lost its prefix")
	}
	head.start = clock.Now()
	head.expires = head.start.Add(head.quote.short)
	next := *call
	read := head.request
	read.cachePing = head
	next.Request = &read
	expired := *head
	expired.expires = clock.Now()
	read.cachePing = &expired
	if expired.admitted(t.Context(), router, &next) {
		t.Fatal("admitted an expired renewal")
	}
	read.cachePing = head
	if !head.admitted(t.Context(), router, &next) {
		t.Fatal("same admitted head lost")
	}
	// A final approval that takes the rest of the lifetime must
	// refuse before the provider is contacted.
	router.settings = DefaultInferSettings()
	router.background = newInferBackground(router.settings, clock)
	next.recheckRemoteAdmission = &inferRemoteAdmission{check: func(context.Context) *InferError {
		clock.Advance(5 * time.Minute)
		return nil
	}}
	stream, err := router.dispatch(t.Context(), &next, func(context.Context, *InferCall, InferEmit) error {
		t.Error("contacted a provider after expiry")
		return nil
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	failed := false
	for event := range stream {
		if event.Kind == InferEventError {
			failed = true
		}
	}
	if !failed {
		t.Fatal("late permission was not refused")
	}
	head.expires = clock.Now().Add(head.quote.short)
	head.start = clock.Now()
	next.Entry.Remote.CachedInputNanoUsdPerMillion = 45
	if head.admitted(t.Context(), router, &next) {
		t.Fatal("changed price")
	}
	next.Entry.Remote.CachedInputNanoUsdPerMillion = 10
	read.Messages[0].Parts[0].Text = "new hidden marker"
	if head.admitted(t.Context(), router, &next) {
		t.Fatal("changed prefix")
	}
	read.Messages[0].Parts[0].Text = strings.Repeat("head", 6000)
	router.cacheLonger = func(context.Context) string { return HarnessCacheLongerOff }
	if head.admitted(t.Context(), router, &next) {
		t.Fatal("renewed while off")
	}
	if got := head.chances(clock.Now().Add(5*time.Minute), []time.Duration{time.Minute, 6 * time.Minute, 9 * time.Minute, 12 * time.Minute}); got.uses != 2 || got.observations != 3 {
		t.Fatalf("conditional wait history %+v", got)
	}
}

// A real native router with one synthetic provider and a controlled
// clock. Its discarded output cannot advance the conversation. An
// actual read is billed once, and the meter keeps the original turn count.
func TestHarnessCachePausePayment(t *testing.T) {
	world := newTestAlternateWorld(t)
	clock := newHarnessTestClock()
	clock.now = world.policy.now
	world.router.fanout = newInferCacheFanout(nil, clock)
	world.router.cacheLonger = func(context.Context) string { return HarnessCacheLongerAuto }
	world.policy.policy.Cache = &ComputePolicyCache{Priors: []ComputePolicyCachePrior{{TaskType: "code", Observations: 10, WaitReturns: 9}}}
	for _, entry := range world.router.remoteCatalog.(*testInferRemoteCatalog).entries {
		if entry.Kind == InferCatalogKindDirect && entry.Provider == "engy" {
			entry.Remote.InputNanoUsdPerMillion = 100
			entry.Remote.CachedInputNanoUsdPerMillion = 10
			entry.Remote.Cache = &InferRemoteCache{Mode: InferCacheModeAutomatic, ReadRenews: true, Lifetimes: []*InferRemoteCacheLifetime{{Seconds: 300, WriteNanoUsdPerMillion: 125}}}
		}
	}
	route := testHedgeRoute(t, world, HarnessHedgeOff)
	agent := route.agent
	agent.running = true
	agent.model = route.primary.Name
	harness := agent.harness
	harness.clock = clock
	harness.stamper = newHarnessEventStamper()
	harness.subscribers = newHarnessSubscribers(harness.settings, harness.log)
	harness.agents = map[Id]*harnessAgent{agent.id: agent}
	agent.subscribers = newHarnessSubscribers(harness.settings, harness.log)
	runId := agent.run.Id()
	candidate := testInferCacheFanoutCall(runId, 6000, "must stay private")
	candidate.Entry = route.primary.Entry
	candidate.Name = agent.model
	candidate.Effort = route.primary.Effort
	candidate.Policy = world.policy.policy
	candidate.Request.Model = agent.model
	candidate.Request.RunId = &runId
	candidate.Request.AgentId = &agent.id
	candidate.Request.cacheTaskType = "code"
	head := world.router.fanout.candidate(candidate)
	if head == nil {
		t.Fatal("direct head unavailable")
	}
	head.start = clock.Now()
	agent.keepCacheHead(head, &InferUsage{InputTokens: 9000, CacheWriteTokens: 6000})
	paid := make(chan uint64, 1)
	harness.observer = func(id Id, event *HarnessEvent) {
		if event.Type == HarnessEventUsage {
			paid <- agent.runCharge()
		}
	}
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		request := call.Request
		if request.MaxOutput != 1 || request.ToolChoice != "none" || len(request.Messages) != 2 || request.Messages[1].Text() != "." {
			t.Error("sent a transcript on a renewal")
		}
		emit(&InferEvent{Kind: InferEventStart})
		emit(&InferEvent{Kind: InferEventText, Text: "discard"})
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 6001, CachedTokens: 6000, OutputTokens: 1, ChargeNanoUsd: 15}})
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- harness.Wait(ctx, &HarnessWait{RunId: runId, AgentId: agent.id, Row: "K-18", Holds: HarnessWaitHoldsAgent, Cause: HarnessWaitPerson, On: "fixture answer"}, ready, nil)
	}()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(270 * time.Second)
	select {
	case charge := <-paid:
		if charge != 15 {
			t.Fatalf("charge %d", charge)
		}
	case err := <-done:
		t.Fatalf("early wait end %v", err)
	case <-ctx.Done():
		t.Fatalf("no renewal receipt, attempts %d", world.dispatched())
	}
	close(ready)
	if err := <-done; err != nil || clock.TimerCount() != 0 || agent.meter.turns != 0 || world.dispatched() != 1 {
		t.Fatalf("wait %v timers %d turns %d attempts %d", err, clock.TimerCount(), agent.meter.turns, world.dispatched())
	}
}
