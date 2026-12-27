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

// A real native router with one synthetic provider and a controlled clock, and an agent whose run holds a head its
// provider reported written.
type testHarnessCachePause struct {
	world   *testInferCheckWorld
	clock   *harnessTestClock
	harness *Harness
	agent   *harnessAgent
	runId   Id
	// The run's charge after each renewal.
	paid chan uint64
}

// A router that may keep cached prompts for longer, on the test's clock, over the world's alternates.
func newTestHarnessCachePause(t *testing.T) *testHarnessCachePause {
	t.Helper()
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
	return &testHarnessCachePause{world: world, clock: clock, harness: harness, agent: agent, runId: runId, paid: paid}
}

// The renewal's discarded output cannot advance the conversation. An
// actual read is billed once, and the meter keeps the original turn count.
func TestHarnessCachePausePayment(t *testing.T) {
	fixture := newTestHarnessCachePause(t)
	world, clock, harness, agent, runId, paid := fixture.world, fixture.clock, fixture.harness, fixture.agent, fixture.runId, fixture.paid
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

// A read such as job_wait starts while the answer that asks for it still comes, before the run holds that answer's head.
// The wait renews the head once the answer has ended, timed from its request. An answer that leaves no head renews
// nothing, and the wait ends as it would have.
func TestHarnessCachePauseEarlyWait(t *testing.T) {
	for _, kept := range []bool{true, false} {
		fixture := newTestHarnessCachePause(t)
		clock, harness, agent := fixture.clock, fixture.harness, fixture.agent
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		agent.stateLock.Lock()
		head := agent.warmHead
		agent.clearCacheHeadWithLock()
		agent.stateLock.Unlock()
		answered := agent.openAnswer()
		finish := harness.renewWhileWaiting(ctx, &HarnessWait{RunId: fixture.runId, AgentId: agent.id, Row: "K-24", Holds: HarnessWaitHoldsAgent,
			Cause: HarnessWaitJob, On: "requested jobs", Deadline: clock.Now().Add(30 * time.Minute)})
		if finish == nil {
			t.Fatal("the wait gave up on the head its answer was still to leave")
		}
		clock.Advance(time.Minute)
		want := 0
		if kept {
			want = 1
			agent.keepCacheHead(head, &InferUsage{InputTokens: 9000, CacheWriteTokens: 6000})
		}
		answered()
		if kept {
			if err := clock.AwaitTimers(ctx, 1); err != nil {
				t.Fatalf("no renewal was timed for the head the answer left: %v", err)
			}
			clock.Advance(210 * time.Second)
			select {
			case charge := <-fixture.paid:
				if charge != 15 {
					t.Fatalf("the renewal charged %d", charge)
				}
			case <-ctx.Done():
				t.Fatal("the head was not renewed 270 seconds after its request")
			}
		}
		clock.Advance(time.Minute)
		finish(true)
		if gaps := agent.cacheWaits[HarnessWaitJob]; len(gaps) != want || kept && gaps[0] != 330*time.Second || fixture.world.dispatched() != want || clock.TimerCount() != 0 {
			t.Fatalf("kept %t: the wait was kept as %v after %d renewals, with %d timers left", kept, gaps, fixture.world.dispatched(), clock.TimerCount())
		}
	}
}

// A call parks while its run goes on, and its approval's wait begins as the run's last answer still comes. It takes no
// head, so the run's end finds that answer's head unused and keeps it renewed until the person decides. The same
// approval's wait where the call cannot park holds the agent, and renews the head itself.
func TestHarnessCacheParkedWaitLeavesHead(t *testing.T) {
	for _, parked := range []bool{true, false} {
		fixture := newTestHarnessCachePause(t)
		clock, harness, agent := fixture.clock, fixture.harness, fixture.agent
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		agent.lifeCtx = ctx
		agent.lastStopReason = HarnessStopEnded
		agent.stateLock.Lock()
		head := agent.warmHead
		agent.clearCacheHeadWithLock()
		agent.stateLock.Unlock()
		answered := agent.openAnswer()
		waitCtx := ctx
		if parked {
			waitCtx = context.WithValue(ctx, harnessParkedDeadlineKey{}, true)
		}
		finish := harness.renewWhileWaiting(waitCtx, &HarnessWait{RunId: fixture.runId, AgentId: agent.id, Row: "K-57", Holds: HarnessWaitHoldsCall,
			Cause: HarnessWaitApproval, On: "your approval"})
		if (finish == nil) != parked {
			t.Fatalf("parked %t: the wait renews the run's head %t", parked, finish != nil)
		}
		agent.keepCacheHead(head, &InferUsage{InputTokens: 9000, CacheWriteTokens: 6000})
		answered()
		if !parked {
			if err := clock.AwaitTimers(ctx, 1); err != nil {
				t.Fatalf("an approval that holds the agent timed no renewal: %v", err)
			}
			finish(true)
			continue
		}
		agent.stateLock.Lock()
		kept := agent.keepParkedHeadWithLock(true)
		agent.stateLock.Unlock()
		if kept != head {
			t.Fatal("the run ended with its call parked, and its head was dropped")
		}
		kept.cancel()
	}
}

// The safety classifier decides in seconds and the person's own wait may follow it. It leaves the run's head to that
// wait and counts as no gap of the person's, which K-28 to K-59 are timed by (D-CACHE-13).
func TestHarnessCacheClassifierLeavesHead(t *testing.T) {
	fixture := newTestHarnessCachePause(t)
	harness, agent := fixture.harness, fixture.agent
	agent.stateLock.Lock()
	head := agent.warmHead
	agent.stateLock.Unlock()
	if head == nil {
		t.Fatal("the fixture's agent holds no head")
	}
	wait := safetyDecisionWait(fixture.clock, 20*time.Second)
	wait.RunId, wait.AgentId = fixture.runId, agent.id
	if finish := harness.renewWhileWaiting(t.Context(), wait); finish != nil {
		finish(true)
		t.Fatal("the classifier's wait took the run's head")
	}
	agent.stateLock.Lock()
	used, gaps := head.used, len(agent.cacheWaits[HarnessWaitApproval])
	agent.stateLock.Unlock()
	if used || gaps != 0 {
		t.Fatalf("the head is used %t after the classifier's wait, with %d gaps of the person's", used, gaps)
	}
}

// A run ends with its call parked for the person (Q-PAR-8), and their decision resumes it on the same head. The head is
// renewed while the call waits, as an approval that holds the agent is, and the run's next call ends the series and
// keeps the wait's length. A run with nothing parked keeps no head.
func TestHarnessCacheParkedApproval(t *testing.T) {
	for _, parked := range []bool{true, false} {
		fixture := newTestHarnessCachePause(t)
		clock, harness, agent := fixture.clock, fixture.harness, fixture.agent
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		agent.lifeCtx = ctx
		agent.lastStopReason = HarnessStopEnded
		harness.parked = newHarnessParkedCalls(harness)
		entry := &harnessParkedCall{agent: agent, view: HarnessParkedCall{Id: NewId(), RunId: fixture.runId, AgentId: agent.id,
			Row: "K-57", ApprovalId: NewId()}}
		if parked {
			harness.parked.agents[agent.id] = map[Id]*harnessParkedCall{entry.view.Id: entry}
		}
		cause, until := agent.settledWait()
		agent.stateLock.Lock()
		head := agent.keepParkedHeadWithLock(cause != "")
		agent.running = false
		agent.stateLock.Unlock()
		if (cause == HarnessWaitApproval) != parked || !until.IsZero() || (head != nil) != parked || (agent.warmHead != nil) != parked {
			t.Fatalf("parked %t left a head kept %t", parked, head != nil)
		}
		if !parked {
			continue
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			harness.renewWhileParked(agent, head, cause, until)
		}()
		if err := clock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal(err)
		}
		clock.Advance(270 * time.Second)
		select {
		case charge := <-fixture.paid:
			if charge != 15 {
				t.Fatalf("the renewal charged %d", charge)
			}
		case <-ctx.Done():
			t.Fatal("the parked approval's head was not renewed")
		}
		if err := clock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal(err)
		}
		// the person decides, and the run's next call takes the head's place
		harness.parked.forget(entry)
		clock.Advance(30 * time.Second)
		agent.stateLock.Lock()
		agent.clearCacheHeadWithLock()
		agent.stateLock.Unlock()
		<-done
		if gaps := agent.cacheWaits[HarnessWaitApproval]; len(gaps) != 1 || gaps[0] != 5*time.Minute {
			t.Fatalf("the wait was kept as %v", gaps)
		}
		if clock.TimerCount() != 0 || fixture.world.dispatched() != 1 {
			t.Fatalf("%d timers and %d calls after the decision", clock.TimerCount(), fixture.world.dispatched())
		}
	}
}

// A job's length is known where the step it belongs to says it. The head is then read at even steps to the job's end, as
// few times as keep it, without any odds, and not at all where writing it again costs less. The agent's own time for the
// wait bounds it. That holds for a wait that holds the agent and for a run that ended its turn with the job running.
func TestHarnessCacheKnownJob(t *testing.T) {
	for _, test := range []struct {
		name     string
		minutes  int
		percent  int
		timeout  time.Duration
		renewals int
		every    time.Duration
	}{
		{name: "waiting", minutes: 25, timeout: 30 * time.Minute, renewals: 5, every: 250 * time.Second},
		{name: "corrected", minutes: 20, percent: 125, timeout: 30 * time.Minute, renewals: 5, every: 250 * time.Second},
		{name: "bounded", minutes: 180, timeout: 10 * time.Minute, renewals: 2, every: 200 * time.Second},
		{name: "settled", minutes: 25, renewals: 5, every: 250 * time.Second},
		{name: "settled for hours", minutes: 180},
	} {
		t.Log(test.name)
		fixture := newTestHarnessCachePause(t)
		clock, harness, agent := fixture.clock, fixture.harness, fixture.agent
		// no odds: only the job's own length can buy a renewal
		fixture.world.policy.policy.Cache = nil
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		agent.lifeCtx, agent.lastStopReason = ctx, HarnessStopEnded
		agent.controls.DeadlineEstimatePercent = test.percent
		harness.parked = newHarnessParkedCalls(harness)
		step := AgentWorkStep{Id: "build", Title: "Build the programme", State: AgentWorkDoing, Estimate: test.minutes}
		agent.run.work.current = &agentWorkGoal{goal: "Build", steps: []agentWorkStepState{{step: step}}}
		agent.deadline.started = map[string]harnessDurationSample{step.Id: {Key: agent.durationKey(step), Step: step.Id, Estimate: step.Estimate, Start: clock.Now()}}
		job := &harnessJob{id: "job", agent: agent}
		agent.jobs.idJobs = map[string]*harnessJob{job.id: job}

		finish := func() {}
		if test.timeout != 0 {
			resumed := harness.renewWhileWaiting(ctx, &HarnessWait{RunId: fixture.runId, AgentId: agent.id, Row: "K-24", Holds: HarnessWaitHoldsAgent,
				Cause: HarnessWaitJob, On: "requested jobs", Deadline: clock.Now().Add(test.timeout)})
			if resumed == nil {
				t.Fatal("the wait took no head")
			}
			finish = func() { resumed(true) }
		} else {
			cause, until := agent.settledWait()
			agent.stateLock.Lock()
			head := agent.keepParkedHeadWithLock(cause != "")
			agent.running = false
			agent.stateLock.Unlock()
			if cause != HarnessWaitJob || head == nil || until.Sub(clock.Now()) != time.Duration(test.minutes)*time.Minute ||
				(head.quote.pings(until.Sub(head.start)) != 0) != (test.renewals != 0) {
				t.Fatalf("the settled run waits for %q until %s with a head kept %t", cause, until, head != nil)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				harness.renewWhileParked(agent, head, cause, until)
			}()
			finish = func() {
				agent.jobs.stateLock.Lock()
				job.told = true
				agent.jobs.stateLock.Unlock()
				agent.stateLock.Lock()
				agent.clearCacheHeadWithLock()
				agent.stateLock.Unlock()
				<-done
			}
		}
		for renewal := range test.renewals {
			if err := clock.AwaitTimers(ctx, 1); err != nil {
				t.Fatalf("renewal %d was not timed: %v", renewal+1, err)
			}
			clock.Advance(test.every - time.Nanosecond)
			if sent := fixture.world.dispatched(); sent != renewal {
				t.Fatalf("%d renewals went out before the time of renewal %d", sent, renewal+1)
			}
			clock.Advance(time.Nanosecond)
			select {
			case <-fixture.paid:
			case <-ctx.Done():
				t.Fatalf("renewal %d did not go out after %s", renewal+1, test.every)
			}
		}
		clock.Advance(test.every)
		finish()
		if sent := fixture.world.dispatched(); sent != test.renewals || clock.TimerCount() != 0 {
			t.Fatalf("%d renewals went out, want %d, with %d timers left", sent, test.renewals, clock.TimerCount())
		}
		if gaps := agent.cacheWaits[HarnessWaitJob]; test.renewals != 0 && (len(gaps) != 1 || gaps[0] != time.Duration(test.renewals+1)*test.every) {
			t.Fatalf("the wait was kept as %v", gaps)
		}
	}
}

// Nothing says how long a job takes where the agent has no step under way, or several, where the step names no estimate,
// and once the step has run past it.
func TestHarnessStepDue(t *testing.T) {
	fixture := newTestHarnessCachePause(t)
	agent, start := fixture.agent, fixture.clock.Now()
	step := func(id string, state AgentWorkState, launch *AgentWorkLaunch) agentWorkStepState {
		return agentWorkStepState{step: AgentWorkStep{Id: id, Title: "Build " + id, State: state, Estimate: 25, Agent: launch}}
	}
	sample := harnessDurationSample{Estimate: 25, Start: start}
	for _, test := range []struct {
		name    string
		steps   []agentWorkStepState
		started []string
		after   time.Duration
		due     time.Duration
	}{
		{name: "no plan"},
		{name: "one step", steps: []agentWorkStepState{step("a", AgentWorkDoing, nil), step("b", AgentWorkTodo, nil)}, started: []string{"a"}, due: 25 * time.Minute},
		{name: "beside a child's", steps: []agentWorkStepState{step("a", AgentWorkDoing, nil), step("b", AgentWorkDoing, &AgentWorkLaunch{})}, started: []string{"a", "b"}, due: 25 * time.Minute},
		{name: "two steps", steps: []agentWorkStepState{step("a", AgentWorkDoing, nil), step("b", AgentWorkDoing, nil)}, started: []string{"a", "b"}},
		{name: "no estimate", steps: []agentWorkStepState{step("a", AgentWorkDoing, nil)}},
		{name: "past it", steps: []agentWorkStepState{step("a", AgentWorkDoing, nil)}, started: []string{"a"}, after: 25 * time.Minute},
	} {
		agent.run.work.current, agent.deadline.started = nil, map[string]harnessDurationSample{}
		if test.steps != nil {
			agent.run.work.current = &agentWorkGoal{goal: "Build", steps: test.steps}
		}
		for _, id := range test.started {
			agent.deadline.started[id] = sample
		}
		want := time.Time{}
		if test.due != 0 {
			want = start.Add(test.due)
		}
		if due := agent.stepDue(start.Add(test.after)); !due.Equal(want) {
			t.Errorf("%s: due %s, want %s", test.name, due, want)
		}
	}
}
