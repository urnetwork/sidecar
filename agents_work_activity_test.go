//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAgentWorkActivityMeasuresOverlappingInvocationsAndWaits(t *testing.T) {
	clock := newHarnessTestClock()
	var activity agentWorkActivity
	entryId, helperId := NewId(), NewId()
	activity.setRunning(entryId, true)
	read := func(agentId Id, busy AgentState, label string, own, all time.Duration, needs int) AgentWorkMember {
		t.Helper()
		member, working, total := activity.member(agentId, clock.Now())
		if member.Busy != busy || member.Activity != label || working != own || total != all || len(member.Attention) != needs {
			t.Fatalf("state %+v (%v individual, %v run), want %v, %q (%v individual, %v run, %d needs)", member, working, total,
				busy, label, own, all, needs)
		}
		return member
	}

	read(entryId, AgentStateWaiting, "", 0, 0, 0)
	clock.Advance(10 * time.Minute)
	model := activity.begin(entryId, clock, "model", false, nil)
	clock.Advance(20 * time.Second)
	read(entryId, AgentStateWorking, "model", 20*time.Second, 20*time.Second, 0)
	model.finish()

	waitTool := activity.begin(entryId, clock, "waiting for another agent", true, nil)
	clock.Advance(20 * time.Minute)
	read(entryId, AgentStateWaiting, "waiting for another agent", 20*time.Second, 20*time.Second, 0)

	readTool := activity.begin(entryId, clock, "reading", false, nil)
	writeTool := activity.begin(entryId, clock, "writing", false, nil)
	helper := activity.begin(helperId, clock, "helper", false, nil)
	clock.Advance(10 * time.Second)
	resolved := writeTool.wait("waiting for approval", &AgentWorkAttention{Kind: AgentWorkAttentionApproval, Id: "approval"}, entryId)
	clock.Advance(10 * time.Second)
	member := read(entryId, AgentStateWorking, "reading", 40*time.Second, 40*time.Second, 1)
	if !member.Attention[0].At.Equal(clock.Now().Add(-10 * time.Second)) {
		t.Fatalf("approval age: %+v", member.Attention)
	}
	readTool.finish()
	clock.Advance(10 * time.Second)
	read(entryId, AgentStateWaiting, "waiting for approval", 40*time.Second, 50*time.Second, 1)
	helper.finish()
	clock.Advance(30 * time.Minute)
	read(entryId, AgentStateWaiting, "waiting for approval", 40*time.Second, 50*time.Second, 1)

	resolved()
	resolved()
	clock.Advance(10 * time.Second)
	writeTool.finish()
	writeTool.finish()
	waitTool.finish()
	activity.setRunning(entryId, false)
	read(entryId, AgentStateIdle, "", 50*time.Second, time.Minute, 0)
	activity.setQueued(entryId, true)
	read(entryId, AgentStateWaiting, "", 50*time.Second, time.Minute, 0)
	activity.setQueued(entryId, false)
	clock.Advance(time.Minute)
	member = read(entryId, AgentStateIdle, "", 50*time.Second, time.Minute, 0)
	if !member.LastActive.Equal(clock.Now().Add(-time.Minute)) {
		t.Fatalf("idle last active: %v", member.LastActive)
	}
}

func TestAgentWorkActivityCancelDoesNotRestartMeasurement(t *testing.T) {
	clock := newHarnessTestClock()
	var activity agentWorkActivity
	agentId := NewId()
	tool := activity.begin(agentId, clock, "tool", false, nil)
	clock.Advance(time.Second)
	answer := tool.wait("waiting for the person", &AgentWorkAttention{Kind: AgentWorkAttentionQuestion, Id: "input"}, agentId)
	other := tool.wait("waiting to retry", nil, agentId)
	tool.finish()
	answer()
	other()
	clock.Advance(time.Minute)
	member, own, total := activity.member(agentId, clock.Now())
	if member.Busy != AgentStateIdle || len(member.Attention) != 0 || own != time.Second || total != time.Second {
		t.Fatalf("cancelled invocation leaked a wait or work: %+v, %v, %v", member, own, total)
	}
}

func TestAgentWorkRunProjectionUsesTheEntryAndBusiestReachableAgent(t *testing.T) {
	runId, otherRunId, helperRunId := NewId(), NewId(), NewId()
	entryId, helperId, offlineId, otherId := NewId(), NewId(), NewId(), NewId()
	onlineDeviceId, offlineDeviceId := NewId(), NewId()
	now := newHarnessTestClock().Now()
	approval := AgentWorkAttention{Kind: AgentWorkAttentionApproval, Id: "approval", At: now}
	question := AgentWorkAttention{Kind: AgentWorkAttentionQuestion, Id: "question", At: now.Add(-time.Minute)}
	paused := AgentWorkAttention{Kind: AgentWorkAttentionPausedSchedule, Id: "schedule", At: now.Add(time.Minute)}
	entryGuess := int64(600)
	entryProgress := AgentWorkProgress{Kind: AgentWorkProgressSteps, Goal: "entry", TimeLeftS: &entryGuess}
	helperProgress := AgentWorkProgress{Kind: AgentWorkProgressSteps, Goal: "helper"}
	members := []AgentWorkMember{
		{AgentId: entryId, RunId: runId, ScopeRunId: runId, DeviceId: onlineDeviceId, Reachable: true,
			Busy: AgentStateBlocked, Activity: "approval", LastActive: now, Attention: []AgentWorkAttention{approval}, Progress: &entryProgress},
		{AgentId: helperId, RunId: helperRunId, ScopeRunId: runId, DeviceId: onlineDeviceId, Reachable: true,
			Busy: AgentStateWorking, Activity: "running go test", LastActive: now, Attention: []AgentWorkAttention{approval}, Progress: &helperProgress},
		{AgentId: offlineId, RunId: NewId(), ScopeRunId: runId, DeviceId: offlineDeviceId,
			Busy: AgentStateWorking, LastActive: now.Add(-time.Hour), Attention: []AgentWorkAttention{question}},
		{AgentId: otherId, RunId: otherRunId, ScopeRunId: otherRunId, Reachable: true,
			Busy: AgentStateWorking, LastActive: now.Add(2 * time.Minute), Progress: &helperProgress},
	}
	projection := ProjectAgentWorkRun(runId, entryId, members, []AgentWorkAttention{paused})
	if projection.Busy != AgentStateWorking || projection.Activity != "running go test" || projection.DevicesOffline != 1 ||
		projection.OfflineDevices[0] != offlineDeviceId || projection.NeedsYou != 3 || projection.Oldest == nil ||
		*projection.Oldest != question || projection.Progress.Goal != "entry" || projection.Progress.TimeLeftS != nil ||
		!projection.LastActive.Equal(now) || entryProgress.TimeLeftS == nil {
		t.Fatalf("run projection: %+v", projection)
	}
	members[1].Reachable = false
	projection = ProjectAgentWorkRun(runId, entryId, members, nil)
	if projection.Busy != AgentStateWaiting || projection.DevicesOffline != 1 {
		t.Fatalf("a stale working status hid a reachable waiting agent: %+v", projection)
	}
	members[0].Reachable = false
	projection = ProjectAgentWorkRun(runId, entryId, members, nil)
	if projection.Busy != AgentStateOffline || projection.DevicesOffline != 2 || projection.Progress.Goal != "entry" {
		t.Fatalf("offline view lost the entry fallback or counted a reachable agent: %+v", projection)
	}
}

func TestAgentWorkRunProjectionUsesHookStatusForExternalAgents(t *testing.T) {
	runId, agentId := NewId(), NewId()
	progress := AgentWorkProgress{Kind: AgentWorkProgressCount, Goal: "agent supplied"}
	member := AgentWorkMember{AgentId: agentId, RunId: runId, ScopeRunId: runId, Reachable: true, External: true,
		Running: true, Busy: AgentStateWorking, Activity: "running a tool", Progress: &progress}
	projection := ProjectAgentWorkRun(runId, agentId, []AgentWorkMember{member}, nil)
	if projection.Busy != AgentStateWorking || projection.Progress.Kind != AgentWorkProgressNone ||
		projection.Progress.Goal != "" || projection.Progress.Open != 1 || projection.Progress.Fraction != nil {
		t.Fatalf("external hook status: %+v", projection)
	}
}

// Lets the request reach the router while keeping admission under the test's control.
type testObservedWorkRouter struct {
	*harnessScriptedRouter
	admission chan struct{}
	stream    chan *InferEvent
}

func (self *testObservedWorkRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	close(self.admission)
	return self.stream, nil
}

func TestHarnessMeasuredWorkStartsAtAdmittedInference(t *testing.T) {
	started := make(chan struct{}, 1)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
		if event.Type == HarnessEventMessageStart && event.Message() != nil && event.Message().Role() == HarnessPiRoleAssistant {
			started <- struct{}{}
		}
	}})
	router := &testObservedWorkRouter{harnessScriptedRouter: world.router, admission: make(chan struct{}), stream: make(chan *InferEvent, 4)}
	closeStream := sync.OnceFunc(func() { close(router.stream) })
	t.Cleanup(closeStream)
	world.harness.router = router
	agent := world.agent(t, nil).(*harnessAgent)
	if err := agent.Prompt(t.Context(), "Check the status", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-router.admission:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	world.clock.Advance(20 * time.Minute)
	view, err := world.harness.WorkActivity(agent.id, agent.run.Id())
	if err != nil || view.Busy != AgentStateWaiting || !view.LastActive.IsZero() {
		t.Fatalf("queued inference: %+v, %v", view, err)
	}
	router.stream <- &InferEvent{Kind: InferEventStart}
	select {
	case <-started:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if view, err = world.harness.WorkActivity(agent.id, agent.run.Id()); err != nil || view.Busy != AgentStateWorking {
		t.Fatalf("admitted inference: %+v, %v", view, err)
	}

	world.clock.Advance(40 * time.Second)
	router.stream <- &InferEvent{Kind: InferEventText, Text: "Checked."}
	router.stream <- &InferEvent{Kind: InferEventEnd}
	closeStream()
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	member, own, shared := agent.workMember(world.clock.Now())
	if member.Busy != AgentStateIdle || !member.LastActive.Equal(world.clock.Now()) || own != 40*time.Second || shared != own {
		t.Fatalf("settled inference: %+v, individual %v, run %v", member, own, shared)
	}
	if _, err := world.harness.WorkActivity(agent.id, NewId()); !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Fatalf("an unrelated run selected another agent's activity: %v", err)
	}
}

// Force a gap before Start. The provider can emit only after the real wait
// opens, so a prebuffered fast path cannot hide a late wait closure.
func TestHarnessMeasuredWorkClosesWaitBeforeTerminal(t *testing.T) {
	for _, outcome := range []InferEventKind{InferEventEnd, InferEventError} {
		testHarnessMeasuredTerminal(t, outcome)
	}
}

// Verify both the synchronous terminal callback and the recorded wait interval.
func testHarnessMeasuredTerminal(t *testing.T, outcome InferEventKind) {
	t.Helper()
	start := &InferEvent{Kind: InferEventStart}
	end := &InferEvent{Kind: outcome}
	if outcome == InferEventError {
		end.Error = newInferError(InferErrorModelRefused, "fixture refusal")
	}
	events := make(chan *InferEvent, 2)
	release := sync.OnceFunc(func() {
		events <- start
		events <- end
		close(events)
	})
	var waits []*HarnessWaitRecord
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
		if wait := event.Wait(); wait != nil && wait.Row == "K-6" {
			waits = append(waits, wait)
			if wait.Phase == HarnessWaitPhaseStart && len(waits) == 1 {
				release()
			}
		}
	}})
	agent := world.agent(t, nil).(*harnessAgent)
	var received []*InferEvent
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	// Unblock the router even if the expected wait event never arrives.
	stop := context.AfterFunc(ctx, release)
	defer stop()
	agent.relayInferenceWork(ctx, events, "checking the answer", "K-6", func(event *InferEvent) {
		received = append(received, event)
		member, own, total := agent.workMember(world.clock.Now())
		switch event {
		case start:
			if member.Busy != AgentStateWorking || member.RunningCount != 1 || len(member.Waits) != 1 || member.Waits[0].Row != "K-6" {
				t.Errorf("%s stream did not begin with one registered wait and one working interval", outcome)
			}
			world.clock.Advance(2 * time.Second)
		case end:
			if member.Busy != AgentStateIdle || member.RunningCount != 0 || len(member.Waits) != 0 || own != 2*time.Second || total != own {
				t.Errorf("%s callback saw %s, %d active, %d waits, work %v/%v", outcome, member.Busy, member.RunningCount, len(member.Waits), own, total)
			}
		}
	})
	if ctx.Err() != nil {
		t.Fatalf("%s stream never opened its wait: %v", outcome, ctx.Err())
	}
	if len(received) != 2 || received[0] != start || received[1] != end {
		t.Fatalf("%s stream reordered or lost a provider event", outcome)
	}
	if len(waits) != 2 || waits[0].Phase != HarnessWaitPhaseStart || waits[1].Phase != HarnessWaitPhaseEnd ||
		waits[0].Id != waits[1].Id || waits[1].Ended != HarnessWaitDone || waits[1].DurationMs != 2000 {
		t.Fatalf("%s stream did not balance its two-second provider wait", outcome)
	}
}

// A call on this device's own model says that the model loads, from when its engine says so to the answer's start, and
// also ends that where no answer starts.
func TestHarnessWorkSaysThatTheModelLoads(t *testing.T) {
	failed := newInferError(InferErrorEngineFailed, "fixture failure")
	for name, call := range map[string]*harnessScriptedCall{
		"answers":       harnessTextCall("Done."),
		"fails":         {events: []*InferEvent{{Kind: InferEventError, Error: failed}}},
		"isn't started": {refuse: failed},
	} {
		t.Log(name)
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		says := func() string {
			member, _, _ := agent.workMember(world.clock.Now())
			return member.Activity
		}
		router.inferring = func(request *InferRequest) {
			if says() != "" {
				t.Errorf("before the load the run says %q", says())
			}
			request.loading()
			// an engine may tell it twice
			request.loading()
			if says() != agentWorkModelLoad {
				t.Errorf("under the load the run says %q", says())
			}
		}
		router.script(call)
		started := false
		request := &InferRequest{Model: "local-gemma-4-e2b-off"}
		local := &InferCatalogResolution{Name: request.Model, Entry: &InferCatalogEntry{Kind: InferCatalogKindLocal}}
		err := agent.inferWithObservedWork(t.Context(), request, local, "working on a turn", "K-6", func(event *InferEvent) {
			if event.Kind == InferEventStart {
				started = true
				if says() != "working on a turn" {
					t.Errorf("at the start the run says %q", says())
				}
			}
		}, nil)
		if (err != nil) != (call.refuse != nil) || started != (name == "answers") {
			t.Fatalf("the call: %v, started %t", err, started)
		}
		if member, _, _ := agent.workMember(world.clock.Now()); member.RunningCount != 0 || request.loading != nil {
			t.Fatalf("after the call %d operations run", member.RunningCount)
		}
	}
}

// The live check stands between a run and this device's own model too: the engine is handed the request with the person's
// value masked, and its load is told through that request. A call is noted as masked only where a marker went in.
func TestHarnessWorkSaysThatTheModelLoadsUnderTheLiveCheck(t *testing.T) {
	const word = "blue-harbor-4417"
	list := newTestRedactionList(t, nil, 71)
	if _, err := list.Redact([]byte(word)); err != nil {
		t.Fatal(err)
	}
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for text, masked := range map[string]bool{"The door's word is " + word + ".": true, "The door is open.": false} {
		t.Log(text)
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, nil)
		world.harness.liveCheck = check
		agent := world.agent(t, nil).(*harnessAgent)
		router.inferring = func(sent *InferRequest) {
			if read := sent.Messages[0].Text(); strings.Contains(read, word) || strings.Contains(read, "[REDACTED:redact:") != masked {
				t.Errorf("the engine reads %q", read)
			}
			if sent.loading == nil {
				t.Error("the engine can't say that its model loads")
				return
			}
			sent.loading()
			if member, _, _ := agent.workMember(world.clock.Now()); member.Activity != agentWorkModelLoad {
				t.Errorf("under the load the run says %q", member.Activity)
			}
		}
		router.script(harnessTextCall("Done."))
		request := &InferRequest{Model: "local-gemma-4-e2b-off", Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}}}
		local := &InferCatalogResolution{Name: request.Model, Entry: &InferCatalogEntry{Kind: InferCatalogKindLocal}}
		observed := &inferDispatchedCall{}
		if err := agent.inferWithObservedWork(t.Context(), request, local, "working on a turn", "K-6", func(*InferEvent) {}, observed); err != nil {
			t.Fatal(err)
		}
		if observed.masked != masked || request.loading != nil || request.Messages[0].Text() != text {
			t.Errorf("noted as masked %t, and the run's own request reads %q", observed.masked, request.Messages[0].Text())
		}
		if member, _, _ := agent.workMember(world.clock.Now()); member.RunningCount != 0 {
			t.Errorf("after the call %d operations run", member.RunningCount)
		}
	}
}

func TestHarnessMeasuredWorkDistinguishesParallelToolsAndPersonWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	const readName, askName, queuedName = "read_test", "question_test", "queued_test"
	const readCallId = "read-call"
	log := make(chan *HarnessEvent, 64)
	holdRead, holdQueued := make(chan struct{}), make(chan struct{})
	startRead, startQueued := make(chan struct{}), make(chan struct{})
	releaseRead := sync.OnceFunc(func() { close(holdRead) })
	releaseQueued := sync.OnceFunc(func() { close(holdQueued) })

	makeTool := func(name string, tier string, started chan struct{}, release chan struct{}) *HarnessToolSpec {
		var tool HarnessTool = &harnessTestTool{name: name, tier: tier, execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			close(started)
			select {
			case <-release:
				return &HarnessToolResult{Text: "Done.", Trust: HarnessToolTrusted}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}}
		if tier == HarnessToolTierRead {
			// Only this fixture read is independent. Both writes still share the exclusive key.
			tool = &harnessLoopIndependentTool{HarnessTool: tool}
		}
		return harnessTestSpec(tool, false, HarnessProfileLocal)
	}
	ask := harnessTestSpec(&harnessTestTool{name: askName, tier: HarnessToolTierWrite,
		execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			_, err := call.Ask(ctx, &HarnessUiRequest{Method: HarnessUiConfirm, Message: "Proceed?"})
			return &HarnessToolResult{Text: "Answered.", Trust: HarnessToolTrusted}, err
		},
	}, false, HarnessProfileLocal)
	// Exercise the in-turn dialog. The parked variant is covered by the parked dialog tests.
	settings := DefaultHarnessSettings()
	settings.ParkCalls = false
	settings.JobForegroundLimit = 30 * time.Minute
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		readName:   makeTool(readName, HarnessToolTierRead, startRead, holdRead),
		askName:    ask,
		queuedName: makeTool(queuedName, HarnessToolTierWrite, startQueued, holdQueued),
	}, &HarnessArgs{Settings: settings, Observer: func(_ Id, event *HarnessEvent) { log <- event }})
	t.Cleanup(releaseRead)
	t.Cleanup(releaseQueued)
	agent := world.agent(t, nil).(*harnessAgent)
	detach := world.harness.UiBroker().AttachPerson(agent.run.Id())
	t.Cleanup(detach)
	world.router.script(harnessToolsCall([3]string{readCallId, readName, "{}"}, [3]string{"ask-call", askName, "{}"},
		[3]string{"queued-call", queuedName, "{}"}), harnessTextCall("Finished."))
	if err := agent.Prompt(ctx, "Check the queue.", nil); err != nil {
		t.Fatal(err)
	}
	await := func(match func(event *HarnessEvent) bool) *HarnessEvent {
		t.Helper()
		for {
			select {
			case event := <-log:
				if match(event) {
					return event
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	viewOf := func(busy AgentState, needs int, working time.Duration) AgentWorkActivity {
		t.Helper()
		view, err := world.harness.WorkActivity(agent.id, agent.run.Id())
		_, own, _ := agent.workMember(world.clock.Now())
		if err != nil || view.Busy != busy || view.NeedsYou != needs || own != working {
			t.Fatalf("activity %+v after %v work, want %v with %d needs and %v work: %v", view, own, busy, needs, working, err)
		}
		return view
	}

	request := await(func(event *HarnessEvent) bool { return event.Type == HarnessEventUiRequest }).UiRequest()
	select {
	case <-startRead:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if request == nil {
		t.Fatal("no question")
	}
	working := viewOf(AgentStateWorking, 1, 0)
	if working.Activity != "running "+readName || working.Oldest == nil || working.Oldest.Id != request.Id ||
		working.Oldest.Kind != AgentWorkAttentionQuestion {
		t.Fatalf("active tool and independent question: %+v", working)
	}
	world.clock.Advance(15 * time.Second)
	releaseRead()
	await(func(event *HarnessEvent) bool {
		var callId string
		return event.Type == HarnessEventToolExecutionEnd && event.Decode("toolCallId", &callId) && callId == readCallId
	})
	world.clock.Advance(20 * time.Minute)
	viewOf(AgentStateWaiting, 1, 15*time.Second)
	select {
	case <-startQueued:
		t.Fatal("the next write ran before the question completed")
	default:
	}
	yes := true
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Confirmed: &yes}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-startQueued:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	viewOf(AgentStateWorking, 0, 15*time.Second)
	world.clock.Advance(45 * time.Second)
	releaseQueued()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	viewOf(AgentStateIdle, 0, time.Minute)
}

func TestHarnessMeasuredWorkExcludesRetryAndNativeApprovalWaits(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	const toolName = "outward_test"
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	pending := make(chan struct{}, 1)
	tool := &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name: toolName, tier: HarnessToolTierOutward,
		outward: func(_ *HarnessCall, _ []byte) (*HarnessAuthorizeRequest, error) { return request, nil },
	}}
	// Measure the approval while it holds the current turn, including its cancellation.
	settings := DefaultHarnessSettings()
	settings.ParkCalls = false
	settings.JobForegroundLimit = 30 * time.Minute
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{toolName: harnessTestSpec(tool, false, HarnessProfileLocal)},
		&HarnessArgs{Settings: settings, Gate: approval.gate, Approvals: approval.approvals, Observer: func(_ Id, event *HarnessEvent) {
			if event.Type == HarnessEventApprovalPending {
				pending <- struct{}{}
			}
		}})
	approval.gate.runs = world.runs
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorCapacity, Message: "capacity"}},
		harnessToolsCall([3]string{"requires-approval", toolName, "{}"}))
	if err := agent.Prompt(ctx, "Run the gated check.", nil); err != nil {
		t.Fatal(err)
	}
	if err := world.clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	retrying, err := world.harness.WorkActivity(agent.id, agent.run.Id())
	if err != nil || retrying.Busy != AgentStateWaiting || retrying.Activity != "waiting to retry" ||
		retrying.NeedsYou != 0 || !retrying.LastActive.IsZero() {
		t.Fatalf("retry ran without an admitted model: %+v, %v", retrying, err)
	}
	world.clock.Advance(world.harness.settings.RetryBase)
	select {
	case <-pending:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	world.clock.Advance(10 * time.Minute)
	waiting, err := world.harness.WorkActivity(agent.id, agent.run.Id())
	if err != nil || waiting.Busy != AgentStateWaiting || waiting.NeedsYou != 1 ||
		waiting.Oldest == nil || waiting.Oldest.Id != approval.gate.approvalId.String() ||
		waiting.Oldest.Kind != AgentWorkAttentionApproval {
		t.Fatalf("approval wait: %+v, %v", waiting, err)
	}
	agent.Abort()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	settled, own, total := agent.workMember(world.clock.Now())
	if settled.Busy != AgentStateIdle || len(settled.Attention) != 0 || own != 0 || total != 0 || approval.effect.count() != 0 {
		t.Fatalf("cancelled approval left activity, or spent working time: %+v, %v, %v", settled, own, total)
	}
	progress, err := world.harness.WorkProgress(agent.id, agent.run.Id())
	if err != nil || progress.Kind != AgentWorkProgressNone || progress.Ended == nil || *progress.Ended != AgentWorkOutcomeStopped {
		t.Fatalf("cancelled no-goal run: %+v, %v", progress, err)
	}
}

func TestAgentWorkRunProjectionKeepsOlderNativeStatusPlan(t *testing.T) {
	now := newHarnessTestClock().Now()
	runId, agentId := NewId(), NewId()
	status := &AgentStatus{State: AgentStateIdle, Updated: now, RunId: runId,
		Work: &AgentWorkSnapshot{Goal: "Read entries", GoalRevision: 1, Revision: 1, Source: "agent", UpdatedAt: now,
			Counts: agentWorkCounts{Done: 1, Doing: 1}, Steps: []agentWorkStepView{
				{Id: "intro", Title: "Check headers", State: AgentWorkDone},
				{Id: "batch", Title: "Read entries", State: AgentWorkDoing, Count: &AgentWorkCount{Done: 2, Total: 4}},
			}}}
	settings := DefaultSkillSettings()
	data, err := encodeCompatibleAgentStatus(status, settings)
	if err != nil || len(data) > settings.StatusMaxByteCount {
		t.Fatalf("legacy envelope: %d bytes, %v", len(data), err)
	}
	stored, err := ParseAgentStatus(data, settings)
	if err != nil || stored.Work == nil || stored.Work.Progress != nil {
		t.Fatalf("legacy stored plan: %+v, %v", stored, err)
	}
	member := AgentWorkMember{AgentId: agentId, RunId: stored.RunId, ScopeRunId: runId, Reachable: true, Busy: stored.State,
		Work: stored.Work}
	projection := ProjectAgentWorkRun(runId, agentId, []AgentWorkMember{member}, nil)
	if projection.Busy != AgentStateIdle || projection.Activity != "" || projection.Progress.Goal != "Read entries" ||
		projection.Progress.Kind != AgentWorkProgressSteps || projection.Progress.Done != 1 || projection.Progress.Total != 2 ||
		projection.Progress.Fraction == nil || *projection.Progress.Fraction != 0.75 || projection.Progress.TimeLeftS != nil {
		t.Fatalf("legacy native view: %+v", projection)
	}
	member.External = true
	projection = ProjectAgentWorkRun(runId, agentId, []AgentWorkMember{member}, nil)
	if projection.Progress.Kind != AgentWorkProgressNone || projection.Progress.Fraction != nil {
		t.Fatalf("external status produced native work: %+v", projection)
	}
}
