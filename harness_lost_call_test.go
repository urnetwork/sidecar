//go:build !ios_extension && !sidecar_http && !js

// A model call that may have been paid although it failed is made again only when a person says so (decision 1246): each
// test counts the calls that reached a seller or provider, since each of them may be a payment.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// A failure of code after the call was taken.
func testLostCall(code InferErrorCode) *harnessScriptedCall {
	return &harnessScriptedCall{refuse: &InferError{Code: code, Model: harnessTestModel, Message: "no answer came", taken: true}}
}

// The question the log's agent asks next.
func testLostCallAsked(t *testing.T, log *harnessEventLog) *HarnessUiRequest {
	t.Helper()
	events := log.until(t, HarnessEventUiRequest)
	if slices.ContainsFunc(events, func(event *HarnessEvent) bool { return event.Type == HarnessEventAutoRetryStart }) {
		t.Fatal("the call was made again by itself")
	}
	return events[len(events)-1].UiRequest()
}

// Answers request with choice, as the person at the run does.
func testLostCallAnswer(t *testing.T, world *harnessTestWorld, request *HarnessUiRequest, choice string) {
	t.Helper()
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &choice}); err != nil {
		t.Fatal(err)
	}
}

// How agent's run ended, and why.
func testLostCallEnd(t *testing.T, log *harnessEventLog) (string, string) {
	t.Helper()
	events := log.until(t, HarnessEventAgentSettled)
	message := ""
	events[len(events)-1].Decode("errorMessage", &message)
	return harnessStopReason(events[len(events)-1]), message
}

// A run that nobody watches stops at a lost call, keeps what it did, and holds the question for whoever opens it. Their
// Retry makes the call once more, and a second loss asks again.
func TestLostCallWaitsForThePerson(t *testing.T) {
	for _, code := range []InferErrorCode{InferErrorCapacity, InferErrorEngineFailed, InferErrorTeeUnverified} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		log := harnessCollect(t, agent)
		router.script(testLostCall(code), testLostCall(code), harnessTextCall("answered"))
		if err := agent.Prompt(context.Background(), "go", nil); err != nil {
			t.Fatal(err)
		}
		asked := testLostCallAsked(t, log)
		if asked.Facts == nil || !asked.Facts.MaybeCharged || !strings.Contains(asked.Message, "may have been charged") || !slices.Contains(asked.Options, HarnessFailureRetry) {
			t.Fatalf("%s: asked %+v, facts %+v", code, asked, asked.Facts)
		}
		if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(6 * 24 * time.Hour)
		agent.stateLock.Lock()
		held := agent.workSlotHeld
		agent.stateLock.Unlock()
		if calls := len(router.made()); calls != 1 || held {
			t.Fatalf("%s: %d calls after six days, holding a work slot: %t", code, calls, held)
		}
		// the person opens the run and finds the question there
		detach := world.harness.UiBroker().AttachPerson(agent.Run().Id())
		if pending := world.harness.UiBroker().Pending(agent.Run().Id()); len(pending) != 1 || pending[0].Id != asked.Id {
			t.Fatalf("%s: the run that was opened asks %+v", code, pending)
		}
		before := agent.deadlineSnapshot(world.clock.Now())
		testLostCallAnswer(t, world, asked, HarnessFailureRetry)
		again := testLostCallAsked(t, log)
		if calls := len(router.made()); calls != 2 || again.Id == asked.Id {
			t.Fatalf("%s: %d calls after one Retry", code, calls)
		}
		// the hour a run has by itself was over five days ago: it stood still, and goes on where it was
		clock := agent.deadlineSnapshot(world.clock.Now())
		if clock.Phase == "stop" || clock.Paused != 6*24*time.Hour || !clock.Due.Equal(before.Due.Add(clock.Paused)) || clock.BehindMinutes != 0 {
			t.Fatalf("%s: the run's time after six days is %+v, was %+v", code, clock, before)
		}
		testLostCallAnswer(t, world, again, HarnessFailureRetry)
		if stop, message := testLostCallEnd(t, log); stop != HarnessStopEnded || len(router.made()) != 3 {
			t.Fatalf("%s: ended %q, %q, after %d calls", code, stop, message, len(router.made()))
		}
		detach()
	}
}

// Nobody comes: the run ends after seven days, or a schedule's pause limit, having made no further call.
func TestLostCallEndsWhenNobodyComes(t *testing.T) {
	for _, test := range []struct {
		pause time.Duration
		ends  time.Duration
	}{{ends: 7 * 24 * time.Hour}, {pause: time.Hour, ends: time.Hour}} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		log := harnessCollect(t, agent)
		if test.pause != 0 {
			if err := agent.run.ParkUnderFor("K-86", test.pause); err != nil {
				t.Fatal(err)
			}
		}
		router.script(testLostCall(InferErrorCapacity))
		if err := agent.Prompt(context.Background(), "go", nil); err != nil {
			t.Fatal(err)
		}
		testLostCallAsked(t, log)
		if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(test.ends - time.Minute)
		if pending := world.harness.UiBroker().Pending(agent.Run().Id()); len(pending) != 1 {
			t.Fatalf("a minute before %s: %+v waits", test.ends, pending)
		}
		world.clock.Advance(time.Minute)
		stop, message := testLostCallEnd(t, log)
		if stop != HarnessStopLostCall || !strings.Contains(message, "may have been charged") || len(router.made()) != 1 {
			t.Fatalf("after %s: %q, %q, %d calls", test.ends, stop, message, len(router.made()))
		}
	}
}

// Where the person watches, the same question comes at once, and a call that surely cost nothing is repeated without it.
func TestLostCallAsksWhoeverWatches(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log := harnessCollect(t, agent)
	router.script(testLostCall(InferErrorEngineFailed), harnessTextCall("answered"))
	if err := agent.Prompt(context.Background(), "go", nil); err != nil {
		t.Fatal(err)
	}
	asked := testLostCallAsked(t, log)
	if calls := len(router.made()); calls != 1 || asked.Facts == nil || !asked.Facts.MaybeCharged {
		t.Fatalf("%d calls, then asked %+v", calls, asked)
	}
	testLostCallAnswer(t, world, asked, HarnessFailureRetry)
	if stop, _ := testLostCallEnd(t, log); stop != HarnessStopEnded || len(router.made()) != 2 {
		t.Fatalf("ended %q after %d calls", stop, len(router.made()))
	}

	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorCapacity, Model: harnessTestModel, Message: "no room"}}, harnessTextCall("answered"))
	for len(router.called) != 0 {
		<-router.called
	}
	harnessPromptIdle(t, agent, "again")
	<-router.called
	if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.harness.settings.RetryBase)
	events := log.until(t, HarnessEventAgentSettled)
	if slices.ContainsFunc(events, func(event *HarnessEvent) bool { return event.Type == HarnessEventUiRequest }) || len(router.made()) != 4 {
		t.Fatalf("a refusal that cost nothing: %v, %d calls", harnessEventTypesOf(events), len(router.made()))
	}
}

// With an alternate named by the person, a refusal moves to it and a lost answer does not.
func TestLostCallMovesToNoAlternate(t *testing.T) {
	for _, taken := range []bool{false, true} {
		world := newTestAlternateWorld(t)
		route := testHedgeRoute(t, world, HarnessHedgeOff)
		world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
			if call.Name == testAlternatePrimary {
				return &InferError{Code: InferErrorCapacity, Message: "no answer", taken: taken}
			}
			return testInferAnswer("moved")(ctx, call, emit)
		}
		winner, event, err := route.choose(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		winner.cancel()
		if !taken {
			if event.Text != "moved" || world.dispatched() != 2 {
				t.Fatalf("a refusal did not move: %+v after %d calls", event, world.dispatched())
			}
			continue
		}
		if event.Kind != InferEventError || !event.Error.MaybeCharged() || winner.selection.Name != testAlternatePrimary || world.dispatched() != 1 {
			t.Fatalf("a lost answer: %+v from %s after %d calls", event, winner.selection.Name, world.dispatched())
		}
	}
}

// One of two racing calls is lost and the other refused: the turn's failure says that it may have been charged, whichever
// of them came first, so that nothing repeats it.
func TestLostCallOfARaceIsSaid(t *testing.T) {
	world := newTestAlternateWorld(t)
	route := testHedgeRoute(t, world, HarnessHedgeAuto)
	defer route.agent.harness.ui.AttachPerson(route.agent.run.Id())()
	raced := make(chan struct{})
	world.direct.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		if call.Name != testAlternatePrimary {
			close(raced)
			return &InferError{Code: InferErrorCapacity, Message: "no room"}
		}
		emit(&InferEvent{Kind: InferEventStart})
		select {
		case <-raced:
		case <-ctx.Done():
			return ctx.Err()
		}
		return &InferError{Code: InferErrorCapacity, Message: "no answer", taken: true}
	}
	winner, event, err := route.choose(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	winner.cancel()
	if event.Kind != InferEventError || !event.Error.MaybeCharged() || world.dispatched() != 2 {
		t.Fatalf("the race ended as %+v after %d calls", event, world.dispatched())
	}
}

// A call with the person's own key that may have been paid stops the run and asks, like any other.
func TestLostCallWithAnOwnKey(t *testing.T) {
	cut, _, _ := strings.Cut(testProviderKeyMessagesStream, `data: {"type":"message_delta"`)
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(cut), testProviderKeyStreams(testProviderKeyEvents(
		`{"type":"message_start","message":{"id":"msg_2","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"usage":{"input_tokens":12,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Done."}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":3}}`,
		`{"type":"message_stop"}`)))
	harness := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Router: world.router})
	agent := harness.agent(t, &HarnessAgentSpec{Model: testProviderKeyOpus, Hedge: HarnessHedgeOff}).(*harnessAgent)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "go", nil); err != nil {
		t.Fatal(err)
	}
	asked := testLostCallAsked(t, log)
	if sent := world.sent(testProviderKeyAnthropicHost); sent != 1 || asked.Facts == nil || !asked.Facts.MaybeCharged {
		t.Fatalf("%d calls, then asked %+v", sent, asked)
	}
	defer harness.harness.UiBroker().AttachPerson(agent.Run().Id())()
	testLostCallAnswer(t, harness, asked, HarnessFailureRetry)
	if stop, message := testLostCallEnd(t, log); stop != HarnessStopEnded || world.sent(testProviderKeyAnthropicHost) != 2 {
		t.Fatalf("ended %q, %q, after %d calls", stop, message, world.sent(testProviderKeyAnthropicHost))
	}
}

// A summary that was lost is asked for again only when the person says so: the run goes on without it, and where the
// model then refuses the length, the choice after a failure is what comes.
func TestLostSummaryIsNotPaidTwice(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	say := func(count int) {
		t.Helper()
		message := NewHarnessPiUserMessage(strings.Repeat("A", count), nil, world.clock.Now().UnixMilli())
		if _, err := agent.journalMessage(t.Context(), message, false, ""); err != nil {
			t.Fatal(err)
		}
	}
	// a summary is prepared from four fifths of the length that needs one
	say(71000)
	say(13000)
	router.script(testLostCall(InferErrorCapacity))
	if err := agent.compactIfDue(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending := agent.ahead
	if pending == nil {
		t.Fatal("no summary was asked for")
	}
	<-pending.done
	say(20000)
	for range 3 {
		if err := agent.compactIfDue(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if calls := len(router.made()); calls != 1 || !agent.lostSummary.MaybeCharged() || agent.ahead != nil {
		t.Fatalf("%d summaries, lost %v, ahead %v", calls, agent.lostSummary, agent.ahead)
	}
	if err := agent.compact(t.Context(), HarnessCompactionOverflow, ""); !inferMaybeChargedOf(err).MaybeCharged() || len(router.made()) != 1 {
		t.Fatalf("the model's refusal of the length: %v, %d summaries", err, len(router.made()))
	}
	// the person asks for one
	router.script(harnessTextCall("Saved earlier work"))
	if err := agent.compact(t.Context(), HarnessCompactionManual, ""); err != nil || len(router.made()) != 2 || agent.lostSummary != nil {
		t.Fatalf("the person's own: %v, %d summaries, lost %v", err, len(router.made()), agent.lostSummary)
	}
}
