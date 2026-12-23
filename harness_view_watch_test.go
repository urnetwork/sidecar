//go:build !ios_extension && !sidecar_http

// A thread opened at any moment shows the run whole (harness_view_watch.go, harness_view_log.go): opened in the middle of an
// answer it has the text written so far; the place it starts from and the run's record cover everything once; what an
// earlier turn left waiting is told again; and an agent nothing watches holds its current turn and no more. All data is
// synthetic.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The event encoded holds.
func harnessTestEventOf(t *testing.T, encoded json.RawMessage) *HarnessEvent {
	t.Helper()
	event := &HarnessEvent{}
	if err := json.Unmarshal(encoded, event); err != nil {
		t.Fatal(err)
	}
	return event
}

// A turn_start as the agent's loop makes one.
func harnessTestTurnStart(leafId string) *HarnessEvent {
	event := NewHarnessTurnStartEvent()
	event.leafNodeId = leafId
	return event
}

// An agent nothing watched is opened in the middle of its answer: the thread starts at the turn, with the text so far,
// and goes on with the rest.
func TestHarnessThreadOpensInTheMiddleOfAnAnswer(t *testing.T) {
	harness := newHarnessEmitTestHarness(t, nil)
	agentId := NewId()
	mustEmit(t, harness, agentId, harnessTestTurnStart("node 1"))
	mustEmit(t, harness, agentId, harnessTestDelta(0, "text of an earlier turn"))
	// an emit harness makes its log at the first ask, so ask for it as NewHarness does
	view := harness.threadLog()
	mustEmit(t, harness, agentId, harnessTestTurnStart("node 7"))
	for _, text := range []string{"The ", "answer ", "is "} {
		mustEmit(t, harness, agentId, harnessTestDelta(0, text))
	}
	start := view.openThread(agentId, harness.stamper.seqOf(agentId))
	if !start.started || !start.running || start.leafId != "node 7" || start.after != 2 {
		t.Fatalf("the start: %+v", start)
	}
	mustEmit(t, harness, agentId, harnessTestDelta(0, "42."))
	read := view.read(agentId, start.after, 64, 1<<20)
	if read.gap || len(read.events) != 2 {
		t.Fatalf("gap %t, %d events", read.gap, len(read.events))
	}
	if event := harnessTestEventOf(t, read.events[0]); event.Type != HarnessEventTurnStart {
		t.Fatalf("the first event is %s", event.Type)
	}
	if nested := harnessTestEventOf(t, read.events[1]).AssistantMessageEvent(); nested == nil || nested.Delta != "The answer is 42." {
		t.Fatalf("the text so far: %+v", nested)
	}
}

// An agent nothing watches holds its current turn alone, however many it had; one a thread watches keeps every turn since
// until the thread closes.
func TestHarnessViewLogHoldsOneTurnOfAnUnwatchedAgent(t *testing.T) {
	harness := newHarnessEmitTestHarness(t, nil)
	view := harness.threadLog()
	agentId := NewId()
	turns := func(count int) {
		for i := range count {
			mustEmit(t, harness, agentId, harnessTestTurnStart(fmt.Sprintf("node %d", i)))
			mustEmit(t, harness, agentId, harnessTestDelta(0, strings.Repeat("words ", 100)))
		}
	}
	held := func() (int, int64) {
		view.stateLock.Lock()
		defer view.stateLock.Unlock()
		journal := &view.agentRings[agentId].journal
		return len(journal.events), journal.byteCount
	}
	turns(1)
	oneEvents, oneBytes := held()
	turns(100)
	if events, bytes := held(); events != oneEvents || 2*oneBytes < bytes {
		t.Fatalf("%d events of %d bytes held after 101 turns, %d of %d after one", events, bytes, oneEvents, oneBytes)
	}
	start := view.openThread(agentId, 0)
	turns(10)
	if read := view.read(agentId, start.after, 1000, 1<<20); read.gap || len(read.events) != 2*11 {
		t.Fatalf("a watched agent: gap %t, %d events", read.gap, len(read.events))
	}
	view.closeThread(agentId)
	turns(1)
	if events, _ := held(); events != oneEvents {
		t.Fatalf("%d events held after the thread closed", events)
	}
	// closed, an agent nothing watches is forgotten, and one a thread watches is not yet
	view.openThread(agentId, 0)
	view.close(agentId)
	if read := view.read(agentId, 0, 1, 1024); !read.known {
		t.Fatal("the closed agent's events went while a thread read them")
	}
	view.closeThread(agentId)
	if read := view.read(agentId, 0, 1, 1024); read.known {
		t.Fatal("the closed agent's events stay with no thread to read them")
	}
}

// What an earlier turn said and still holds is told to a thread that opens later: an approval that waits, a dialog, a job
// at work with its newest state, the run's cost. What ended is not, and what waits on the person is never dropped for the
// bound.
func TestHarnessThreadStartsWithWhatStillHolds(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.ViewStandingEventCount = 4
	harness := newHarnessEmitTestHarness(t, settings)
	view := harness.threadLog()
	agentId := NewId()
	waiting, answered := NewId(), NewId()
	mustEmit(t, harness, agentId, harnessTestTurnStart(""))
	for _, approvalId := range []Id{waiting, answered} {
		mustEmit(t, harness, agentId, NewHarnessApprovalPendingEvent(&HarnessApprovalPending{ApprovalId: approvalId, Kind: "send", Text: "send mail to sam", Tainted: true}))
	}
	mustEmit(t, harness, agentId, NewHarnessApprovalResolvedEvent(&HarnessApprovalResolved{ApprovalId: answered, State: "approved"}))
	for i := range 20 {
		mustEmit(t, harness, agentId, NewHarnessAttestationEvent(fmt.Sprintf("model-%d", i), ComputeLabelA1, nil))
	}
	mustEmit(t, harness, agentId, harnessTestTurnStart("node 9"))
	inTurn := NewId()
	mustEmit(t, harness, agentId, NewHarnessApprovalPendingEvent(&HarnessApprovalPending{ApprovalId: inTurn, Kind: "send", Text: "send mail to kim"}))
	start := view.openThread(agentId, 0)
	if len(start.standing) != 3 {
		t.Fatalf("%d events stand", len(start.standing))
	}
	first := harnessTestEventOf(t, start.standing[0])
	approvalId := ""
	if first.Type != HarnessEventApprovalPending || !first.Decode("approvalId", &approvalId) || approvalId != waiting.String() {
		t.Fatalf("the first that stands: %s", start.standing[0])
	}
	for _, encoded := range start.standing {
		if strings.Contains(string(encoded), answered.String()) || strings.Contains(string(encoded), inTurn.String()) {
			t.Fatalf("an approval that was answered, or is told by the turn itself, stands: %s", encoded)
		}
	}
}

// A call parked and a wait hold until they end, by the ids their records carry, and a parked call whose effect changed holds
// as it is now.
func TestHarnessThreadStartsWithParkedCallsAndWaits(t *testing.T) {
	harness := newHarnessEmitTestHarness(t, nil)
	view := harness.threadLog()
	agentId := NewId()
	mustEmit(t, harness, agentId, harnessTestTurnStart(""))
	// the harness alone emits these
	publish := func(event *HarnessEvent) {
		if _, err := harness.publishEvent(agentId, event, nil); err != nil {
			t.Fatal(err)
		}
	}
	parked := func(name string, eventType HarnessEventType, id Id, outcome HarnessParkedOutcome) {
		publish(newHarnessParkedEvent(eventType, &HarnessParkedCall{Id: id, CallId: name, ToolName: "send_mail", ApprovalId: NewId(), Outcome: outcome}))
	}
	still, changed, ran := NewId(), NewId(), NewId()
	parked("still", HarnessEventCallParked, still, "")
	parked("before", HarnessEventCallParked, changed, "")
	parked("changed", HarnessEventCallResumed, changed, HarnessParkedChanged)
	parked("ran", HarnessEventCallParked, ran, "")
	parked("ran", HarnessEventCallResumed, ran, HarnessParkedRan)
	for id, phases := range map[uint64][]string{7: {HarnessWaitPhaseStart}, 8: {HarnessWaitPhaseStart, HarnessWaitPhaseEnd}} {
		for _, phase := range phases {
			publish(NewHarnessWaitEvent(&HarnessWaitRecord{Id: id, Phase: phase, Row: "K-1", On: "a model"}))
		}
	}
	mustEmit(t, harness, agentId, harnessTestTurnStart("node 2"))
	held := []string{}
	for _, encoded := range view.openThread(agentId, 0).standing {
		event := harnessTestEventOf(t, encoded)
		if call := event.ParkedCall(); call != nil {
			held = append(held, call.CallId)
		} else if wait := event.Wait(); wait != nil {
			held = append(held, fmt.Sprint(wait.Id))
		}
	}
	if !slices.Equal(held, []string{"still", "changed", "7"}) {
		t.Fatalf("what holds: %q", held)
	}
}

// An event past the log's bound is told by its small members, so a card still ends and a run's end still says what it left.
func TestHarnessViewLogStubKeepsSmallMembers(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.ViewEventByteCount = 64 * 1024
	harness := newHarnessEmitTestHarness(t, settings)
	view := harness.threadLog()
	agentId := NewId()
	mustEmit(t, harness, agentId, newHarnessEventOf(HarnessEventAgentEnd, "messages", strings.Repeat("words ", 20000),
		"leftOpen", []map[string]string{{"kind": "problem", "title": "Broken test"}}))
	read := view.read(agentId, 0, 1, 1024)
	if len(read.events) != 1 {
		t.Fatalf("%d events", len(read.events))
	}
	event := harnessTestEventOf(t, read.events[0])
	omitted := 0
	if !event.Decode("omitted", &omitted) || omitted < 100000 || event.Field("messages") != nil || !strings.Contains(string(event.Field("leftOpen")), "Broken test") {
		t.Fatalf("the stub: %.300s", read.events[0])
	}
}

// Over a real run: each message_end names the entry the run journaled it as, the thread of a settled agent starts at the
// run's leaf with nothing left to tell, and what a later prompt adds is told once by events whose entries follow the leaf.
func TestHarnessThreadOfARun(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("first answer"), harnessTextCall("second answer"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "writer"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "one", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	start, closeView, err := world.harness.OpenThread(agent.Id())
	if err != nil {
		t.Fatal(err)
	}
	defer closeView()
	if start.LeafNodeId == "" || start.Running || start.RunId != agent.Run().Id() {
		t.Fatalf("the start: %+v", start)
	}
	order := func() []string {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		return slices.Clone(world.journal.order)
	}
	settledOrder := order()
	if settledOrder[len(settledOrder)-1] != start.LeafNodeId {
		t.Fatalf("the thread starts at %s of %v", start.LeafNodeId, settledOrder)
	}
	if events, err := world.harness.ViewEvents(t.Context(), agent.Id(), start.After, 0); err != nil || len(events.Events) != 0 || events.Gap {
		t.Fatalf("a settled agent has more to tell: %+v, %v", events, err)
	}
	// it is idle a moment after it says that it settled, and takes no prompt before
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := agent.Prompt(context.Background(), "two", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	events, err := world.harness.ViewEvents(t.Context(), agent.Id(), start.After, 0)
	if err != nil || events.Gap {
		t.Fatalf("the second prompt: %+v, %v", events, err)
	}
	texts := map[HarnessPiRole]string{}
	for _, encoded := range events.Events {
		event := harnessTestEventOf(t, encoded)
		if event.Type != HarnessEventMessageEnd {
			continue
		}
		entryId := ""
		if !event.Decode("entry", &entryId) || !slices.Contains(order(), entryId) || slices.Contains(settledOrder, entryId) {
			t.Fatalf("a message of the second prompt names entry %q", entryId)
		}
		texts[event.Message().Role()] += event.Message().Text()
	}
	if !strings.Contains(texts[HarnessPiRoleUser], "two") || texts[HarnessPiRoleAssistant] != "second answer" {
		t.Fatalf("the second prompt's messages: %v", texts)
	}
	if _, _, err := world.harness.OpenThread(NewId()); !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Fatalf("a thread of an agent that is not open: %v", err)
	}
}

// A plan that changes with nothing watching the agent makes no event, so its close waits for none, and a thread that opens
// later is told the plan as it is then. While the thread watches, a change is an event again.
func TestHarnessThreadStartsWithThePlanNothingWatched(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, `{"goal":"First goal"}`})
	if agent.(*harnessAgent).workObserved() {
		t.Fatal("a log no thread reads counts as something watching the agent")
	}
	planOf := func(start *HarnessViewStart) *HarnessWorkUpdate {
		t.Helper()
		var plan *HarnessWorkUpdate
		for _, encoded := range start.Standing {
			if event := harnessTestEventOf(t, encoded); event.Type == HarnessEventWorkUpdate {
				plan = event.WorkUpdate()
			}
		}
		return plan
	}
	start, closeThread, err := world.harness.OpenThread(agent.Id())
	if err != nil {
		t.Fatal(err)
	}
	defer closeThread()
	if plan := planOf(start); plan == nil || plan.Revision != 1 || plan.Work == nil || plan.Work.Goal != "First goal" {
		t.Fatalf("the plan at the thread's start: %+v", plan)
	}
	if !agent.(*harnessAgent).workObserved() {
		t.Fatal("a thread does not count as something watching the agent")
	}
	harnessWorkPrompt(t, world, agent, [3]string{"plan2", AgentToolWorkPlan, `{"goal":"Second goal"}`})
	// progress on the first plan may come before it, and the change waits for its place in the cadence
	world.clock.Advance(time.Second)
	for after, told := start.After, false; !told; {
		read, err := world.harness.ViewEvents(t.Context(), agent.Id(), after, 20*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		after = read.Next
		for _, encoded := range read.Events {
			event := harnessTestEventOf(t, encoded)
			if event.Type != HarnessEventWorkUpdate {
				continue
			}
			if plan := event.WorkUpdate(); plan.Revision == 2 {
				told = plan.Work != nil && plan.Work.Goal == "Second goal"
				if !told {
					t.Fatalf("the change is told as %+v", plan)
				}
			}
		}
	}
	// a second thread finds that plan in the log and is not told of it twice
	again, closeAgain, err := world.harness.OpenThread(agent.Id())
	if err != nil {
		t.Fatal(err)
	}
	defer closeAgain()
	plans := 0
	for _, encoded := range again.Standing {
		if harnessTestEventOf(t, encoded).Type == HarnessEventWorkUpdate {
			plans += 1
		}
	}
	if 1 < plans {
		t.Fatalf("%d plans stand", plans)
	}
}
