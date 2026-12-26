//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A run whose time ran out while it waited, or during the call that failed,
// ends at its deadline and never as if the person had stopped it.
package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A run with later items whose time is about to run out.
type testDeadlineEnd struct {
	world *harnessTestWorld
	agent *harnessAgent
	log   *harnessEventLog
	store *ThreadStore
}

// attached has a person watch the run, who can be asked.
func newTestDeadlineEnd(t *testing.T, attached bool) *testDeadlineEnd {
	t.Helper()
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, &HarnessArgs{Threads: store})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	if attached {
		t.Cleanup(world.harness.UiBroker().AttachPerson(agent.run.Id()))
	}
	return &testDeadlineEnd{world: world, agent: agent, log: harnessCollect(t, agent), store: store}
}

// Asks for the market in minutes. The run plans its first step and one later item, and then meets call.
func (self *testDeadlineEnd) ask(t *testing.T, minutes int, call *harnessScriptedCall) {
	t.Helper()
	const plan = `{"goal":"Plan the market","done":"Every part parses","first_pass":["stalls"],"estimate":1,"deadline":"20 minutes","later":[{"text":"Draw the map","kind":"do","why":"guests asked"}],"steps":[{"id":"stalls","title":"Place the stalls","state":"doing","makes":["stalls.json"],"estimate":1},{"id":"map","title":"Draw the map","state":"todo","pass":"later","makes":["map.json"],"estimate":2}]}`
	self.world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), call)
	harnessPromptIdle(t, self.agent, fmt.Sprintf("Plan the market in %d minutes", minutes))
}

// Waits until the run waits on row.
func (self *testDeadlineEnd) waits(t *testing.T, row string) {
	t.Helper()
	for {
		events := self.log.until(t, HarnessEventWait)
		if wait := events[len(events)-1].Wait(); wait.Row == row && wait.Phase == HarnessWaitPhaseStart {
			return
		}
	}
}

// Fails unless the run, once settled, ended for want of time after calls model calls: its stop recorded, its missing step
// named, and its later item kept as one thread.
func (self *testDeadlineEnd) ended(t *testing.T, stopReason string, calls int) string {
	t.Helper()
	events := self.log.until(t, HarnessEventAgentSettled)
	if err := self.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	words := ""
	events[len(events)-1].Decode("errorMessage", &words)
	if got := harnessStopReason(events[len(events)-1]); got != stopReason || len(self.world.router.made()) != calls {
		t.Fatalf("the run ended as %q after %d calls: %s", got, len(self.world.router.made()), words)
	}
	reading := self.agent.deadlineSnapshot(self.world.clock.Now())
	if !reading.Stopped || !reading.StoppedAt.Equal(self.world.clock.Now()) {
		t.Fatalf("the run's clock reads %+v", reading)
	}
	results := self.agent.delivery.results
	if len(results) != 1 || results[0].Stage != harnessPassPartial || !slices.Equal(results[0].Missing, []string{"Place the stalls"}) {
		t.Fatalf("the run delivered %+v", results)
	}
	if left := self.later(t); !slices.Equal(left, []string{"Plan these next, in order: Draw the map"}) {
		t.Fatalf("the run left the later lists %q", left)
	}
	return words
}

// What each open later list says to do next.
func (self *testDeadlineEnd) later(t *testing.T) []string {
	t.Helper()
	versions, err := self.store.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	next := []string{}
	for _, version := range versions {
		if version.Thread.What == ThreadWhatLaterList && version.Thread.State == ThreadStateOpen {
			next = append(next, version.Thread.Next)
		}
	}
	return next
}

// DUE-10. A provider at capacity until after the deadline: the run ends as its time runs out, delivers what it has and
// lists what it left. It ended as if the person had stopped it, with no list and no word of its deadline.
func TestHarnessDeadlineEndsARunThatWaitsToRetry(t *testing.T) {
	for row, refuse := range map[string]*InferError{
		"K-7": {Code: InferErrorCapacity, Model: harnessTestModel, Message: "at capacity"},
		"K-8": {Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonHeld, Model: harnessTestModel, Message: "holds stand in the way"},
	} {
		run := newTestDeadlineEnd(t, false)
		// the latest time a run waits for (RetryMaxWait), which is past its deadline and its grace
		refuse.RetryAtMs = run.world.clock.Now().Add(DefaultHarnessSettings().RetryMaxWait).UnixMilli()
		run.ask(t, 10, &harnessScriptedCall{refuse: refuse})
		run.waits(t, row)
		// past the grace too, which the open step would fit
		run.world.clock.Advance(13 * time.Minute)
		run.ended(t, HarnessStopEnded, 2)
	}
}

// DUE-10. The person's own stop during such a wait is still theirs, with time left on the clock.
func TestHarnessDeadlineLeavesThePersonsStop(t *testing.T) {
	run := newTestDeadlineEnd(t, false)
	run.ask(t, 20, &harnessScriptedCall{refuse: &InferError{Code: InferErrorCapacity, Model: harnessTestModel, Message: "at capacity"}})
	run.waits(t, "K-7")
	run.agent.Abort()
	events := run.log.until(t, HarnessEventAgentSettled)
	if err := run.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := harnessStopReason(events[len(events)-1]); got != HarnessStopAborted || run.agent.deadlineSnapshot(run.world.clock.Now()).Stopped {
		t.Fatalf("the person's stop ended the run as %q", got)
	}
}

// DUE-10. A question about a failed model that nobody answers ends with the run's time, and so does its run.
func TestHarnessDeadlineEndsARunThatAsks(t *testing.T) {
	run := newTestDeadlineEnd(t, true)
	run.ask(t, 20, &harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "below the floor"}})
	run.waits(t, "K-17")
	run.world.clock.Advance(26 * time.Minute)
	run.ended(t, HarnessStopEnded, 2)
	if left := run.world.harness.UiBroker().Pending(run.agent.run.Id()); len(left) != 0 {
		t.Fatalf("the ended run still asks %+v", left)
	}
}

// DUE-10. A call that fails after the deadline ends its run with the failure's own words, and what works is delivered and
// what is left listed all the same.
func TestHarnessDeadlineDeliversWhereItsLastCallFailed(t *testing.T) {
	release := make(chan struct{})
	run := newTestDeadlineEnd(t, false)
	run.ask(t, 5, &harnessScriptedCall{release: release, events: []*InferEvent{{Kind: InferEventStart},
		{Kind: InferEventError, Error: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "below the floor"}}}})
	for range 2 {
		<-run.world.router.called
	}
	run.world.clock.Advance(7 * time.Minute)
	close(release)
	if words := run.ended(t, HarnessStopError, 2); !strings.Contains(words, "model_refused") {
		t.Fatalf("the failed run says %q", words)
	}
}

// DUE-13. A run that never got one of the device's places before its time ran out ends at its deadline, with no call
// made, and not with an error.
func TestHarnessDeadlineEndsARunThatNeverStarted(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.AgentConcurrentCount = 1
	world, value := newHarnessWorkEventWorld(t, &HarnessArgs{Settings: settings})
	hold := value.(*harnessAgent)
	if err := hold.takeWorkSlot(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer hold.releaseWorkSlot()
	run := &testDeadlineEnd{world: world, agent: world.agent(t, &HarnessAgentSpec{Name: "queued"}).(*harnessAgent)}
	run.log = harnessCollect(t, run.agent)
	harnessPromptIdle(t, run.agent, "Plan the market in 20 minutes")
	run.waits(t, "K-33")
	world.clock.Advance(20 * time.Minute)
	events := run.log.until(t, HarnessEventAgentSettled)
	if err := run.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	words := ""
	events[len(events)-1].Decode("errorMessage", &words)
	if got := harnessStopReason(events[len(events)-1]); got != HarnessStopEnded || words != "" || len(world.router.made()) != 0 {
		t.Fatalf("the queued run ended as %q after %d calls: %q", got, len(world.router.made()), words)
	}
	if reading := run.agent.deadlineSnapshot(world.clock.Now()); !reading.Stopped {
		t.Fatalf("the queued run's clock reads %+v", reading)
	}
}

// DUE-12. A program's item whose time is up ends no retry of its run: the run is needed to leave that item and go on with
// the next one.
func TestHarnessDeadlineOfAnItemLeavesItsRunsRetry(t *testing.T) {
	world, _ := newHarnessWorkEventWorld(t, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "support", programStart: true, continuousProgram: true, programItemWindow: 10 * time.Minute}).(*harnessAgent)
	const plan = `{"goal":"Support mail","open_ended":true,"done":"Each answer is checked","first_pass":["reply"],"steps":[{"id":"reply","title":"Answer a letter","state":"doing","estimate":15,"makes":["answer.json"]}]}`
	const item = `{"step":"reply","items":[{"id":"one","name":"First","state":"doing"}]}`
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, plan}, [3]string{"arrived", AgentToolWorkItems, item})
	run := &testDeadlineEnd{world: world, agent: agent, log: harnessCollect(t, agent)}
	made := len(world.router.made())
	world.router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorCapacity, Model: harnessTestModel, Message: "at capacity",
		RetryAtMs: world.clock.Now().Add(DefaultHarnessSettings().RetryMaxWait).UnixMilli()}}, harnessTextCall("The next letter is answered."))
	harnessPromptIdle(t, agent, "Go on with the letters.")
	run.waits(t, "K-7")
	// what would end the wait early is set before the wait is told, and nothing is: not the item's own time either
	if limits := agent.testLimits(); len(limits) != 0 {
		t.Fatalf("the run's retry would end at %v", limits)
	}
	// past the item's own time and its grace
	world.clock.Advance(13 * time.Minute)
	if view := world.harness.RunWaits(agent.run.Id()); len(view.Open) != 1 || view.Open[0].Row != "K-7" {
		t.Fatalf("the run waits on %+v", view.Open)
	}
	world.clock.Advance(2 * time.Minute)
	events := run.log.until(t, HarnessEventAgentSettled)
	if got := harnessStopReason(events[len(events)-1]); got != HarnessStopEnded || len(world.router.made()) != made+2 {
		t.Fatalf("the program's run ended as %q after %d more calls", got, len(world.router.made())-made)
	}
}
