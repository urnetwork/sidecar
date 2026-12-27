//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
	"time"
)

// A settlement of agent with stopReason, as the Harness emits it.
func testProgramFinishSettled(agent HarnessAgent, stopReason string) *HarnessEvent {
	event := NewHarnessAgentSettledEvent(stopReason == HarnessStopAborted, stopReason)
	event.Agent, event.source = agent.Id().String(), agent.(*harnessAgent)
	return event
}

// Only a program's entry agent is observed, only for its own run, and only a stop or a failure among settlements.
func TestProgramFinishObservesOnlyProgramEntries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world := newHarnessTestWorld(t, nil, nil, nil)
	programId := NewId()
	entry := world.agent(t, &HarnessAgentSpec{Name: "entry", Program: &programId}).(*harnessAgent)
	plain := world.agent(t, &HarnessAgentSpec{Name: "plain"})
	world.router.script(harnessTextCall("Checked."))
	child, err := world.harness.Launch(ctx, entry.id, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "Check entries."})
	if err != nil {
		t.Fatal(err)
	}
	if err := child.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if program := child.(*harnessAgent).spec.Program; program == nil || *program != programId {
		t.Fatal("the launched child does not share its parent's program")
	}
	for _, test := range []struct {
		stop    string
		outcome AgentWorkOutcome
	}{
		{stop: HarnessStopAborted, outcome: AgentWorkOutcomeStopped},
		{stop: HarnessStopLostCall, outcome: AgentWorkOutcomeStopped},
		{stop: HarnessStopError, outcome: AgentWorkOutcomeFailed},
		{stop: HarnessStopDisclosureRequired, outcome: AgentWorkOutcomeFailed},
		{stop: HarnessStopEnded},
		{stop: HarnessStopMaxTurns},
		{stop: HarnessStopBackgrounded},
	} {
		observation, ok := programFinishObservationOf(testProgramFinishSettled(entry, test.stop))
		if ok != (test.outcome != "") || ok && (observation.outcome != test.outcome || observation.programId != programId ||
			observation.runId != entry.run.Id() || observation.agentId != entry.id || observation.update != nil) {
			t.Errorf("entry settled %q: %+v, %t", test.stop, observation, ok)
		}
		for _, other := range []HarnessAgent{plain, child} {
			if observation, ok := programFinishObservationOf(testProgramFinishSettled(other, test.stop)); ok {
				t.Errorf("%s settled %q was observed: %+v", other.Name(), test.stop, observation)
			}
		}
	}
	if _, ok := programFinishObservationOf(testProgramFinishSettled(entry, "")); ok {
		t.Error("a settlement with no stop reason was observed")
	}
	stranger := NewHarnessAgentSettledEvent(true, HarnessStopAborted)
	stranger.Agent = NewId().String()
	if _, ok := programFinishObservationOf(stranger); ok {
		t.Error("an agent this Harness does not hold was observed")
	}

	var work agentWorkRun
	update := testProgramFinishGoal(t, &work, entry.run.Id(), "done", testProgramFinishDone)
	event := NewHarnessWorkUpdateEvent(update)
	event.Agent, event.source = entry.id.String(), entry
	if observation, ok := programFinishObservationOf(event); !ok || observation.update == nil ||
		observation.update.Work.GoalRevision != update.Work.GoalRevision || observation.programId != programId {
		t.Errorf("the entry's own report: %+v, %t", observation, ok)
	}
	elsewhere := *update
	elsewhere.RunId = NewId()
	event = NewHarnessWorkUpdateEvent(&elsewhere)
	event.Agent, event.source = entry.id.String(), entry
	if _, ok := programFinishObservationOf(event); ok {
		t.Error("a report naming another run was observed")
	}
	cleared := &HarnessWorkUpdate{RunId: entry.run.Id(), Revision: update.Revision + 1}
	event = NewHarnessWorkUpdateEvent(cleared)
	event.Agent, event.source = entry.id.String(), entry
	if _, ok := programFinishObservationOf(event); ok {
		t.Error("a cleared goal was observed")
	}
	event = NewHarnessWorkUpdateEvent(update)
	event.Agent, event.source = child.Id().String(), child.(*harnessAgent)
	if _, ok := programFinishObservationOf(event); ok {
		t.Error("a child's report was observed")
	}
}

// A scheduled run closes its agent as it ends. A goal it finished is observed however late the listener hears of it.
func TestProgramFinishObservesAnEntryThatClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
	programId := NewId()
	entry := world.agent(t, &HarnessAgentSpec{Name: "entry", Program: &programId, Reviewer: &HarnessReviewer{Model: "auto", On: false}}).(*harnessAgent)
	closed, finished := make(chan struct{}), make(chan programFinishObservation, 1)
	t.Cleanup(world.harness.Subscribe(func(event *HarnessEvent) {
		select {
		case <-closed:
		case <-ctx.Done():
			return
		}
		observation, ok := programFinishObservationOf(event)
		if !ok || observation.update == nil || observation.update.Work.Counts.Done != len(observation.update.Work.Steps) {
			return
		}
		select {
		case finished <- observation:
		default:
		}
	}))
	testProgramFinishReport(t, ctx, world, entry, "only", `{"goal":"Write the digest","steps":[{"id":"save","title":"Save it","state":"done"}]}`)
	entry.Close()
	if _, ok := world.harness.agentOf(entry.id); ok {
		t.Fatal("the Harness still holds the agent that closed")
	}
	close(closed)
	select {
	case observation := <-finished:
		if observation.programId != programId || observation.runId != entry.run.Id() || observation.agentId != entry.id {
			t.Fatalf("observed %+v", observation)
		}
	case <-ctx.Done():
		t.Fatal("the goal of an agent that closed was never observed")
	}
}

// Waits, without sleeping, until done holds after one of notifier's admissions.
func waitProgramFinish(t *testing.T, ctx context.Context, notifier *ProgramFinishNotifier, done func() bool) {
	t.Helper()
	for {
		notifier.stateLock.Lock()
		changed := notifier.changed
		notifier.stateLock.Unlock()
		if done() {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("the expected finish was never admitted")
		}
	}
}

// The receipt's state for notice in local, or 0 for none.
func testProgramFinishReceiptState(t *testing.T, local *programFinishNotifications, notice programFinishNotice) byte {
	t.Helper()
	local.stateLock.Lock()
	defer local.stateLock.Unlock()
	receipt, _, err := local.readReceiptWithLock(notice.path())
	if err != nil {
		t.Fatal(err)
	}
	if receipt == nil {
		return 0
	}
	return receipt[0]
}

// Reports plan through work_plan in one prompt and waits for the turn to settle.
func testProgramFinishReport(t *testing.T, ctx context.Context, world *harnessTestWorld, agent *harnessAgent, callId string, plan string) {
	t.Helper()
	world.router.script(harnessToolsCall([3]string{callId, AgentToolWorkPlan, plan}), harnessTextCall("Reported."))
	if err := agent.Prompt(ctx, "Report the plan.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	// Consume both calls so the next prompt waits for its own dispatch.
	if calls := len(world.router.called); calls != 2 {
		t.Fatalf("plan and reply made %d calls, want 2", calls)
	}
	<-world.router.called
	<-world.router.called
	testProgramFinishPublish(world)
}

// Lets the Harness publish the work update it holds back within its minimum interval, on the world's fake clock.
func testProgramFinishPublish(world *harnessTestWorld) {
	world.clock.Advance(2 * DefaultHarnessSettings().WorkUpdateMinInterval)
}

// A program entry's finished goal and stopped run on a real Harness: nothing while the switch is off, one notice each
// once it is on, the same goal and outcome never twice, and a pending notice handed again after a restart until it
// is acknowledged.
func TestProgramFinishNotifierAnnouncesEntryOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
	instance, _, _ := enrolledInstance(t)
	store := instance.Store(&testNetworkId)
	memberId := NewId()
	newNotifier := func(member Id) *ProgramFinishNotifier {
		return newProgramFinishNotifier(func() SidecarStore { return store }, func() (Id, error) { return member, nil },
			DefaultProgramSettings(), NewNoopLogger())
	}
	notifier := newNotifier(memberId)
	// the watch ends before the Harness closes, then the update it held back goes out, so its close does not wait
	t.Cleanup(func() { testProgramFinishPublish(world) })
	t.Cleanup(notifier.Watch(world.harness))
	admitted := make(chan *ProgramFinishNotice, 8)
	remove, err := notifier.AddListener(func(notice *ProgramFinishNotice) { admitted <- notice })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	next := func(what string) *ProgramFinishNotice {
		t.Helper()
		select {
		case notice := <-admitted:
			return notice
		case <-ctx.Done():
			t.Fatalf("%s was never announced", what)
			return nil
		}
	}
	programId := NewId()
	entry := world.agent(t, &HarnessAgentSpec{Name: "entry", Program: &programId, Reviewer: &HarnessReviewer{Model: "auto", On: false}}).(*harnessAgent)
	runId := entry.run.Id()

	testProgramFinishReport(t, ctx, world, entry, "first", `{"goal":"First goal","done":"Complete step a","first_pass":["a"],"deadline":"in an hour","steps":[{"id":"a","title":"Step","state":"done"}]}`)
	state, err := world.harness.WorkState(entry.id, runId)
	if err != nil || state == nil || state.Work == nil {
		t.Fatalf("the first report: %+v, %v", state, err)
	}
	firstGoal := programFinishNotice{programId: programId, runId: runId, entryAgentId: entry.id,
		goalRevision: state.Work.GoalRevision, kind: programFinishGoalDone}
	local, _, err := notifier.local()
	if err != nil {
		t.Fatal(err)
	}
	waitProgramFinish(t, ctx, notifier, func() bool {
		return testProgramFinishReceiptState(t, local, firstGoal) == programFinishOptedOutMarker
	})

	if err := notifier.SetNotify(programId, true); err != nil {
		t.Fatal(err)
	}
	testProgramFinishReport(t, ctx, world, entry, "second", `{"goal":"Second goal","done":"Complete step b","first_pass":["b"],"deadline":"in an hour","steps":[{"id":"b","title":"Step","state":"done"}]}`)
	done := next("the second goal")
	if done.Reason != ProgramFinishReasonGoalDone || done.ProgramId != programId || done.RunId != runId || done.AgentId != entry.id ||
		done.GoalRevision <= firstGoal.goalRevision {
		t.Fatalf("the second goal's notice: %+v", done)
	}
	if pending, err := notifier.Pending(); err != nil || len(pending) != 1 || *pending[0] != *done {
		t.Fatalf("pending after the goal: %+v, %v", pending, err)
	}
	if err := notifier.Acknowledge(done); err != nil {
		t.Fatal(err)
	}
	if err := notifier.Acknowledge(done); err != nil {
		t.Fatalf("a second acknowledgement: %v", err)
	}

	call := harnessTextCall("never finished")
	call.release = make(chan struct{})
	world.router.script(call)
	if err := entry.Prompt(ctx, "Go on.", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-world.router.called:
	case <-ctx.Done():
		t.Fatal("the held call never started")
	}
	entry.Abort()
	if err := entry.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	testProgramFinishPublish(world)
	stopped := next("the stopped run")
	if stopped.Reason != ProgramFinishReasonStopped || stopped.RunId != runId || stopped.GoalRevision != 0 {
		t.Fatalf("the stop's notice: %+v", stopped)
	}
	stoppedLocal, _ := stopped.local()
	waitProgramFinish(t, ctx, notifier, func() bool {
		return testProgramFinishReceiptState(t, local, stoppedLocal) == programFinishPendingMarker
	})
	select {
	case again := <-admitted:
		t.Fatalf("a settled goal or outcome came again: %+v", again)
	default:
	}

	restarted := newNotifier(memberId)
	handed := make(chan *ProgramFinishNotice, 4)
	removeHanded, err := restarted.AddListener(func(notice *ProgramFinishNotice) { handed <- notice })
	if err != nil {
		t.Fatal(err)
	}
	defer removeHanded()
	select {
	case notice := <-handed:
		if *notice != *stopped {
			t.Fatalf("a restart handed %+v, not the pending stop", notice)
		}
	default:
		t.Fatal("a restart did not hand the pending notice to its listener")
	}
	if err := restarted.Acknowledge(stopped); err != nil {
		t.Fatal(err)
	}
	if pending, err := newNotifier(memberId).Pending(); err != nil || len(pending) != 0 {
		t.Fatalf("an acknowledged notice came back: %+v, %v", pending, err)
	}
	other := newNotifier(NewId())
	if on, err := other.Notify(programId); err != nil || on {
		t.Fatalf("another member's switch: %t, %v", on, err)
	}
	if pending, err := other.Pending(); err != nil || len(pending) != 0 {
		t.Fatalf("another member sees this member's notices: %+v, %v", pending, err)
	}
}
