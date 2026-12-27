//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

func TestAgentWorkProgressCountsTerminalAndPartialSteps(t *testing.T) {
	plan := &agentWorkSnapshot{Goal: "Review files", Source: "manifest", Added: 2,
		Counts: agentWorkCounts{Done: 1, Failed: 1, Skipped: 1, Doing: 1, Blocked: 1, Todo: 1},
		Steps: []agentWorkStepView{
			{Id: "done", State: AgentWorkDone},
			{Id: "failed", State: AgentWorkFailed, Count: &AgentWorkCount{Done: 0, Total: 10}},
			{Id: "skipped", State: AgentWorkSkipped},
			{Id: "batch", State: AgentWorkDoing, Count: &AgentWorkCount{Done: 4, Total: 8}},
			{Id: "items", State: AgentWorkBlocked, Items: &agentWorkItemSummary{
				Known: 6, Total: 10, Counts: agentWorkCounts{Done: 1, Failed: 1, Skipped: 1, Blocked: 3},
			}},
			{Id: "todo", State: AgentWorkTodo},
		}}
	view := agentWorkProgressOf(plan, 0)
	if view.Kind != AgentWorkProgressSteps || view.Done != 1 || view.Failed != 1 || view.Skipped != 1 || view.Open != 3 ||
		view.Total != 6 || view.Fraction == nil || math.Abs(*view.Fraction-3.8/6) > 1e-9 ||
		view.Added != 2 || view.Source != "manifest" {
		t.Fatalf("projection: %+v", view)
	}
	plan.Counts.Todo += 2
	plan.Added = 2
	next := agentWorkProgressOf(plan, 0)
	if next.Total != 8 || next.Fraction == nil || *next.Fraction >= *view.Fraction {
		t.Fatalf("growing plan: %+v", next)
	}
}

func TestAgentWorkProgressSingleBatchAndIndefinite(t *testing.T) {
	done24h := 31
	plan := &agentWorkSnapshot{Goal: "Deliver reports", Done24h: &done24h, Counts: agentWorkCounts{Doing: 1},
		Steps: []agentWorkStepView{{Id: "send", State: AgentWorkDoing, Count: &AgentWorkCount{
			Done: math.MaxInt64 - 4, Total: math.MaxInt64, Unit: "reports",
		}}}}
	view := agentWorkProgressOf(plan, 0)
	if view.Kind != AgentWorkProgressCount || view.Open != 4 || view.Total != math.MaxInt64 || view.Unit != "reports" ||
		view.Done24h != nil || view.Fraction == nil {
		t.Fatalf("batch projection: %+v", view)
	}
	plan.OpenEnded = true
	indefinite := agentWorkProgressOf(plan, 3)
	if indefinite.Kind != AgentWorkProgressOpenEnded || indefinite.Open != 1 || indefinite.Fraction != nil ||
		indefinite.Done24h == nil || *indefinite.Done24h != 31 {
		t.Fatalf("open-ended projection: %+v", indefinite)
	}
	noGoal := agentWorkProgressOf(nil, 3)
	if noGoal.Kind != AgentWorkProgressNone || noGoal.Open != 3 || noGoal.Fraction != nil {
		t.Fatalf("no-goal projection: %+v", noGoal)
	}
}

func TestAgentWorkProgressEndDoesNotCompleteOpenSteps(t *testing.T) {
	now := newHarnessTestClock().Now()
	plan := &agentWorkSnapshot{Goal: "Review files", Counts: agentWorkCounts{Done: 1, Todo: 1},
		Steps: []agentWorkStepView{{Id: "done", State: AgentWorkDone}, {Id: "open", State: AgentWorkTodo}}}
	active := agentWorkProgressOf(plan, 0)
	eta := int64(120)
	active.TimeLeftS = &eta
	for _, test := range []struct {
		stop    string
		outcome AgentWorkOutcome
	}{
		{stop: HarnessStopEnded, outcome: AgentWorkOutcomeEnded},
		{stop: HarnessStopAborted, outcome: AgentWorkOutcomeStopped},
		{stop: HarnessStopError, outcome: AgentWorkOutcomeFailed},
		{stop: HarnessStopMaxTurns, outcome: AgentWorkOutcomeEnded},
	} {
		view := active.end(plan, test.stop, now)
		if view.Ended == nil || *view.Ended != test.outcome || view.Open != 1 || view.Done != 1 ||
			view.TimeLeftS != nil || !view.Updated.Equal(now) || *view.Fraction != 0.5 {
			t.Fatalf("terminal %q: %+v", test.stop, view)
		}
	}
	if view := active.end(plan, HarnessStopBackgrounded, now); view.Ended != nil || view.TimeLeftS == nil {
		t.Fatalf("backgrounded run ended: %+v", view)
	}
	plan.Counts.Todo, plan.Counts.Done = 0, 2
	plan.Steps[1].State = AgentWorkDone
	completed := agentWorkProgressOf(plan, 0).end(plan, HarnessStopEnded, now)
	if completed.Ended == nil || *completed.Ended != AgentWorkOutcomeDone {
		t.Fatalf("completed run: %+v", completed)
	}
}

func TestAgentWorkEstimateNeedsEnoughWorkingTimeAndObservedSteps(t *testing.T) {
	settings := DefaultAgentWorkEstimateSettings()
	var estimate agentWorkEstimator
	plan := &agentWorkSnapshot{GoalRevision: 1, Revision: 1, Steps: []agentWorkStepView{
		{Id: "a", State: AgentWorkTodo}, {Id: "b", State: AgentWorkTodo}, {Id: "c", State: AgentWorkTodo},
		{Id: "d", State: AgentWorkTodo}, {Id: "e", State: AgentWorkTodo}, {Id: "f", State: AgentWorkTodo},
	}}
	estimate.observe(plan, 0)
	plan.Revision++
	plan.Steps[0].State = AgentWorkDone
	estimate.observe(plan, 40*time.Second)
	if got := estimate.timeLeft(plan, 70*time.Second, false, settings); got != nil {
		t.Fatalf("one step produced a guess: %d seconds", *got)
	}
	plan.Revision++
	plan.Steps[1].State = AgentWorkSkipped
	estimate.observe(plan, time.Minute-time.Millisecond)
	if got := estimate.timeLeft(plan, time.Minute-time.Millisecond, false, settings); got != nil {
		t.Fatalf("one millisecond early: %d seconds", *got)
	}
	if got := estimate.timeLeft(plan, time.Minute, false, settings); got == nil || *got != 120 {
		t.Fatalf("exact minute guess: %v", got)
	}
	if got := estimate.timeLeft(plan, 20*time.Minute, true, settings); got != nil {
		t.Fatalf("human wait retained a guess: %d seconds", *got)
	}
	plan.GoalRevision, plan.Revision = 4, 4
	estimate.observe(plan, 20*time.Minute)
	if got := estimate.timeLeft(plan, 30*time.Minute, false, settings); got != nil {
		t.Fatalf("a new goal reused the old samples: %d seconds", *got)
	}
}

func TestAgentWorkEstimateUsesItemPaceAndCeilingSample(t *testing.T) {
	settings := DefaultAgentWorkEstimateSettings()
	var estimate agentWorkEstimator
	plan := &agentWorkSnapshot{GoalRevision: 1, Revision: 1, Steps: []agentWorkStepView{
		{Id: "batch", State: AgentWorkTodo, Items: &agentWorkItemSummary{Known: 11, Total: 11}},
	}}
	estimate.observe(plan, 0)
	plan.Revision++
	plan.Steps[0].State = AgentWorkDoing
	estimate.observe(plan, 5*time.Minute)
	plan.Revision++
	plan.Steps[0].Items.Counts.Done = 1
	estimate.observe(plan, 6*time.Minute)
	if got := estimate.timeLeft(plan, 6*time.Minute, false, settings); got != nil {
		t.Fatalf("one of 11 units is under one tenth: %d seconds", *got)
	}
	plan.Revision++
	plan.Steps[0].Items.Counts.Skipped = 1
	estimate.observe(plan, 7*time.Minute)
	if got := estimate.timeLeft(plan, 7*time.Minute, false, settings); got == nil || *got != 600 {
		t.Fatalf("two of 11 units should use the batch's two working minutes and round nine minutes to ten: %v", got)
	}
	if got := estimate.timeLeft(plan, 50*time.Minute, false, settings); got == nil || *got != 600 {
		t.Fatalf("the later projection recharged previously observed work: %v", got)
	}
	plan.OpenEnded = true
	if got := estimate.timeLeft(plan, 50*time.Minute, false, settings); got != nil {
		t.Fatalf("open-ended plan produced a guess: %d seconds", *got)
	}
}

func TestAgentWorkEstimateRoundsToTheSpecifiedBuckets(t *testing.T) {
	settings := DefaultAgentWorkEstimateSettings()
	for _, test := range []struct {
		elapsed time.Duration
		want    time.Duration
	}{
		{elapsed: time.Second, want: time.Minute},
		{elapsed: 90 * time.Second, want: 2 * time.Minute},
		{elapsed: 299 * time.Second, want: 5 * time.Minute},
		{elapsed: 12*time.Minute + 29*time.Second, want: 10 * time.Minute},
		{elapsed: 12*time.Minute + 30*time.Second, want: 15 * time.Minute},
		{elapsed: 25 * time.Minute, want: 30 * time.Minute},
		{elapsed: 38 * time.Minute, want: 45 * time.Minute},
		{elapsed: 52*time.Minute + 30*time.Second, want: time.Hour},
		{elapsed: 90 * time.Minute, want: 2 * time.Hour},
	} {
		got := roundAgentWorkEstimate(test.elapsed.Seconds(), settings)
		if got == nil || time.Duration(*got)*time.Second != test.want {
			t.Errorf("%v rounds to %v seconds, want %v", test.elapsed, got, test.want)
		}
	}
}

func TestAgentWorkProgressSharesTheExistingStatusEnvelope(t *testing.T) {
	policy := DefaultSkillSettings()
	at := newHarnessTestClock().Now()
	status := &AgentStatus{State: AgentStateIdle, Activity: "idle", Updated: at, RunId: NewId()}
	legacy, err := encodeCompatibleAgentStatus(status, policy)
	if err != nil || bytes.Contains(legacy, []byte(`"work"`)) {
		t.Fatalf("no-plan bytes: %s, %v", legacy, err)
	}
	plan := &agentWorkSnapshot{Goal: "Process records", Source: "agent", Revision: 1, GoalRevision: 1,
		UpdatedAt: at, Counts: agentWorkCounts{Doing: 1}, Steps: []agentWorkStepView{
			{Id: "batch", Title: "Process records", State: AgentWorkDoing, Count: &AgentWorkCount{Done: 2, Total: 10, Unit: "records"}},
		}}
	status.Work = plan
	withoutProjection, err := encodeCompatibleAgentStatus(status, policy)
	if err != nil || bytes.Contains(withoutProjection, []byte(`"progress"`)) {
		t.Fatalf("older work bytes: %s, %v", withoutProjection, err)
	}
	if old, err := ParseAgentStatus(withoutProjection, policy); err != nil || old.Work == nil || old.Work.Progress != nil {
		t.Fatalf("old work does not read: %+v, %v", old, err)
	}
	seconds := int64(600)
	progress := agentWorkProgressOf(plan, 0)
	progress.TimeLeftS = &seconds
	plan.Progress = &progress
	projected, err := encodeCompatibleAgentStatus(status, policy)
	if err != nil || len(projected) > policy.StatusMaxByteCount {
		t.Fatalf("compatible projected envelope: %d bytes, %v", len(projected), err)
	}
	read, err := ParseAgentStatus(projected, policy)
	if err != nil || read.Work == nil || read.Work.Progress == nil || read.Work.Progress.TimeLeftS == nil ||
		*read.Work.Progress.TimeLeftS != seconds || *read.Work.Progress.Fraction != 0.2 {
		t.Fatalf("incomplete private status projection: %+v (%s), %v", read, projected, err)
	}
	progress.Goal = "Unrelated goal"
	if _, err := encodeCompatibleAgentStatus(status, policy); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatalf("status accepted numeric data from a different plan: %v", err)
	}
}

func TestAgentWorkProgressEntryFreezesAfterItsHelper(t *testing.T) {
	clock := newHarnessTestClock()
	var activity agentWorkActivity
	entry, child := NewId(), NewId()
	activity.setRunning(entry, true)
	activity.setRunning(child, true)
	recent := 2
	plan := &agentWorkSnapshot{Goal: "Answer mail", Source: "agent", OpenEnded: true, GoalRevision: 1, Revision: 1,
		UpdatedAt: clock.Now(), Counts: agentWorkCounts{Done: 2, Todo: 1}, Done24h: &recent}
	update := &HarnessWorkUpdate{Revision: 1, Work: plan}
	first := activity.observePlan(entry, true, update, clock.Now(), false)
	activity.setRunning(entry, false)
	if activity.endProgress(entry, true, plan, HarnessStopEnded, false, false, clock.Now()) {
		t.Fatal("entry settlement froze an active run")
	}

	clock.Advance(time.Minute)
	activity.setRunning(child, false)
	if !activity.endProgress(entry, true, plan, "", false, false, clock.Now()) {
		t.Fatal("last helper did not end the entry run")
	}
	serial := activity.observePlan(entry, true, update, clock.Now(), false)
	if serial != first+1 {
		t.Fatalf("terminal publication serial %d, report %d", serial, first)
	}
	recent = 0
	clock.Advance(24 * time.Hour)
	progress, _ := activity.progress(entry, true, plan, clock.Now())
	if progress.Ended == nil || *progress.Ended != AgentWorkOutcomeEnded || progress.Open != 1 ||
		progress.Done24h == nil || *progress.Done24h != 2 || progress.TimeLeftS != nil {
		t.Fatalf("terminal progress changed after the daily window: %+v", progress)
	}
	activity.openProgress(entry)
	if opened, _ := activity.progress(entry, true, plan, clock.Now()); opened.Ended != nil || *opened.Done24h != 0 {
		t.Fatalf("next prompt did not reopen the live projection: %+v", opened)
	}
}

func TestHarnessMeasuredProgressPublishesEstimateAndFreezesWithSameRevision(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	reports := make(chan *HarnessWorkUpdate, 8)
	assistantStarts := make(chan struct{}, 8)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
		&HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
			if update := event.WorkUpdate(); update != nil {
				reports <- update
			}
			if event.Type == HarnessEventMessageStart && event.Message() != nil && event.Message().Role() == HarnessPiRoleAssistant {
				assistantStarts <- struct{}{}
			}
		}})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "progress"})
	planning := harnessToolsCall([3]string{"initial", AgentToolWorkPlan, `{"goal":"Check files","steps":[{"id":"a","title":"A","state":"todo"},{"id":"b","title":"B","state":"todo"},{"id":"c","title":"C","state":"todo"},{"id":"d","title":"D","state":"todo"}]}`})
	reporting := harnessToolsCall([3]string{"progress", AgentToolWorkPlan, `{"goal":"Check files","steps":[{"id":"a","title":"A","state":"done"},{"id":"b","title":"B","state":"skipped"},{"id":"c","title":"C","state":"doing"},{"id":"d","title":"D","state":"todo"}]}`})
	answer := harnessTextCall("Two steps are still open.")
	reporting.release, answer.release = make(chan struct{}), make(chan struct{})
	releaseReport := sync.OnceFunc(func() { close(reporting.release) })
	releaseAnswer := sync.OnceFunc(func() { close(answer.release) })
	t.Cleanup(releaseReport)
	t.Cleanup(releaseAnswer)
	world.router.script(planning, reporting, answer)
	if err := agent.Prompt(ctx, "Check the files.", nil); err != nil {
		t.Fatal(err)
	}
	waitForAssistant := func() {
		t.Helper()
		select {
		case <-assistantStarts:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	readReport := func() *HarnessWorkUpdate {
		t.Helper()
		select {
		case update := <-reports:
			return update
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil
		}
	}

	waitForAssistant()
	waitForAssistant()
	if first := readReport(); first.Revision != 1 || first.Work == nil || first.Work.Progress == nil || first.Work.Progress.TimeLeftS != nil {
		t.Fatalf("initial projection: %+v", first)
	}
	world.clock.Advance(time.Minute)
	releaseReport()
	waitForAssistant()
	report := readReport()
	if report.Revision != 2 || report.Work == nil || report.Work.Progress == nil || report.Work.Progress.TimeLeftS == nil ||
		*report.Work.Progress.TimeLeftS != 60 || report.Work.Progress.Ended != nil {
		t.Fatalf("projected working ETA: %+v", report)
	}
	projection, err := world.harness.RunWork(agent.Id(), agent.Run().Id())
	if err != nil || projection.Busy != AgentStateWorking || projection.Progress.TimeLeftS == nil || *projection.Progress.TimeLeftS != 60 {
		t.Fatalf("live run view disagreed: %+v, %v", projection, err)
	}
	releaseAnswer()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.harness.settings.WorkUpdateMinInterval)
	last := readReport()
	if last.Revision != report.Revision || last.Work == nil || last.Work.Progress == nil || last.Work.Progress.Ended == nil ||
		*last.Work.Progress.Ended != AgentWorkOutcomeEnded || last.Work.Progress.TimeLeftS != nil ||
		last.Work.Progress.Open != 2 || *last.Work.Progress.Fraction != 0.5 {
		t.Fatalf("terminal projection: %+v", last)
	}
	view, err := world.harness.WorkProgress(agent.Id(), agent.Run().Id())
	if err != nil || view.Ended == nil || *view.Ended != AgentWorkOutcomeEnded || view.Open != 2 || view.TimeLeftS != nil {
		t.Fatalf("terminal projection read: %+v, %v", view, err)
	}
}

func TestAgentWorkProgressStaleReportCannotTakeTheLatestPublication(t *testing.T) {
	clock := newHarnessTestClock()
	var measured agentWorkActivity
	var events harnessWorkEvents
	agentId := NewId()
	old := &HarnessWorkUpdate{Revision: 1, Work: &agentWorkSnapshot{Goal: "Old", GoalRevision: 1, Revision: 1}}
	current := &HarnessWorkUpdate{Revision: 2, Work: &agentWorkSnapshot{Goal: "Current", GoalRevision: 2, Revision: 2}}
	currentSerial := measured.observePlan(agentId, true, current, clock.Now(), false)
	staleSerial := measured.observePlan(agentId, true, old, clock.Now(), false)
	var delivered *HarnessWorkUpdate
	emit := func(update *HarnessWorkUpdate) { delivered = update }
	events.offer(old, staleSerial, true, clock, time.Second, emit)
	events.offer(current, currentSerial, true, clock, time.Second, emit)
	if delivered != current {
		t.Fatalf("older report stole the current publication: %+v", delivered)
	}
}

func TestHarnessMeasuredProgressFreezesWhenPausedHelperCloses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	foreground := &harnessTestForeground{}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
		&HarnessArgs{Foreground: foreground})
	entry := world.agent(t, &HarnessAgentSpec{Name: "entry"})
	helper, err := world.harness.Launch(ctx, entry.Id(), &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Instructions: "Check incoming entries.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	paused, err := world.harness.WorkActivity(helper.Id(), helper.Run().Id())
	if err != nil || paused.Busy != AgentStateWaiting {
		t.Fatalf("helper did not pause: %+v, %v", paused, err)
	}

	foreground.set(true)
	world.router.script(harnessToolsCall([3]string{"entry-plan", AgentToolWorkPlan,
		`{"goal":"Review entries","steps":[{"id":"inspect","title":"Inspect entries","state":"todo"}]}`}),
		harnessTextCall("The helper still has work."))
	if err := entry.Prompt(ctx, "Set the plan.", nil); err != nil {
		t.Fatal(err)
	}
	if err := entry.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	view, err := world.harness.RunWork(entry.Id(), entry.Run().Id())
	if err != nil || view.Busy != AgentStateWaiting || view.Progress.Ended != nil || view.Progress.Open != 1 {
		t.Fatalf("the run settled before its paused helper: %+v, %v", view, err)
	}

	helper.Close()
	view, err = world.harness.RunWork(entry.Id(), entry.Run().Id())
	if err != nil || view.Busy != AgentStateIdle || view.Progress.Ended == nil ||
		*view.Progress.Ended != AgentWorkOutcomeEnded || view.Progress.Open != 1 {
		t.Fatalf("closing the last helper left the entry's run open: %+v, %v", view, err)
	}
}

func TestHarnessMeasuredProgressSurvivesCloseInDelayedEncryptedStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	status := newTestAgentStatusEnv(t)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
		Client:       func() (*AgentsClient, error) { return status.laptop, nil },
		StatusWriter: func() (*AgentStatusWriter, error) { return status.writer, nil },
		Harness:      "ur test",
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	answer := harnessTextCall("One step is still open.")
	answer.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(answer.release) })
	t.Cleanup(release)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Review a file","steps":[{"id":"read","title":"Read the file","state":"doing"}]}`}), answer)
	if err := agent.Prompt(ctx, "Review a file.", nil); err != nil {
		t.Fatal(err)
	}
	read := func() *AgentWorkSnapshot {
		t.Helper()
		select {
		case written := <-status.written:
			if written.err != nil || written.name != "planner" {
				t.Fatalf("native status write: %+v", written)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		view, err := status.phone.Status(ctx, "planner")
		if err != nil || view.Status == nil || view.Status.RunId != agent.run.Id() || view.Status.Work == nil ||
			view.Status.Work.Progress == nil || view.Provenance == nil || view.Provenance.AgentId == nil ||
			*view.Provenance.AgentId != agent.statusCardId {
			t.Fatalf("encrypted status: %+v, %v", view, err)
		}
		return view.Status.Work
	}
	if active := read(); active.Progress.Ended != nil || active.Progress.Open != 1 {
		t.Fatalf("first work status was not live: %+v", active.Progress)
	}
	release()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	agent.Close()
	if !agent.isClosed() || status.statusVersions("planner") != 1 {
		t.Fatal("the final state bypassed the minute gate or the agent remained open")
	}
	member, _, _ := agent.workMember(world.clock.Now())
	if member.Attention != nil || !member.LastActive.IsZero() {
		t.Fatalf("the closed agent retained its activity state: %+v", member)
	}
	earlier := &agentWorkSnapshot{Goal: "Earlier plan", Revision: 0}
	if progress, _ := agent.workProgress(earlier, world.clock.Now()); progress.Ended != nil || progress.Goal != earlier.Goal {
		t.Fatalf("a stale delivery took the closed plan's progress: %+v", progress)
	}

	status.world.timers.Advance(status.world.settings.StatusMinInterval)
	terminal := read()
	if terminal.Revision != 1 || terminal.Progress.Ended == nil || *terminal.Progress.Ended != AgentWorkOutcomeEnded ||
		terminal.Progress.Open != 1 || terminal.Progress.TimeLeftS != nil {
		t.Fatalf("delayed final status lost its frozen progress: %+v", terminal.Progress)
	}
}

func TestAgentWorkProgressTerminalSingleStepKeepsItsState(t *testing.T) {
	for _, state := range []AgentWorkState{AgentWorkDone, AgentWorkFailed, AgentWorkSkipped} {
		for _, details := range []agentWorkStepView{
			{Count: &AgentWorkCount{Done: 1, Total: 10, Unit: "entries"}},
			{Items: &agentWorkItemSummary{Known: 1, Total: 10, Counts: agentWorkCounts{Done: 1}}},
		} {
			details.Id, details.State = "batch", state
			plan := &agentWorkSnapshot{Goal: "Batch", Steps: []agentWorkStepView{details}}
			plan.Counts.add(state, 1)
			progress := agentWorkProgressOf(plan, 0)
			if progress.Kind != AgentWorkProgressSteps || progress.Total != 1 || progress.Open != 0 ||
				progress.Fraction == nil || *progress.Fraction != 1 || progress.Done != int64(plan.Counts.Done) ||
				progress.Failed != int64(plan.Counts.Failed) || progress.Skipped != int64(plan.Counts.Skipped) {
				t.Errorf("terminal %s with details %+v: %+v", state, details, progress)
			}
			batch := plan.Steps[0].batch()
			if batch.done != 1 || batch.total != 10 {
				t.Errorf("terminal %s changed reported batch: %+v", state, batch)
			}
		}
	}
}

func TestHarnessMeasuredProgressLateViewAndSameRevisionContinuation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Review the list","steps":[{"id":"list","title":"Read entries","state":"todo"}]}`}),
		harnessTextCall("The step remains open."))
	if err := agent.Prompt(ctx, "Begin the check.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}

	continued := make(chan *HarnessWorkUpdate, 4)
	initial, stop, err := world.harness.SubscribeWork(agent.Id(), agent.Run().Id(), func(event *HarnessEvent) {
		continued <- event.WorkUpdate()
	})
	if err != nil || initial == nil || initial.ProgressRevision == 0 || initial.Work == nil || initial.Work.Progress == nil ||
		initial.Work.Progress.Ended == nil || *initial.Work.Progress.Ended != AgentWorkOutcomeEnded {
		t.Fatalf("late local subscription had no settled progress: %+v, %v", initial, err)
	}
	t.Cleanup(stop)

	reply := harnessTextCall("Continuing from the same plan.")
	reply.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(reply.release) })
	t.Cleanup(release)
	world.router.script(reply)
	if err := agent.Prompt(ctx, "Continue the check.", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case update := <-continued:
		if update == nil || update.Revision != initial.Revision || update.ProgressRevision <= initial.ProgressRevision ||
			update.Work == nil || update.Work.Progress == nil || update.Work.Progress.Ended != nil || update.Work.Progress.Open != 1 {
			t.Fatalf("the continued prompt did not reopen the same plan: %+v", update)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	release()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHarnessMeasuredProgressReopenTimesOnlyNewBatchUnits(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	openRuns := newHarnessTestOpenRuns()
	tools := map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
	entry := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	world.router.script(harnessToolsCall([3]string{"old", AgentToolWorkPlan,
		`{"goal":"Check records","steps":[{"id":"batch","title":"Check records","state":"doing","count":{"done":90,"total":100,"unit":"records"}}]}`}),
		harnessTextCall("The previous report has 90 records."))
	if err := entry.Prompt(ctx, "Report the old batch.", nil); err != nil {
		t.Fatal(err)
	}
	if err := entry.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}

	modelStarts := make(chan struct{}, 8)
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, OpenRuns: openRuns,
		RunReader: &harnessTestRunReader{journal: world.journal}, WorkspaceParent: t.TempDir(),
		Observer: func(_ Id, event *HarnessEvent) {
			if event.Type == HarnessEventMessageStart && event.Message() != nil && event.Message().Role() == HarnessPiRoleAssistant {
				modelStarts <- struct{}{}
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	reopened, err := restarted.Reopen(ctx)
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d agents: %v", len(reopened), err)
	}
	agent := reopened[0]
	view := func() *AgentWorkProgress {
		t.Helper()
		update, err := restarted.WorkState(agent.Id(), agent.Run().Id())
		if err != nil || update == nil || update.Work == nil || update.Work.Progress == nil {
			t.Fatalf("numeric work state: %+v, %v", update, err)
		}
		return update.Work.Progress
	}
	if old := view(); old.Done != 90 || old.Total != 100 || old.TimeLeftS != nil {
		t.Fatalf("replayed counts became timed work: %+v", old)
	}
	waitStart := func() {
		t.Helper()
		select {
		case <-modelStarts:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	report := func(id string, arguments string, worked time.Duration) AgentWorkProgress {
		t.Helper()
		calls := harnessToolsCall([3]string{id, AgentToolWorkPlan, arguments})
		reply := harnessTextCall("Updated the batch.")
		calls.release, reply.release = make(chan struct{}), make(chan struct{})
		releaseCalls := sync.OnceFunc(func() { close(calls.release) })
		releaseReply := sync.OnceFunc(func() { close(reply.release) })
		t.Cleanup(releaseCalls)
		t.Cleanup(releaseReply)
		world.router.script(calls, reply)
		if err := agent.Prompt(ctx, "Continue the recovered batch.", nil); err != nil {
			t.Fatal(err)
		}
		waitStart()
		world.clock.Advance(worked)
		releaseCalls()
		waitStart()
		result := *view()
		releaseReply()
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := report("one", `{"goal":"Check records","steps":[{"id":"batch","title":"Check records","state":"doing","count":{"done":91,"total":100,"unit":"records"}}]}`, time.Minute)
	if first.Done != 91 || first.TimeLeftS != nil {
		t.Fatalf("a single measured completion produced a guess: %+v", first)
	}
	next := report("more", `{"goal":"Check records","steps":[{"id":"batch","title":"Check records","state":"doing","count":{"done":102,"total":120,"unit":"records"}}]}`, 2*time.Minute)
	if next.Done != 102 || next.Open != 18 || next.TimeLeftS == nil || *next.TimeLeftS != 300 {
		t.Fatalf("the guess reused unmeasured batch work: %+v", next)
	}
}

func TestHarnessMeasuredProgressClosesPausedEntry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	foreground := &harnessTestForeground{foreground: true}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
		&HarnessArgs{Foreground: foreground})
	entry := world.agent(t, &HarnessAgentSpec{Name: "entry"}).(*harnessAgent)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Check the list","steps":[{"id":"inspect","title":"Inspect the list","state":"doing"}]}`}),
		harnessTextCall("The list is still open."))
	if err := entry.Prompt(ctx, "Start the plan.", nil); err != nil {
		t.Fatal(err)
	}
	if err := entry.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	foreground.set(false)
	if err := entry.Prompt(ctx, "Continue the plan.", nil); err != nil {
		t.Fatal(err)
	}
	if err := entry.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	active, err := world.harness.WorkState(entry.id, entry.run.Id())
	if err != nil || active == nil || active.Work == nil || active.Work.Progress == nil || active.Work.Progress.Ended != nil {
		t.Fatalf("paused entry already settled: %+v, %v", active, err)
	}
	entry.Close()
	if ended, _ := entry.workProgress(active.Work, world.clock.Now()); ended.Ended == nil ||
		*ended.Ended != AgentWorkOutcomeStopped || ended.Open != 1 {
		t.Fatalf("permanent close did not stop the paused entry: %+v", ended)
	}
}

func TestHarnessMeasuredProgressFreezesBothHarnessCloseOrders(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	for _, entryFirst := range []bool{true, false} {
		foreground := &harnessTestForeground{}
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
			&HarnessArgs{Foreground: foreground})
		entry := world.agent(t, &HarnessAgentSpec{Name: "entry"}).(*harnessAgent)
		helper, err := world.harness.Launch(ctx, entry.id, &HarnessLaunchSpec{
			Name: "helper", Model: harnessTestModel, Instructions: "Check entries.",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := helper.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		foreground.set(true)
		world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
			`{"goal":"Check entries","steps":[{"id":"entries","title":"Read entries","state":"todo"}]}`}),
			harnessTextCall("The helper is still waiting."))
		if err := entry.Prompt(ctx, "Set the plan.", nil); err != nil {
			t.Fatal(err)
		}
		if err := entry.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		active, err := world.harness.WorkState(entry.id, entry.run.Id())
		if err != nil || active == nil || active.Work == nil || active.Work.Progress == nil || active.Work.Progress.Ended != nil {
			t.Fatalf("entry settled before the helper's work: %+v, %v", active, err)
		}

		// Shutdown has marked the Harness closed when it removes its support
		// listener, so this callback chooses the first agent the shutdown closes.
		world.harness.supportLock.Lock()
		world.harness.supportUnlisten = func() {
			if entryFirst {
				entry.Close()
			} else {
				helper.Close()
			}
		}
		world.harness.supportLock.Unlock()
		world.harness.Close()
		ended, _ := entry.workProgress(active.Work, world.clock.Now())
		if ended.Ended == nil || *ended.Ended != AgentWorkOutcomeStopped || ended.Open != 1 {
			t.Errorf("entry closed first %v: %+v", entryFirst, ended)
		}
	}
}

func TestHarnessMeasuredProgressDropsDelayedTerminalAfterContinuation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	updates := make(chan *HarnessWorkUpdate, 8)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
		&HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
			if work := event.WorkUpdate(); work != nil {
				updates <- work
			}
		}})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Review entries","steps":[{"id":"review","title":"Review entries","state":"todo"}]}`}), harnessTextCall("The step is still open."))
	if err := agent.Prompt(ctx, "Set the plan.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	readUpdate := func() *HarnessWorkUpdate {
		t.Helper()
		select {
		case work := <-updates:
			return work
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil
		}
	}
	readUpdate()
	interval := world.harness.settings.WorkUpdateMinInterval
	world.clock.Advance(interval)
	terminal := readUpdate()
	if terminal.Work.Progress.Ended == nil {
		t.Fatal("the initial run did not end")
	}
	for range 2 {
		<-world.router.called
	}

	selected, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	var delayed harnessWorkEvents
	go func() {
		defer close(completed)
		delayed.offer(terminal, terminal.ProgressRevision, true, world.clock, interval, func(update *HarnessWorkUpdate) {
			close(selected)
			<-release
			agent.emitWorkUpdate(update)
		})
	}()
	select {
	case <-selected:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	reply := harnessTextCall("The review continues.")
	reply.release = make(chan struct{})
	finishReply := sync.OnceFunc(func() { close(reply.release) })
	t.Cleanup(finishReply)
	world.router.script(reply)
	if err := agent.Prompt(ctx, "Continue the review.", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-world.router.called:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	unblock()
	select {
	case <-completed:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case stale := <-updates:
		t.Fatalf("a stale terminal was delivered through the live cursor: %+v", stale)
	default:
	}
	world.clock.Advance(interval)
	current := readUpdate()
	if current.Revision != terminal.Revision || current.ProgressRevision <= terminal.ProgressRevision ||
		current.Work == nil || current.Work.Progress == nil || current.Work.Progress.Ended != nil {
		t.Fatalf("the continuation did not deliver its own live cursor: %+v", current)
	}
	finishReply()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHarnessMeasuredProgressContinuesClearedPlanWithoutAnotherClear(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	updates := make(chan *HarnessWorkUpdate, 8)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
		&HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
			if work := event.WorkUpdate(); work != nil {
				updates <- work
			}
		}})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Review entries","steps":[]}`},
		[3]string{"clear", AgentToolWorkPlan, `{"goal":null}`}), harnessTextCall("No current goal."))
	if err := agent.Prompt(ctx, "Update the plan.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	interval := world.harness.settings.WorkUpdateMinInterval
	world.clock.Advance(interval)
	for _, revision := range []uint64{1, 2} {
		select {
		case update := <-updates:
			if update.Revision != revision || revision == 2 && (update.Work != nil || update.ProgressRevision != 0) {
				t.Fatalf("accepted clear report was lost or changed: %+v", update)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	world.router.script(harnessTextCall("I still have no goal."))
	if err := agent.Prompt(ctx, "Continue without a plan.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(interval)
	select {
	case repeated := <-updates:
		t.Fatalf("continuation published a duplicate clear: %+v", repeated)
	default:
	}
}

func TestHarnessMeasuredProgressPublishesEtaChangesAroundPersonWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	const askName = "ask_progress"
	updates, questions, modelStarts := make(chan *HarnessWorkUpdate, 8), make(chan *HarnessUiRequest, 1), make(chan struct{}, 8)
	askTool := &harnessTestTool{name: askName, execute: func(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		_, err := call.Ask(ctx, &HarnessUiRequest{Method: HarnessUiConfirm, Message: "Continue?"})
		return &HarnessToolResult{Text: "Answered.", Trust: HarnessToolTrusted}, err
	}}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		askName:           harnessTestSpec(askTool, false, HarnessProfileLocal),
	}, &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
		if work := event.WorkUpdate(); work != nil {
			updates <- work
		}
		if event.Type == HarnessEventUiRequest {
			questions <- event.UiRequest()
		}
		if event.Type == HarnessEventMessageStart && event.Message() != nil && event.Message().Role() == HarnessPiRoleAssistant {
			modelStarts <- struct{}{}
		}
	}})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	detach := world.harness.UiBroker().AttachPerson(agent.Run().Id())
	t.Cleanup(detach)
	first := harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Check the files","steps":[{"id":"a","title":"A","state":"todo"},{"id":"b","title":"B","state":"todo"},{"id":"c","title":"C","state":"todo"},{"id":"d","title":"D","state":"todo"}]}`})
	report := harnessToolsCall([3]string{"progress", AgentToolWorkPlan,
		`{"goal":"Check the files","steps":[{"id":"a","title":"A","state":"done"},{"id":"b","title":"B","state":"done"},{"id":"c","title":"C","state":"todo"},{"id":"d","title":"D","state":"todo"}]}`})
	ask := harnessToolsCall([3]string{"question", askName, "{}"})
	reply := harnessTextCall("Continuing.")
	report.release, ask.release, reply.release = make(chan struct{}), make(chan struct{}), make(chan struct{})
	releaseReport := sync.OnceFunc(func() { close(report.release) })
	releaseAsk := sync.OnceFunc(func() { close(ask.release) })
	releaseReply := sync.OnceFunc(func() { close(reply.release) })
	t.Cleanup(releaseReport)
	t.Cleanup(releaseAsk)
	t.Cleanup(releaseReply)
	// The question parks its call, so the model replies while it waits. The answered call's result can reach the run
	// before that reply ends, and the run then takes one more turn on it.
	world.router.script(first, report, ask, reply, harnessTextCall("The answer has arrived."))
	if err := agent.Prompt(ctx, "Begin the check.", nil); err != nil {
		t.Fatal(err)
	}
	readProgress := func() *HarnessWorkUpdate {
		t.Helper()
		select {
		case work := <-updates:
			return work
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil
		}
	}
	waitModel := func() {
		t.Helper()
		select {
		case <-modelStarts:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	waitModel()
	waitModel()
	if initial := readProgress(); initial.Work.Progress.TimeLeftS != nil {
		t.Fatal("unstarted steps already had an estimate")
	}
	world.clock.Advance(time.Minute)
	releaseReport()
	waitModel()
	working := readProgress()
	if working.Work.Progress.TimeLeftS == nil || *working.Work.Progress.TimeLeftS != 60 || working.Work.Progress.SampledAt.IsZero() {
		t.Fatalf("no measured estimate before the dialog: %+v", working.Work.Progress)
	}
	releaseAsk()
	var question *HarnessUiRequest
	select {
	case question = <-questions:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if question == nil {
		t.Fatal("missing dialog")
	}

	world.clock.Advance(30 * time.Minute)
	waiting := readProgress()
	if waiting.Revision != working.Revision || waiting.ProgressRevision <= working.ProgressRevision ||
		waiting.Work.Progress.TimeLeftS != nil || !waiting.Work.Progress.SampledAt.After(working.Work.Progress.SampledAt) {
		t.Fatalf("wait left a stale estimate or cursor: %+v", waiting.Work.Progress)
	}
	activity, err := world.harness.WorkActivity(agent.Id(), agent.Run().Id())
	if err != nil || activity.NeedsYou != 1 || activity.Oldest == nil || activity.Oldest.Id != question.Id {
		t.Fatalf("the question was not independently visible: %+v, %v", activity, err)
	}

	yes := true
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: question.Id, Confirmed: &yes}); err != nil {
		t.Fatal(err)
	}
	waitModel()
	world.clock.Advance(world.harness.settings.WorkUpdateMinInterval)
	resumed := readProgress()
	if resumed.Revision != waiting.Revision || resumed.ProgressRevision <= waiting.ProgressRevision ||
		resumed.Work.Progress.TimeLeftS == nil || *resumed.Work.Progress.TimeLeftS != 60 ||
		!resumed.Work.Progress.SampledAt.After(waiting.Work.Progress.SampledAt) {
		t.Fatalf("resumed estimate recharged the wait or kept its stale cursor: %+v", resumed.Work.Progress)
	}
	releaseReply()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

// An agent that ended its turn with a parked call goes on once the person decides, so its bar hasn't ended meanwhile.
func TestHarnessMeasuredProgressGoesOnWhileACallIsParked(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	held := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{held.Name: held, AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]},
		&HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Send the note","steps":[{"id":"send","title":"Send it","state":"doing"}]}`}),
		harnessToolsCall([3]string{"send", held.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("not sent"))
	harnessPromptIdle(t, agent, "send a note")
	started := log.until(t, HarnessEventCallParked)
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	waiting, err := world.harness.RunWork(agent.id, agent.Run().Id())
	if err != nil || waiting.Busy != AgentStateWaiting || waiting.NeedsYou != 1 || waiting.Progress.Ended != nil || waiting.Progress.Open != 1 {
		t.Fatalf("the run that waits for its person reads %+v, %v", waiting, err)
	}

	approval.approvals.decide(started[len(started)-1].ParkedCall().ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusDenied)
	log.until(t, HarnessEventCallResumed)
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	progress, err := world.harness.WorkProgress(agent.id, agent.Run().Id())
	if err != nil || progress.Ended == nil || *progress.Ended != AgentWorkOutcomeEnded {
		t.Fatalf("the run that ended after the decision reads %+v, %v", progress, err)
	}
}

// A parked call that leaves without waking its agent ends the bar that waited for it, and one that wakes it doesn't.
func TestAgentWorkProgressEndsWithItsLastParkedCall(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	agentId, plan := testConfigId("agent"), &agentWorkSnapshot{}
	end := func(activity *agentWorkActivity, stopReason string) bool {
		return activity.endProgress(agentId, true, plan, stopReason, false, false, at)
	}
	activity := &agentWorkActivity{}
	activity.addParked(agentId, 1)
	activity.addParked(agentId, 1)
	if end(activity, HarnessStopEnded) {
		t.Fatal("the bar ended with two parked calls")
	}
	activity.addParked(agentId, -1)
	if end(activity, "") {
		t.Fatal("the bar ended with a parked call left")
	}
	activity.addParked(agentId, -1)
	activity.setRunning(agentId, true)
	if end(activity, "") {
		t.Fatal("the bar ended although the call's answer woke the agent")
	}
	activity.setRunning(agentId, false)
	if !end(activity, "") {
		t.Fatal("the bar goes on with nothing left that could wake the agent")
	}

	stopped := &agentWorkActivity{}
	stopped.addParked(agentId, 1)
	if !end(stopped, HarnessStopAborted) {
		t.Fatal("the bar of a run the person stopped waits for a parked call")
	}
}

// A status written for a new plan calls an idle agent what every other status calls it.
func TestAgentsMeasuredStateNamesAnIdleAgent(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	if state, activity := agentsMeasuredState(agent); state != AgentStateIdle || activity != "idle" {
		t.Fatalf("an idle agent reads %s, %q", state, activity)
	}
}

// A child's change of work writes its waiting parent's status in the words every other status of an idle agent has.
func TestAgentsWorkNoteNamesAnIdleAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	env := newTestAgentStatusEnv(t)
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
		Client:       func() (*AgentsClient, error) { return env.laptop, nil },
		StatusWriter: func() (*AgentStatusWriter, error) { return env.writer, nil },
		Harness:      "ur test",
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	agentsHarnessTurnHook.noteWork(agent)
	select {
	case written := <-env.written:
		if written.err != nil || written.name != "planner" {
			t.Fatalf("the status write: %+v", written)
		}
	case <-ctx.Done():
		t.Fatal("no status was written")
	}
	read, err := env.phone.Status(ctx, "planner")
	if err != nil || read.Status == nil || read.Status.State != AgentStateIdle || read.Status.Activity != "idle" {
		t.Fatalf("the other device reads %+v: %v", read, err)
	}
}
