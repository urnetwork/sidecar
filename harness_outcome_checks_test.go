//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A run's outcome checks: started together, waited for, aborted.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The check and its words from a finished run's end.
func harnessTestCheck(t *testing.T, events []*HarnessEvent) (string, string) {
	t.Helper()
	var status, detail string
	for _, event := range events {
		if event.Type == HarnessEventAgentEnd {
			event.Decode("check", &status)
			event.Decode("checkDetail", &detail)
		}
	}
	return status, detail
}

// A slow check holds none of the others, the run waits for all of them on one registered wait, and its check names each.
func TestHarnessOutcomeChecksStartTogether(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	parsed := make(chan string, 2)
	release := make(chan struct{})
	world.harness.outcomeCheck = func(ctx context.Context, name string, ended bool) {
		if name == "report" && !ended {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		if name != "report" && ended {
			parsed <- name
		}
	}
	router.script(harnessToolsCall([3]string{"1", "write", `{"path":"week.md","content":"# Week"}`}, [3]string{"2", "write", `{"path":"plan.yaml","content":"days: 5"}`}),
		harnessTextCall("Wrote week.md and saved plan.yaml"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
		t.Fatal(err)
	}
	names := []string{<-parsed, <-parsed}
	slices.Sort(names)
	if !slices.Equal(names, []string{"plan.yaml", "week.md"}) {
		t.Fatalf("parsed %v beside the held report check", names)
	}
	close(release)
	events := log.until(t, HarnessEventAgentSettled)
	status, detail := harnessTestCheck(t, events)
	if status != "passed" || detail != "confirmed week.md, confirmed plan.yaml, files parse (plan.yaml, week.md)" {
		t.Fatalf("check %q, %q", status, detail)
	}
	waits := 0
	for _, event := range events {
		if wait := event.Wait(); event.Type == HarnessEventWait && wait != nil && wait.Row == "K-93" && wait.Phase == HarnessWaitPhaseEnd {
			waits++
			if wait.Ended != HarnessWaitDone || wait.Holds != HarnessWaitHoldsAgent {
				t.Fatalf("wait %+v", wait)
			}
		}
	}
	if waits != 1 {
		t.Fatalf("%d waits on the checks", waits)
	}
}

// An abort during a check ends the run once every check has let go of the workspace.
func TestHarnessOutcomeChecksAbort(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	held := make(chan struct{})
	world.harness.outcomeCheck = func(ctx context.Context, name string, ended bool) {
		if !ended {
			close(held)
			<-ctx.Done()
		}
	}
	router.script(harnessTextCall("Nothing to check."))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Look around.", nil); err != nil {
		t.Fatal(err)
	}
	<-held
	agent.Abort()
	events := log.until(t, HarnessEventAgentSettled)
	if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopAborted {
		t.Fatalf("stop %q", stop)
	}
}

// A delivery consult that fails leaves the run on its checks alone and says so, in a plain review and a graded one, at
// the reply or at the first pass before it. The second look after a repair is no missing review.
func TestHarnessOutcomeMissingReview(t *testing.T) {
	entries := func() []*InferCatalogEntry {
		return []*InferCatalogEntry{testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh)}
	}
	failed := func() *harnessScriptedCall {
		return &harnessScriptedCall{refuse: &InferError{Code: InferErrorEngineFailed, Message: "the call's limit passed"}}
	}
	for _, item := range []struct {
		task   string
		pass   bool
		review *harnessScriptedCall
		want   string
	}{
		{task: "Plan the week.", pass: true, review: failed(), want: "confirmed plan.yaml, files parse (plan.yaml). " + harnessReviewMissing},
		{task: "Save the week in plan.yaml.", pass: true, review: failed(), want: "confirmed plan.yaml, files parse (plan.yaml). " + harnessReviewMissing},
		{task: "Plan the week.", pass: true, review: harnessTextCall("PASS"), want: "confirmed plan.yaml, files parse (plan.yaml)"},
		{task: "Save the week in plan.yaml.", pass: true, review: harnessTextCall(testRubricAnswer("days: 5", "days: 5", true)),
			want: "confirmed plan.yaml, files parse (plan.yaml), verified 6 criteria against the cited evidence"},
		{task: "Plan the week.", review: failed(), want: "confirmed plan.yaml, files parse (plan.yaml). " + harnessReviewMissing},
		{task: "Save the week in plan.yaml.", review: failed(), want: "confirmed plan.yaml, files parse (plan.yaml). " + harnessReviewMissing},
		{task: "Plan the week.", review: harnessTextCall("PASS"), want: "confirmed plan.yaml, files parse (plan.yaml)"},
		{task: "Save the week in plan.yaml.", review: harnessTextCall(testRubricAnswer("days: 5", "days: 5", true)),
			want: "confirmed plan.yaml, files parse (plan.yaml), verified 6 criteria against the cited evidence"},
	} {
		router := newHarnessScriptedRouter(t, entries()...)
		specs := map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}
		save := [3]string{"1", "write", `{"path":"plan.yaml","content":"days: 5"}`}
		script := []*harnessScriptedCall{harnessToolsCall(save), harnessTextCall("Saved plan.yaml"), item.review}
		if item.pass {
			specs[AgentToolWorkPlan] = harnessToolSpecs[AgentToolWorkPlan]
			plan := func(id string, state AgentWorkState) [3]string {
				return [3]string{id, AgentToolWorkPlan, fmt.Sprintf(`{"goal":"Plan the week","done":"plan.yaml holds each day","first_pass":["days"],"deadline":"in an hour",`+
					`"steps":[{"id":"days","title":"Write the days","state":%q}]}`, state)}
			}
			script = []*harnessScriptedCall{harnessToolsCall(plan("0", AgentWorkDoing)), harnessToolsCall(save), harnessToolsCall(plan("2", AgentWorkDone)), item.review, harnessTextCall("Saved plan.yaml")}
		}
		world := newHarnessTestWorld(t, router, specs, nil)
		// closing waits for the plan's last update, which comes due once this clock moves
		t.Cleanup(func() { world.clock.Advance(world.harness.settings.WorkUpdateMinInterval) })
		router.script(script...)
		agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"})
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), item.task, nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		// the settled plan's last update is filed by now, so the cleanup's advance delivers it and the close waits for none
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopEnded {
			t.Fatalf("%s: stop %q", item.task, stop)
		}
		if status, detail := harnessTestCheck(t, events); status != "passed" || detail != item.want {
			t.Errorf("%s: check %q, %q, want %q", item.task, status, detail, item.want)
		}
	}
}

// Turning the mentor off mid-run releases a consult that holds the agent, stops later ones and reaches the reopened run.
// The same mentor turns back on.
func TestHarnessMentorSwitchReachesOpenRun(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	// the run is recorded as a new prompt program, as one a person opens is
	world.harness.programs = &testHarnessPrograms{}
	agent := world.agent(t, &HarnessAgentSpec{Name: "sam-notes", Mentor: "engy-mentor-high"}).(*harnessAgent)
	review := harnessTextCall("PASS")
	review.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(review.release) })
	defer release()
	router.script(harnessTextCall("Finished."), review)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
		t.Fatal(err)
	}
	for {
		events := log.until(t, HarnessEventWait)
		if wait := events[len(events)-1].Wait(); wait != nil && wait.Row == "K-92" {
			break
		}
	}
	world.harness.switchMentor(t.Context(), "another-agent", "none")
	if agent.pairedMentor() == "" {
		t.Fatal("another agent's switch reached this one")
	}
	world.harness.switchMentor(t.Context(), "sam-notes", "none")
	events := log.until(t, HarnessEventAgentSettled)
	if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopEnded {
		t.Fatalf("stop %q", stop)
	}
	if _, detail := harnessTestCheck(t, events); strings.Contains(detail, harnessReviewMissing) {
		t.Fatalf("a mentor turned off reads as a missing review: %q", detail)
	}
	if _, err := agent.mentorAdvice(t.Context(), "Now?", false); err == nil || errors.Is(err, errHarnessMentorConsults) {
		t.Fatalf("a mentor turned off answered: %v", err)
	}
	world.harness.switchMentor(t.Context(), "sam-notes", "engy-other-high")
	if agent.pairedMentor() != "" {
		t.Fatal("another model joined the open run")
	}
	world.harness.switchMentor(t.Context(), "sam-notes", "engy-mentor-high")
	router.script(harnessTextCall("Look at Tuesday."))
	if advice, err := agent.mentorAdvice(t.Context(), "Now?", false); err != nil || !strings.Contains(advice, "Look at Tuesday.") {
		t.Fatalf("the mentor turned back on: %q, %v", advice, err)
	}
}

// The delivery consult follows the worker's last turn, and the run's last meter still counts and charges it.
func TestHarnessMentorDeliveryOnMeter(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"})
	router.script(harnessTextCall("Finished."), harnessTextCall("PASS"))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
		t.Fatal(err)
	}
	var last *HarnessTurnMeter
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		meter := &HarnessTurnMeter{}
		if event.Type == HarnessEventUsage && event.Decode("turnMeter", meter) {
			last = meter
		}
	}
	if last == nil || last.Turn != 1 || last.MentorConsults != 1 || last.MentorNanoUsd != 1000 || last.RunNanoUsd != 2000 {
		t.Fatalf("the run's last meter reads %+v", last)
	}
}

// The mentor checks the work itself at delivery: it reads the patch of what the run's tools changed beside the task.
func TestHarnessMentorDeliveryReadsChanges(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
	settings := DefaultHarnessSettings()
	settings.DeliveryReview.ReviewFileByteCount = 64
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"edit": harnessToolSpecs["edit"]}, &HarnessArgs{Settings: settings})
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	for name, text := range map[string]string{"week.txt": "one\ntwo\nthree\n", "long.txt": "first\n" + strings.Repeat("x", 64)} {
		if _, err := agent.workspace.WriteFile(name, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	const task = "Number the second day."
	router.script(harnessToolsCall([3]string{"1", "edit", `{"path":"week.txt","edits":[{"oldText":"two","newText":"2"}]}`}),
		harnessToolsCall([3]string{"2", "edit", `{"path":"long.txt","edits":[{"oldText":"first","newText":"1"}]}`}), harnessTextCall("Numbered it."), harnessTextCall("PASS"))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), task, nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	requests := router.made()
	if len(requests) != 4 || requests[3].Model != "engy-mentor-high" {
		t.Fatalf("%d requests were made", len(requests))
	}
	read := ""
	for _, message := range requests[3].Messages {
		read += message.Text()
	}
	for _, part := range []string{task, "--- a/week.txt\n+++ b/week.txt\n", "\n-two\n+2\n", "changes not shown", "long.txt"} {
		if !strings.Contains(read, part) {
			t.Errorf("the mentor read %q, without %q", read, part)
		}
	}
	if strings.Contains(read, "xxx") {
		t.Errorf("the mentor read a file over the bound: %q", read)
	}
}

// The open run's record holds the pairing as the person left it.
func TestHarnessMentorSwitchKeptWithOpenRun(t *testing.T) {
	store := newTestAgentsStore()
	runs := &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	run := &harnessOpenRun{RunId: NewId(), Mentor: "engy-mentor-high", MentorLabelAcknowledged: true}
	if err := runs.Put(run); err != nil {
		t.Fatal(err)
	}
	if err := runs.mentorUpdate(run.RunId, "", "", true); err != nil {
		t.Fatal(err)
	}
	held, err := runs.List()
	if err != nil || len(held) != 1 || held[0].Mentor != "" || held[0].MentorLabelAcknowledged {
		t.Fatalf("held %+v, %v", held, err)
	}
}
