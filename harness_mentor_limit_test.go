//go:build !ios_extension && !sidecar_http && !js

// A plan's limit that a mentor's consult meets.
package sidecar

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A worker whose mentor's plan is spent keeps working: the views read the reset time and the choices once, the refused
// consult is not one of the run's, and the paid model the person picks answers the later ones.
func TestHarnessMentorPlanLimitAsksBesideWorker(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh),
		testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "standin", ComputeLabelA1, InferEffortHigh),
		testInferRemoteEntry("engy", "open", ComputeLabelNone, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	reset := world.clock.Now().Add(time.Hour).UnixMilli()
	refused := func() *harnessScriptedCall {
		return &harnessScriptedCall{refuse: (&PlanLimit{Plan: PlanIdChatGpt, ResetAtMs: reset}).failure()}
	}
	// each question is its own, or the loop guard consults the mentor too
	consult := func(id string) *harnessScriptedCall {
		return harnessToolsCall([3]string{id, "mentor_ask", `{"question":"Is day ` + id + ` wrong?"}`})
	}
	held := consult("3")
	held.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(held.release) })
	defer release()
	router.script(consult("1"), refused(), consult("2"), refused(), held, harnessTextCall("Look at Tuesday."), harnessTextCall("Finished."), harnessTextCall("PASS"))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
		t.Fatal(err)
	}
	var events []*HarnessEvent
	next := func() *HarnessUiRequest {
		t.Helper()
		events = append(events, log.until(t, HarnessEventUiRequest)...)
		return events[len(events)-1].UiRequest()
	}
	answer := func(request *HarnessUiRequest, value string) {
		t.Helper()
		if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &value}); err != nil {
			t.Fatal(err)
		}
	}
	question := next()
	if !slices.Equal(question.Options, []string{PlanLimitWait, PlanLimitLocalMentor, PlanLimitPaidMentor}) || !strings.Contains(question.Message, "resets at") {
		t.Fatalf("the mentor's limit asked %+v", question)
	}
	// the worker's third turn runs while the question is open
	for len(router.made()) < 5 {
		select {
		case <-router.called:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
	}
	ask := func() *harnessMentorAsk {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		return agent.mentor.ask
	}()
	answer(question, PlanLimitPaidMentor)
	paid := next()
	if len(paid.Options) != 1 || !strings.HasPrefix(paid.Options[0], "engy-standin-high · ") {
		t.Fatalf("the paid mentors were %q", paid.Options)
	}
	answer(paid, paid.Options[0])
	<-ask.done
	release()
	events = append(events, log.until(t, HarnessEventAgentSettled)...)
	if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopEnded {
		t.Fatalf("stop %q", stop)
	}
	limits, stood := 0, ""
	for _, event := range events {
		if event.Type != HarnessEventPlanLimit {
			continue
		}
		if event.Decode("standIn", &stood) {
			continue
		}
		limits++
		var mentor bool
		var at int64
		if !event.Decode("mentor", &mentor) || !mentor || !event.Decode("resetAtMs", &at) || at != reset {
			t.Errorf("the limit's event reads %+v", event)
		}
	}
	models := []string{}
	for _, request := range router.made() {
		models = append(models, request.Model)
	}
	worker, mentor, standIn := "engy-glm-5.2-high", "engy-mentor-high", "engy-standin-high"
	if limits != 1 || stood != standIn || !slices.Equal(models, []string{worker, mentor, worker, mentor, worker, standIn, worker, standIn}) {
		t.Errorf("%d limits were told, then the stand-in %q, and the calls went to %q", limits, stood, models)
	}
	if agent.mentor.consults != 2 {
		t.Errorf("the run counts %d consults, want the two that were read", agent.mentor.consults)
	}
}

// Without a person to ask, or under a standing wait, the limit is told and nothing is asked.
func TestHarnessMentorPlanLimitUnattended(t *testing.T) {
	for _, attached := range []bool{false, true} {
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
		if attached {
			defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
		}
		failure := (&PlanLimit{Plan: PlanIdGrok, ResetAtMs: world.clock.Now().Add(time.Hour).UnixMilli(), Wait: attached}).failure()
		router.script(harnessTextCall("Finished."), &harnessScriptedCall{refuse: failure})
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		told := 0
		for _, event := range events {
			switch event.Type {
			case HarnessEventPlanLimit:
				told++
			case HarnessEventUiRequest:
				t.Errorf("attached %v: the limit asked %+v", attached, event.UiRequest())
			}
		}
		if stop := harnessStopReason(events[len(events)-1]); told != 1 || stop != HarnessStopEnded {
			t.Errorf("attached %v: told %d times, stop %q", attached, told, stop)
		}
	}
}
